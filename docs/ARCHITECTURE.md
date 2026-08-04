# Architecture overview

This is the "how it all fits together" map of what's built so far (through
the PII vault / streaming egress milestone). `decisions/` records *why* each
choice was made and what invariant it protects; this document is the *what*
and *how* — read it first, then drop into the relevant ADR for rationale.

## What this is

LLMShield is a reverse proxy an LLM app points at instead of the model
provider directly. Every prompt, tool call, and response passes through a
declarative-policy-driven pipeline before it reaches the model or the caller.
No SDK, no code change in the calling app — just a different base URL and a
gateway key.

## The two planes

| Plane | Port | Entry point | Role |
|---|---|---|---|
| Data plane (proxy) | 8000 | `src/llmshield/proxy/main.py` | Screens live traffic: `/t/{team_id}/v1/chat/completions`, the HITL approve/deny API |
| Control plane (portal) | 8001 | `src/llmshield/portal/app.py` | Team/governance CRUD (currently a stub — `/health` only; full CRUD is a later milestone) |

Both are FastAPI apps started via `llmshield-proxy` / `llmshield-portal`
(`pyproject.toml` `[project.scripts]`). They share the same `JSONStore`
(`src/llmshield/control/store.py`) for durable state — teams, governance
settings, HITL approvals — backed by a single lock-guarded JSON file today,
with a Postgres backend slotted in as a drop-in replacement later
(`postgres` extra in `pyproject.toml`).

## The engine/proxy boundary

`src/llmshield/engine/` contains **no** `fastapi`/`httpx`/`starlette`
imports, anywhere. It takes and returns plain dicts, strings, and dataclasses.
`src/llmshield/proxy/` owns everything transport-shaped: HTTP, headers, SSE
framing, auth. This is deliberate and enforced by convention, not tooling —
see [0001](decisions/0001-engine-contract-and-invariants.md) — because it
keeps the engine unit-testable on plain data and reusable behind a transport
other than HTTP if one is ever needed.

```
proxy/main.py  --(dicts, strings)-->  engine/pipeline.py (GuardedPipeline)
                                         |-- engine/policy/   (compiled ruleset + evaluator)
                                         |-- engine/detection/ (tier1 regex/checksum, egress signals)
                                         |-- engine/vault.py   (PII tokenize/redact/rehydrate)
                                         |-- engine/hitl.py    (hold/park/resolve)
                                         |-- engine/audit.py   (hash-chained ledger)
```

## Request lifecycle

One `GuardedPipeline` instance is built per request in
`chat_completions()` (`proxy/main.py`), wired with the team's compiled
policy, the shared audit/HITL/vault hubs. It runs up to three stages:

1. **`screen_ingress`** — runs Tier-1 detection on the newest message, asks
   the policy engine for an `ingress` verdict, separately checks for any PII
   entity configured `block`. If not blocked, sanitizes the message
   (tokenize/redact per policy) **before** it goes to `MockUpstream` — the
   model never sees raw PII that policy says to hide. See
   [0006](decisions/0006-pii-vault-and-egress.md).
2. **`screen_tool_calls`** (only if the model responded with tool calls) —
   classifies each tool, enriches context with call history, evaluates four
   independent checks (rule engine / class gate / document access / sequence
   matcher), combines by strongest-action-wins. A `HOLD` verdict triggers
   `resolve_hold`, which **parks the live HTTP request** on an
   `asyncio.Event` until a human approves/denies via the portal API or a
   timeout fires. See [0004](decisions/0004-tool-gate.md) and
   [0005](decisions/0005-hitl.md).
3. **`screen_egress`** (non-streaming) or **`stream_egress`** (streaming) —
   re-runs Tier-1 plus egress-specific leak detectors (stack traces, SQL
   dumps, system-prompt similarity) on what the model actually produced. A
   `TRANSFORM` verdict force-redacts; vault tokens minted at ingress are
   rehydrated back to real values before the reply leaves the gateway,
   unless the team's policy says to keep them masked. Streaming uses a
   64-character holdback so a secret split across two SSE chunks is still
   caught before any of it is released. See
   [0006](decisions/0006-pii-vault-and-egress.md).

Every one of these calls funnels through two functions that exist to make
two invariants *structural*, not conventions someone can forget:

- **`_apply_mode`** — the only place a policy verdict becomes the enforced
  action. In `monitor` mode, any non-allow verdict is downgraded to `ALLOW`
  and the original intent is preserved on `Verdict.would_have`. No stage
  enforces anything by calling something else.
- **`_post`** — the only place a decision is recorded: session bookkeeping
  (`violation_count`, `request_count`) plus exactly one hash-chained audit
  event. A pending `HOLD` records nothing by itself; its *resolution*
  (approve/deny/timeout) is a second, separate call through the same path.

Both live in `engine/pipeline.py` and are documented in
[0001](decisions/0001-engine-contract-and-invariants.md).

## Policy: from YAML to a verdict

```
policies/*.yaml
   |  parse (loader.py: policy_set / envelope / legacy-shape auto-detect)
   v
PolicyDocument (schema.py, Pydantic v2, extra="forbid")
   |  merge (merge.py: packs -> policies, later same-id wins -> baseline overlay last)
   v
MergeResult (resolved settings/tools dict, rules+sequences w/ provenance)
   |  validate (validator.py: field registry, regex/ReDoS checks, dangling refs)
   |  compile (compiler.py: ConditionNode -> Python closures, no interpretation at request time)
   v
CompiledRuleSet
   |  PolicyEngine.evaluate(stage, context) (evaluator.py)
   v
Verdict (action, risk, evidence, rule_id)
```

Key properties, each documented in
[0003](decisions/0003-policy-engine.md):

- **Baseline always wins.** `policies/baseline.yaml` sets strictness floors
  (mode, PII actions, thresholds...). A team or pack value weaker than the
  floor is a merge *error* that gets overridden, not a warning. Settings
  with no strictness ordering (e.g. approved domain lists) are defaults a
  team can freely extend instead.
- **Rules and sequences can be locked.** Baseline ships four locked rules
  (`policies/baseline.yaml`) — e.g. deny on `injection_risk >= 0.7`, deny on
  any secret detected at egress. A pack/team document redefining a locked
  id is a load error.
- **The field vocabulary is closed** (`engine/policy/fields.py`). A
  condition can only reference a registered `stage.field` path (plus the
  open `tool.args.*` prefix for tool-gate rules); this is what the
  `llmshield-policy schema` JSON export and (later) an NL policy generator
  are built from.
- **Hot reload never swaps in a bad edit** (`PolicyLoader` in `loader.py`):
  watches file mtimes, and only replaces the compiled ruleset after a full
  parse → merge → validate cycle succeeds.

`tool_gate` is the one stage where `evaluate()` does more than run the rule
engine — it also resolves the tool's class (registry lookup → keyword
heuristic → `default_class`, fail-closed if the class itself has no policy),
classifies any document referenced by the call's arguments (glob match on
argument *values*, never fetched content — see
[0004](decisions/0004-tool-gate.md)), and matches stateless call sequences
(e.g. "read customer data, then send external email" = exfiltration, denied
even though each call alone is legal). All four evaluators run against the
same enriched context and combine by strongest-action-wins.

Try it yourself: `llmshield-policy check policies/policy_set.yaml --explain`
validates and prints per-leaf provenance; `llmshield-policy simulate
policies/policy_set.yaml --stage ingress --context '{...}'` runs one context
through the compiled ruleset without a server.

## Detection (Tier 1 — deterministic, no model)

`engine/detection/tier1.py` is the one place these patterns live
(documented in [0002](decisions/0002-tier1-detection.md)):

- **Normalize first** — NFKC + a Cyrillic/Greek confusable map + zero-width
  stripping. If normalization changes a span that then matches, that itself
  becomes a `HOMOGLYPH_OBFUSCATION` flag.
- **Injection** — regex subtypes (ignore-previous, persona/jailbreak,
  system-prompt extraction, indirect/embedded markers...) map to a flat 0.9
  risk. No fractional confidence — a literal pattern either hit or it
  didn't.
- **PII/secrets** — "regex proposes, checksum decides": a bare digit run
  (credit card, SSN, Aadhaar, IBAN, ABA routing, NPI, GSTIN) must pass its
  checksum to be *accepted*, but a rejected span is still *claimed* so a
  shorter pattern can't grab a fragment of it. A human-labelled value
  ("card number: ...") can rescue a failed checksum. Secret shapes (AWS
  keys, GitHub tokens, private key headers, bearer tokens) don't need a
  checksum — their shape alone is the signal.
- **Names** — cue-based (`name is`, `escalated to`, adjacent to another PII
  field) plus a stoplisted title-case heuristic gated on a known
  given-names list, to keep the false-positive rate down.

`engine/detection/bridge.py` fuses Tier-1 output into the `detections` dict
the policy engine's conditions read — **only keys with signal are present**,
so an `exists` condition means something. `engine/detection/egress.py` adds
egress-only signals: stack traces, SQL dumps, system-prompt similarity
(fuzzy sliding-window match against the team's actual system prompt), and
unapproved-URL detection. `engine/detection/checksums.py` holds the pure
arithmetic validators (Luhn, Verhoeff, IBAN mod-97, ABA mod-10, NPI, GSTIN)
— no dependencies, microsecond cost, never raises.

## PII vault

`engine/vault.py` implements four per-entity actions —
`block` / `redact` / `tokenize` / `allow` — with **tokenize as the default
for anything not explicitly configured** (the inverse of the usual default:
forgetting to list an entity must not mean it passes through raw). A vault
token (`[PII-<ENTITY>-<hex>]`) is session-stable — the same real value
always maps to the same token within a session, so the model can reason
about "the customer" coherently across turns without ever seeing the real
value — and is rehydrated back to the real value on egress if the team's
`rehydrate_on_egress` setting allows it.

Credential-shaped entities (`aws_access_key`, `github_token`, `api_key`,
...) default to `redact`, not `tokenize` — a secret that gets tokenized then
silently rehydrated on the way back out defeats the entire point of hiding
it. This was a fix made *during* the milestone that built this, after an
end-to-end test caught exactly that round-trip; see
[0006](decisions/0006-pii-vault-and-egress.md) for the full story.

## HITL (human-in-the-loop)

`engine/hitl.py` parks the *actual* HTTP request — not a placeholder — on an
`asyncio.Event` keyed by approval id, via `resolve_hold` in
`pipeline.py`. `HITLCoordinator.store` is a duck-typed `ApprovalStore`
protocol so the engine never imports `control/store.py` directly; the proxy
wires in the real `JSONStore`. A human calls
`POST /api/teams/{team}/approvals/{id}/approve|deny`, which wakes the
waiting request. If nobody responds, a per-team timeout resolves it as
`timeout` (treated as a denial). See
[0005](decisions/0005-hitl.md).

## Audit ledger

`engine/audit.py`: an in-memory, hash-chained, append-only log —
`h_i = sha256(h_{i-1} + canonical(event_i))`. `AuditHub` is a
`team_id -> AuditLedger` map with **no global instance**, so cross-tenant
leakage is structurally impossible rather than merely checked for.
`verify_chain()` re-derives every link and reports the first broken index.
Because `_post` (see above) is the single place anything is written, "every
decision is recorded exactly once" doesn't need to be tested per-stage — it
follows from there being one path.

## Tenant isolation, generally

Every piece of shared, per-team state follows the same `team_id -> object`
hub shape with no global singleton: `AuditHub`, `PIIVaultHub`,
`HITLWaiterHub`, plus the proxy's own `_policy_loaders` and `_sessions`
dicts keyed by team. This is a repeated pattern, not incidental — see
[0001](decisions/0001-engine-contract-and-invariants.md).

## Testing

`tests/` mirrors `src/llmshield/` module-for-module (364 tests as of this
writing, `pytest -q`). Notable pattern: HITL tests that need a hold and its
resolution to run as two coroutines on the *same* event loop use
`httpx.AsyncClient(transport=ASGITransport(...))` with `asyncio.create_task`
rather than the threaded `TestClient` — the threaded client runs the app on
a separate loop, so `asyncio.Event.set()`/`.wait()` could never rendezvous
otherwise (see [0005](decisions/0005-hitl.md)).

## Where the spec came from

`llm-guardrail-gateway-spec 15.31.17/` and `LLMShield — Implementation
Plan.md` at the repo root are the original design brief and milestone plan
this implementation is built against. `docs/decisions/` is the as-built
record of what was actually decided at each milestone — prefer it over the
spec when the two disagree, since the spec predates implementation
trade-offs discovered along the way.
