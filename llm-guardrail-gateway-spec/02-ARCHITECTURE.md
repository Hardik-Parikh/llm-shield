# 02 — System Architecture

## 1. The shape of the system

```
┌──────────────┐        ┌───────────────────────────────────────────────┐
│  Customer    │        │            DATA PLANE  (proxy :8000)          │
│  app / agent │──(1)──▶│  auth → INGRESS → upstream → TOOL GATE →      │
│              │◀─(6)───│  HITL → EGRESS → response + X-LLMShield-*   │
└──────────────┘        └──────┬──────────────────────┬─────────────────┘
      runs tools locally       │(2) real provider key │(3) reads team config
                               ▼                      ▼
                     ┌──────────────────┐   ┌────────────────────────────┐
                     │ LLM provider     │   │  Postgres (teams, gov,     │
                     │ (OpenAI /        │   │  policies, approvals,      │
                     │  Anthropic /     │   │  users)                    │
                     │  custom endpoint)│   └────────────┬───────────────┘
                     └──────────────────┘                │(4) writes
                                                ┌────────┴──────────────┐
   ┌──────────────┐                             │ CONTROL PLANE         │
   │  Console SPA │────(5) auth, teams, ────────▶│ (portal :8001)        │
   │  (:5173)     │        policies, governance  └───────────────────────┘
   │              │────(5b) telemetry, audit, approvals, analytics ──▶ proxy
   └──────────────┘
```

**Two planes, one store.**
- **Control plane (portal)** is where humans author intent: accounts, teams, provider
  keys, model allowlists, governance toggles, policy documents. It holds secrets, so it
  has real authentication.
- **Data plane (proxy)** is where machines enforce it. It reads the same store, fresh on
  every request, and authenticates callers by gateway key.

The console talks to **both**: the portal for configuration, the proxy for live
operational data (telemetry, ledger, approvals, analytics, evals, budget, tool trust).

### 1.1 Why the split matters

Configuration changes must take effect without a deploy, and enforcement must not depend
on the portal being up. The proxy re-reads the team record per request (cheap, indexed)
and rebuilds its compiled policy only when a file mtime or the team's overlay version tag
changes. If the portal dies, enforcement continues on the last known configuration.

---

## 2. Key custody — two connections

This is a security property, not an implementation detail.

```
app ──[gateway key: gwk_…]──▶ PROXY ──[real provider key]──▶ provider
```

The proxy is a **full participant**, not a pass-through pipe. It terminates the app's
request and makes its own new upstream request. Consequences:

- The application never holds the provider key. A fully compromised agent cannot call the
  provider directly, and cannot leak the organization's key.
- The gateway key is a per-team token the platform issues and can rotate.
- Changing the provider or the provider key **rotates the gateway key** (the old token
  must not ride a new upstream). Changing the model allowlist does not — which models may
  be served is a different question from who may reach the gateway.
- The proxy URL is derived from `team_id`, so it **never changes**. Only the key rotates.

**Custody models to support:** managed BYOK (default; envelope-encrypted at rest,
decrypted in memory at call time), self-host (the key never leaves the customer's
environment), and transparent passthrough for zero-custody pilots.

**Honest framing.** Do not claim "we never see your key." The accurate claim is: never
stored in plaintext, never operator-readable, decrypted in memory only at call time; and
self-host for zero custody. Recommend a project-scoped, budget-capped key rather than an
org master key.

---

## 3. The core engine contract

One interface. **No HTTP types live inside the engine.** This is the discipline that keeps
it testable on plain dicts and independent of the shell in front of it.

```python
evaluate(surface, payload, session) -> Verdict
```

### 3.1 Verdict

```python
@dataclass
class Verdict:
    action: VerdictAction              # allow | transform | hold | deny
    content: str | dict | None = None  # rewritten payload when transformed
    risk: float = 0.0                  # fused 0.0–1.0, clamped
    evidence: list[str] = []           # matched-rule spans, flags, counters
    rule_id: str | None = None
    stage: str = ""                    # ingress | tool_gate | egress | a2a | hitl | budget | breaker
    latency_ms: float = 0.0
    would_have: VerdictAction | None = None   # the verdict the mode withheld (monitor)
    relaxed_by: str | None = None             # what resolved a hold without a human
```

Derived properties every consumer relies on:

| Property | Meaning |
|---|---|
| `is_allowed` | action is allow or transform |
| `intended_action` | `would_have or action` — **what telemetry, trust and analytics count** |
| `is_warning` | `would_have` is set and differs from `action` → the console's WARN state |
| `is_blocked` / `is_held` | action is deny / hold |

`would_have` and `relaxed_by` are **first-class fields, not strings parsed out of
evidence.** That distinction is load-bearing: monitor mode must be able to report the
exact verdict it withheld, and an auto-approved hold must be distinguishable from a
deliberate non-enforcement.

### 3.2 Evaluation session

```python
@dataclass
class EvaluationSession:
    session_id: str
    team_id: str
    trust_score: float = 50.0        # clamped 0–100
    violation_count: int = 0
    request_count: int = 0
    workflow_id: str = ""            # one agent TURN, spanning several round trips
    user_role: str = ""              # app's claim about the END USER
    user_id: str = ""
    tool_calls_this_session: list[ToolCall] = []
    tags: set[str] = set()           # set by rules, readable by conditions
    created_at: datetime
```

Sessions live in a process-local map keyed `team_id:session_id`, so two tenants using the
same session id (very common: `"default"`) never share state. `user_role` / `user_id` are
re-read from headers on **every** request — one session can legitimately serve different
end users, and identity must never be a stale value the first caller left behind.

### 3.3 Stage result

```python
@dataclass
class StageResult:
    stage: str
    verdict: Verdict
    detections: dict          # the policy-visible detection context
    content: Any = None       # the rewritten payload the caller should now use
```

`content` is how sanitization escapes the engine without HTTP types: on ingress it is the
message list with PII tokenized, on egress it is the rehydrated or redacted text.

---

## 4. The pipeline

One `GuardedPipeline` per request, holding that team's compiled policy plus shared
detection, trust, vault, telemetry, tool-trust and audit singletons.

```
screen_ingress(session, messages)      → StageResult   (before forwarding upstream)
screen_tool_calls(session, tool_calls) → StageResult   (before the app runs anything)
screen_egress(session, text)           → StageResult   (final answer, non-streaming)
stream_egress(session, text)           → async generator of safe-to-emit strings
screen_a2a(session, edge, msg, struct) → StageResult   (one delegation edge)
record_hold_resolution(session, status)                (the reviewer's answer)
```

Every stage follows the same shape:

```
run detectors  →  build the policy context  →  PolicyEngine.evaluate(stage, ctx)
               →  _apply_mode(...)           →  stage-specific transform
               →  _post(...)                 →  StageResult
```

Two shared functions carry the invariants:

- **`_apply_mode(session, verdict, tool=None)`** — the *single* place a policy verdict
  becomes the action the team actually takes. Every stage routes through it, including
  the ones that decide a block without the rule engine (a `pii: block` entity, the budget
  ceiling, the breaker lockdown, A2A structural attenuation). Without this, those stages
  silently escape monitor mode.
- **`_post(session, verdict)`** — the *single* decision tail: session trust update, live
  telemetry (breaker window + feed + trust snapshot), and the hash-chained audit event.
  Because there is exactly one tail, "every decision is recorded" is structurally true
  rather than a convention.

### 4.1 One full agent turn

```
App  → Proxy : POST /chat/completions (messages, tools)
       Proxy : INGRESS scan of the new user/tool message → sanitize/tokenize, or DENY
Proxy → LLM  : forward the SANITIZED messages
LLM  → Proxy : response with tool_calls[ delete_record(4521) ]
       Proxy : TOOL GATE → class=destructive → HOLD
       Proxy : write approval row, PARK the HTTP request, notify the reviewer
   Reviewer  : approve / edit-then-approve / deny
Proxy → App  : release the (possibly edited) tool_calls
App          : executes the tool LOCALLY
App  → Proxy : POST again (messages + tool result)
       Proxy : INGRESS re-scans the tool result   ← indirect injection
Proxy → LLM  : forward; the final answer comes back
       Proxy : EGRESS chunk-safe scan + rehydrate vault tokens
Proxy → App  : verified response
                       (every step → audit event + telemetry + trust update)
```

**The forwarded messages are the screened ones.** The proxy forwards `ing.content`, never
the raw body — so the real PII stays on the gateway's side along with the real key.

### 4.2 Request flow inside the proxy handler

Order matters; each check exists to avoid paying for the next one.

```
 1. authenticate gateway key → Team          (401 / 403)
 2. model allowlist check                    (400)
 3. resolve/mint workflow_id from newest message role
 4. load team policy (hot-reload / overlay-version rebuild)
 5. resolve effective mode (enforcement kill-switch > governance mode > file mode)
 6. CIRCUIT BREAKER lockdown?                → deny-all, ledger event, return
 7. BUDGET pre-flight (prompt tokens only)   → deny before spending, ledger event, return
 8. build GuardedPipeline for this request
 9. INGRESS screen                           → deny → structured refusal
10. forward SANITIZED messages upstream      → exception → 502
11. record budget usage (provider usage, else estimate)
12. TOOL GATE if the response has tool_calls
      deny → degrade (strip tool_calls)
      hold → anti-fatigue check → group or create card → PARK → resolve
13. EGRESS (streaming or single-shot) if there are no tool calls
14. return with X-LLMShield-* headers
```

### 4.3 Graceful degradation

A deny or an unapproved hold must never crash the agent loop. The proxy **rewrites the
LLM response** rather than returning an error:

- strip `tool_calls`
- set `finish_reason: "stop"`
- put a structured refusal in `content`: what happened, which rule, and (where the rule
  provides one) a remediation
- attach a machine-readable `llmshield` block: `{action, stage, rule_id, risk, evidence}`

The agent loop reads *"I can't do that because policy X"* and can respond to the user,
instead of throwing.

---

## 5. Workflow correlation

A `workflow_id` (`wf-` + 8 hex) spans a whole agent **turn**, not a single HTTP call. One
user prompt fans out across several round trips; all of their ingress, tool-gate,
tool-result-rescan and egress decisions share one id.

**The minting rule is based on the newest message's role:**

| Newest message role | Action |
|---|---|
| `user` | mint a NEW workflow id — *every run of a prompt is its own trace, identical re-runs included* |
| `tool` / `function` / `assistant` | keep the session's current id (a mid-turn continuation) |

This is dialect-agnostic: an Anthropic `tool_result` becomes role `tool` after
translation, so it continues correctly.

> **Design note.** An earlier heuristic based on counting user messages silently reused
> one id for every fresh prompt on a long-lived session, which made the console report
> all of a user's prompts as one workflow. Role-based minting is the fix; do not
> reintroduce a counting heuristic.

The id is returned as `X-LLMShield-Workflow` and stamped on the live feed, the
hash-chained ledger (part of the canonical hashed form), and the pre-ingress breaker and
budget events — so **every** trace shows the prompt that produced it.

---

## 6. Dialect translation

The engine speaks exactly **one canonical shape**: OpenAI chat-completions. A translation
layer maps Anthropic ⇆ OpenAI in both directions:

| Direction | What it does |
|---|---|
| Inbound request | Anthropic Messages body → `(model, messages, tools)` in canonical shape. System prompt lifted into a `system` message; `tool_result` content blocks become role `tool` messages. |
| Outbound response | Canonical completion → Anthropic Messages shape (`content` blocks, `tool_use`, `stop_reason`). |
| Outbound stream | Canonical OpenAI SSE re-framed **event by event** into Anthropic Messages SSE (`message_start`, `content_block_start/delta/stop`, `message_delta`, `message_stop`), with no buffering beyond one frame. |
| Upstream call | A team whose provider is Anthropic gets its canonical request translated out and the reply translated back. |

**Both dialect endpoints are thin wrappers over one shared guarded-chat function.** There
is zero guardrail duplication — this is what makes "the same policy applies to both
dialects" true rather than aspirational. Because the SSE re-framing is streaming rather
than buffered, the egress holdback cut still applies mid-stream on the Anthropic path.

**SDK gotcha to encode in the product:** the OpenAI SDK expects `base_url` to already
include `/v1`; the Anthropic SDK appends `/v1/messages` itself. So the portal returns
**two** URLs — `…/t/{team}/v1` and `…/t/{team}` — and the console shows whichever matches
the SDK the team will use.

---

## 7. Deterministic vs model-driven

| Capability | Implementation | Uses a model? |
|---|---|---|
| Policy engine | YAML → compiled predicates; dict lookups, allowlists, counters, sequence matching | No |
| PII detection | Regex + checksums (Tier 1); local NER (Tier 2, optional, offline) | Local ML only |
| Vault / tokenize | Session-scoped `{token → value}` map, string substitution both ways | No |
| Prompt injection | Tiered: regex → lexical similarity → LLM judge | **Tier 3 only** |
| Trust / breaker / budget | Arithmetic and sliding-window counters | No |
| Egress checks | Regex + vault lookups + fuzzy system-prompt match + tool-history cross-check | No |
| A2A capability | HMAC signing, set subset test, per-edge policy evaluation | No |
| Document access | Glob match + role membership | No |
| NL → policy | One constrained generation call, then self-verifying evals on the real engine | Yes (authoring path, off the request path) |

**The system never depends on a model being reachable.** If the judge is unconfigured or
down, the cascade stops at Tier 2 and says so.

---

## 8. State ownership

| State | Lifetime | Store | Keyed by | Rationale |
|---|---|---|---|---|
| Users, teams, governance, team policies, approvals | Durable | Postgres (JSON-file fallback) | user/team id | Configuration and the human decision record must survive restarts |
| Audit ledger | Process (append-only + hash chain) | In-memory list + parallel hash list | team + workflow + session | The tamper-evidence design is the point; persisting it is a documented later step |
| Telemetry (breaker window, decision feed, session trust snapshot) | Process, ephemeral | In-memory per team | team | Live *operational* state, not a record of truth — the ledger is the record |
| Session trust scores | Process | In-memory | `team:session` | Same |
| Tool trust | Process | In-memory per team | team + tool | Every decision behind a score is already in the ledger, so scores are reconstructable |
| Budget counters | Process | In-memory per team | team | Same |
| PII vault | Process | In-memory | session | Holds real PII; a TTL/encrypted store is the production upgrade |
| Compiled policy | Process cache | In-memory per team | team | Rebuilt on file mtime or overlay-version change |

**State the reference implementation kept in memory on purpose** — and the honest reason:
these are ephemeral operational values whose durable counterpart is the audit log.
Production upgrades are named explicitly (Redis for trust/vault, a real ledger store) but
are not required for correctness of the design.

---

## 9. Multi-tenancy

Isolation is structural at every layer:

| Layer | Mechanism |
|---|---|
| Routing | `/t/{team_id}/…` path scoping, and the gateway key must map to that exact team |
| Config | `team_governance`, `team_policies`, `team_approvals` are keyed and FK-cascaded on `team_id` |
| Ownership | Every team has exactly one owner account; a cross-owner read returns **404**, not 403 (do not confirm existence) |
| Live state | `TelemetryHub` / `BudgetHub` / `ToolTrustHub` are `team_id → object` maps; there is no global object to leak through |
| Trust | Keyed `team_id:session_id` |
| Ledger reads | `team_id` filter required by the console |
| A2A | `team_id` is inside the **signed** token payload, so a token minted for one tenant cannot verify under another |
| Admin | Exactly one cross-owner route, guarded, read-only, secret-free by construction |

---

## 10. Component inventory

```
engine/                      # NO http imports anywhere in this tree
  types.py                   # Verdict, EvaluationSession, AuditEvent, PolicyConfig, ToolCall
  pipeline.py                # GuardedPipeline: the stages, _apply_mode, _post
  detection/
    tier1.py                 # regex + checksum-gated entities + injection subtypes + egress leaks + flags
    checksums.py             # Luhn, Verhoeff, IBAN, ABA, NPI, SSN, GSTIN
    tier2.py                 # concept-normalized TF-IDF injection similarity
    attack_corpus.py         # the curated attack phrasings (Tier-2's knowledge)
    ner.py                   # optional local NER (Presidio/spaCy)
    tier3.py                 # sandboxed LLM judge over the ambiguity band
    large_context.py         # window geometry only
    bridge.py                # runs the tiers, fuses, produces the policy `detections` dict
    egress.py                # SQL/error-dump detector
  policy/
    schema.py fields.py validator.py merge.py compiler.py
    evaluator.py sequences.py doc_access.py loader.py generator.py cli.py
  vault.py trust.py tooltrust.py telemetry.py budget.py
  hitl.py a2a.py audit.py evals.py notify.py
control/
  store.py crypto.py auth.py tls.py policies.py
proxy/     main.py upstream.py dialect.py judge_client.py     # data plane (FastAPI)
portal/    app.py                                             # control plane (FastAPI)
ui/        React SPA
packs/     owasp.yaml nist.yaml eu_ai_act.yaml dlp.yaml a2a.yaml ...
evals/     corpora/*.jsonl  runner.py
baseline.yaml  guardrails.yaml  policy_set.yaml
```

**Tech stack.** Python 3.11+, FastAPI, uvicorn, httpx, Pydantic v2, PyYAML, psycopg 3,
bcrypt, PyJWT, cryptography. Optional: presidio-analyzer + spaCy for NER. Frontend: React
18, Vite 5, react-router-dom 6 — no UI or chart library.

---

## 11. Architectural rules to preserve

1. **No HTTP types in the engine.** The pipeline takes and returns plain dicts and
   strings. `stream_egress` yields strings; the proxy wraps them as SSE.
2. **One shell.** A second entry point (in-process wrapper, SDK) is not a feature, it is
   a second thing to keep honest. Do not add one.
3. **One mode gate.** Every verdict — including the ones no rule produced — passes
   through `_apply_mode`.
4. **One decision tail.** Every decision passes through `_post`.
5. **One detection path per signal.** Never keep a second, looser regex for something
   Tier 1 already detects; it will silently undo the precision fixes.
6. **Fail closed on unknowns**, and say which unknown it was in the evidence.
7. **Report unavailability.** A tier that did not run must never look like a tier that
   found nothing.
8. **Baseline always wins.** Merge order ends with the baseline overlay, and a weakening
   attempt is an error, not a warning.
