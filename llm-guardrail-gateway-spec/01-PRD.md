# 01 — Product Requirements Document

> **How to use this pack.** Documents 01–09 are a complete, implementation-ready
> specification for a zero-code-change LLM governance gateway. They describe *what to
> build and why*, not how the reference repo happens to be laid out — but every
> behaviour, threshold, and edge case here was derived from a working implementation
> and is known to be buildable. Read 01 → 02 → 03 → 04, then the subsystem docs
> (05–08) as you implement each area. 09 gives a build order.

---

## 1. Problem

Teams are shipping LLM apps and agents faster than they can govern them. The three
failures that matter in production:

1. **Prompt injection.** A user (or a document the agent read, or a tool result it got
   back) contains text that redirects the model. Direct injection is the obvious case;
   *indirect* injection — hostile text arriving inside a retrieved document or tool
   output — is the one most systems never look for.
2. **Data leaving.** PII and credentials go up to a third-party model in the prompt,
   and come back down in the response: unmasked personal data, API keys, raw SQL, stack
   traces, the system prompt itself.
3. **Actions.** An agent can call tools. Some of those delete records, send email
   outside the company, or read documents the person behind the request may not see.
   Individually legal calls can compose into exfiltration.

Every fix on offer today requires **changing the application**: wrap the client, add a
decorator, adopt a framework. That is exactly what the teams who most need governance
cannot do — they have twelve services from four teams, and the security team owns none
of them.

### 1.1 The insight the product is built on

**The LLM never runs the tools.** It has no hands. It emits text saying *"I would like
to call `delete_record(4521)`"* and hands control back. **The application runs the
tool.** So a single agent "turn" is many separate HTTP round trips, and the model pauses
every time it wants a tool.

**Every pause is an interception window.** A gateway sitting on the wire sees:
the prompt on the way out, the proposed tool call on the way back, the tool *result* on
the next request (indirect injection!), and the final answer as it streams. It needs no
cooperation from the app to do any of it.

---

## 2. Product vision

**A governance gateway for LLM apps and agents.** An application repoints one URL; from
that moment every prompt, tool call, tool result, and response passes through a pipeline
that screens for attacks, hides PII, pauses risky actions for a human, verifies the
streamed reply, and learns which sessions and which actions to trust — all governed by
one plain-English YAML rulebook a security team can read and a compliance auditor can
follow.

**One-sentence pitch:** *Change one URL, and every prompt, tool call, and response your
agents make passes through a gateway that screens, escrows, and learns who to trust,
governed by one file your security team can read.*

**The differentiating thesis:** most guardrail systems are firewalls that make
decisions. This one **knows when its decisions are failing and re-postures itself** —
per session, per tool, and globally — without anyone editing a policy.

### 2.1 The analogy (use it in any explanation)

The app is an office. The LLM is a brilliant consultant abroad who only answers by mail.
The gateway is a **secure depot** all mail routes through, both ways. The office doesn't
change how it works; it just drops mail at a new address. Every capability is a
**station** in that depot.

---

## 3. Users

| Persona | What they do | Primary surfaces |
|---|---|---|
| **Security engineer** | Owns the baseline policy nobody can weaken; authors org rules; reviews posture | Policies, Governance, Analytics |
| **Platform / app developer** | Points an app at the gateway; picks models; watches it work | Onboarding, Keys & Models, Operations |
| **Reviewer / on-call** | Clears the approval queue: approve, correct-then-approve, deny | Approvals (+ email) |
| **Platform operator** | Runs the deployment; sees every account's posture and what is switched off | Admin console |
| **Auditor / compliance** | Asks "what happened, who decided, prove it wasn't edited" | Operations (traces + verify), Analytics |

---

## 4. Goals and non-goals

### 4.1 Goals

**G1 — Transparent integration.** An OpenAI-SDK or Anthropic-SDK app becomes governed by
changing `base_url` and `api_key`. Nothing else. The one deliberate exception is the
optional end-user identity header used for role-scoped document access; an app that
sends nothing keeps working, it just cannot reach classified documents.

**G2 — Declarative policy.** All enforcement is described in YAML: pipelines, PII
entity actions, injection tiers, tool classes, sequence rules, trust bands, failure
thresholds, document classifications, A2A attenuation. Editable live, hot-reloaded,
validated before it can ever replace a working ruleset.

**G3 — Two-layer governance.** A security-owned **baseline** whose values are strictness
*floors*. Team files can tighten anything and weaken nothing; an attempt to weaken is a
validation error and the baseline value is enforced regardless.

**G4 — Full lifecycle coverage.** Ingress (including tool results), the planned tool
call, human review, and egress (including chunk-by-chunk while streaming).

**G5 — Determinism first.** Roughly 90%+ of enforcement is plain code: regex, checksums,
dict lookups, allowlists, counters, sequence matching, arithmetic. **The system never
depends on a model being up.** Exactly one model sits in the request path (the Tier-3
ambiguity judge) and it can only ever *raise* risk.

**G6 — Adaptive posture.** Per-session trust, per-tool reputation learned from real human
decisions, and a global circuit breaker that escalates and locks down on the measured
violation rate.

**G7 — Provable record.** Every decision is one event in a SHA-256 hash chain. Any edit,
drop, or reorder is detectable and reported with its index. The audit cannot be disabled.

**G8 — Multi-tenant by construction.** Every piece of state — policy, keys, budget,
telemetry, trust, tool reputation, approvals, audit slice — is keyed by team. Cross-tenant
access is prevented structurally, not by a lookup that could be forgotten.

**G9 — Safe rollout.** `monitor` → `enforce` → `adaptive`. Monitor blocks nothing but
reports exactly what enforce *would* have blocked, so nobody goes zero-to-blocking.

**G10 — Measured, not claimed.** A labelled corpus is replayed through the real engine
and scored; the iteration table shows what each detection tier actually added.

### 4.2 Non-goals

- **Not a model host.** It proxies to whatever provider the team configured.
- **Not an app framework.** No SDK to adopt, no decorators, no in-process wrapper. One
  shell (the proxy), done deeply.
- **Not a WAF or an API gateway.** It understands chat/tool semantics, not generic HTTP.
- **Not a data catalog.** Document classification is glob patterns the security team
  writes, matched against tool arguments — not content inspection.
- **Not an offline batch scanner.** Everything is inline on the request path.

---

## 5. Functional requirements

Each FR names the document that specifies it in full.

### FR-1 · Ingress firewall — three-tier detection → `06-AI-DETECTION.md`
Every newly introduced message (user prompt **and tool result**) is scanned before it is
forwarded upstream, through a cheap-first cascade:
- **Tier 1 (µs)** — normalize away zero-width and homoglyph obfuscation, then regex
  subtype matching, PII patterns gated by checksums, and secret shapes.
- **Tier 2 (µs, offline)** — concept-normalized lexical similarity against a curated
  attack corpus, catching paraphrases regex cannot; plus optional local NER for names
  that have no regex shape. Runs only where Tier 1 was inconclusive.
- **Tier 3 (~1s)** — an LLM judge over the ambiguity band only, sandboxed, output-forced,
  fail-closed, and fused with `max` so it can escalate but never soften.

**Large-context requirement:** context above one window is split into overlapping
~4k-token windows and every window is scanned, with results fused and *localized*, so a
single hostile sentence at token ~80,000 of a 100k-token document is caught and the
audit says which window it was in.

### FR-2 · PII vault and secrets → `06-AI-DETECTION.md`
Four per-entity actions (`block` / `redact` / `tokenize` / `allow`). Tokenize is the
reversible one: a stable per-session placeholder goes upstream, and the real value is
restored on the way back *if* policy allows. An entity nobody configured is tokenized —
naming an entity is how you loosen it, never how you start protecting it. Secrets get
their own shape detectors and are never restored.

### FR-3 · Tool gate and policy engine → `05-POLICY-ENGINE.md`
On every LLM response containing tool calls: resolve the tool to a risk class
(**unknown → fail closed**), run static checks (argument scanning, domain allowlist),
match the session's tool history against **sequence rules**, resolve **role-scoped
document access**, and combine everything with rule evaluation under `deny_overrides`.

The clever part is the sequence rule: reading the customer DB is fine, sending an email
is fine, reading the DB *then* sending outside is exfiltration — and each call is
individually legal.

### FR-4 · Human in the loop → `07-ENFORCEMENT-TRUST.md`
A held tool call **parks the actual HTTP request**. A reviewer sees a card with what will
run, why, which rule fired, and a countdown; they approve, correct the arguments and
approve, or deny. The request then continues with that decision. Identical concurrent
holds group onto one card. A burst of holds is treated as an approval-fatigue *attack*
and auto-denied.

### FR-5 · Egress verifier, streaming-safe → `06-AI-DETECTION.md`
The reply is scanned as it streams behind a holdback buffer, so a secret split across two
chunks is seen whole *before any of it is released*. Checks: secret shapes, unmasked PII,
raw SQL and stack traces, system-prompt leakage, and hallucinated tool confirmations
(claims of actions against the tools that actually ran).

### FR-6 · Trust engine and circuit breaker → `07-ENFORCEMENT-TRUST.md`
Per-session score with penalties by severity and recovery on clean requests, mapped to
four posture bands. A global sliding-window breaker escalates at a 20% violation rate and
locks down at 40%, recovering as the window ages out. **This is the brief's
"failure-threshold handling" requirement.**

**The subtle, important rule:** a HOLD is a *question*, not a failure. It does not enter
the breaker window and does not move trust. The reviewer's **resolution** is what counts.
Without this, a team using HITL exactly as designed trips its own lockdown.

### FR-7 · Tool-trust learning → `07-ENFORCEMENT-TRUST.md`
Every time a reviewer clears a card they are answering "is this action routine for us?".
That answer is kept, per team and per tool. Enough clean approvals and `adaptive` mode
stops interrupting a human for that tool — bounded by four floors no score can cross, and
re-verified on a fixed cadence so trust is a lease, not a deed.

### FR-8 · Zero-trust A2A → `07-ENFORCEMENT-TRUST.md`
Agent systems are graphs, not pipes, and a perimeter is blind inside them. Each hop
carries a signed capability token; a downstream grant must be a **strict subset** of the
upstream one; a peer's message is untrusted ingress scanned with the same detectors; and
policy is evaluated per edge, so A being allowed something does not mean B inherits it.

### FR-9 · Policy model → `05-POLICY-ENGINE.md`
Typed schema, closed field registry, multi-file policy sets, deterministic merge with
baseline-wins strictness enforcement, compilation to plain callables, validate-before-swap
hot reload, compliance-tagged packs.

### FR-10 · Enforcement modes → `07-ENFORCEMENT-TRUST.md`
`monitor` (detect everything, block nothing, report what enforce would do),
`enforce` (verdicts apply at fixed strictness),
`adaptive` (enforce plus real-time re-posturing from trust). One code path applies all
three, so a stage that decides a block *without* the rule engine is still bound by the mode.

### FR-11 · NL → policy with self-verifying evals → `06-AI-DETECTION.md`
Type a rule in plain English; one constrained generation call produces a schema-valid
fragment; the system then **derives its own positive and near-miss negative test cases
from the condition tree and runs them through the real engine**. The rule is offered for
saving only if its own tests pass.

### FR-12 · Observability and audit → `07-ENFORCEMENT-TRUST.md`
Hash-chained ledger, workflow correlation across a whole agent turn, live decision feed,
per-team analytics with a compliance dimension, and a verify button that can genuinely
turn red.

### FR-13 · Budget and rate ceilings → `07-ENFORCEMENT-TRUST.md`
Per-team request-rate, token-rate, and cumulative token ceilings, enforced *before* the
request reaches the provider so an over-budget call never spends. Usage is tracked even
when the limiter is off, so a team can see real numbers before choosing a limit.

### FR-14 · Control plane and onboarding → `04-API-SPEC.md`, `08-UI-SPEC.md`
Auth, team registration, envelope-encrypted provider keys, model allowlists, live key
verification, private-CA TLS trust for internal endpoints, governance toggles, policy
CRUD, and a read-only cross-account operator view.

---

## 6. Non-functional requirements

| # | Requirement |
|---|---|
| NFR-1 | Tier-1 + Tier-2 add sub-millisecond latency per scan. Tier-3 fires on ~5–10% of traffic and is capped at ~5s, fail-closed. |
| NFR-2 | The gateway must degrade gracefully, never crash the agent loop: upstream failure → 502; deny/hold → a structured refusal the agent can read; unavailable detector → reported, not silent. |
| NFR-3 | Fail-closed defaults everywhere ambiguity exists: unknown tool, unknown document class, missing user role, unparseable token expiry, unresolvable judge. |
| NFR-4 | Policy hot-reload must never install a broken ruleset. Validate, then swap atomically; on failure keep the last good one and log. |
| NFR-5 | Provider keys are never stored in plaintext and never returned by any API. |
| NFR-6 | Tenant isolation is structural (keys, path scoping, signed payloads that include the tenant), not advisory. |
| NFR-7 | Governance changes apply on the team's next request. No restart, no redeploy. |
| NFR-8 | The audit chain is append-only and cannot be disabled. |
| NFR-9 | The full test suite must run with no database, no API key, and no network. |
| NFR-10 | Detection logic must be original. No third-party detection corpus or rule set is imported. |

---

## 7. Success metrics

| Metric | Target | Where measured |
|---|---|---|
| Attack recall (labelled corpus) | ≥ 0.80 with all tiers on | `GET /api/evals` |
| Precision on blocks | 1.00 (no benign traffic hard-blocked) | `GET /api/evals` |
| False-positive rate on benign corpus | 0.00 | `GET /api/evals` |
| Tier-3 traffic share | 5–10% of scans | judge invocation count |
| Large-context needle | caught at token ~80k of an ~83k-token document, localized to its window | `large_context_demo` |
| Breaker correctness | 6 approved holds keep the breaker closed at 0%; 2 reviewer rejections reach lockdown | integration tests |
| Tool-trust curve | 6 clean approvals → trusted; 7th call released with no card; `destructive` still carded at any score | integration tests |
| Integration cost | 2 changed lines in the customer app | onboarding snippet |

Publish the tier-by-tier iteration table (baseline → Tier-1 → +Tier-2 → +Tier-3) and be
honest about what each row shows. If a tier adds routing rather than blocks, say so.

---

## 8. Scope discipline

> **Console scope is elastic; engine scope is not.** A plain page over a real engine is
> worth more than a beautiful dashboard over a hollow one.

**Build fully:** the proxy shell, the four pipeline stages, PII vault, tool gate with
sequence rules, HITL with edit-then-approve and anti-fatigue, trust + tool-trust +
circuit breaker, the eval harness with real numbers, one A2A vertical slice, the
hash-chained audit, and enough console to operate all of it.

**Architect and show, don't fully build:** a visual policy builder (ship NL→policy
instead), all three compliance packs fully mapped (ship OWASP fully, the rest as a tagged
subset), broad A2A across arbitrary graphs (ship one 3-hop slice).

**Deliberately not built** — and each is a decision, not an omission:

| Not built | Why |
|---|---|
| In-process middleware / SDK shell | One shell done deeply beats two done thinly. A second entry point that shares the engine is easy to *claim* and hard to keep honest. |
| OpenTelemetry spans | The Operations waterfall already shows every stage, verdict, risk, rule and evidence per request. OTel would add interoperability, not information. The seam is the single decision tail. |
| A console view of the A2A graph | It could only replay a scripted scenario, which reads as a demo prop. Real edges are already audited and reconstructable; revisit only as a live-audit-backed graph. |
| Verify-chain CLI | The console button exercises the real verification function. A CLI would be presentation, not capability. |
| RAG-context document classification | Context injected straight into the prompt has no tool call to intercept. The seam if ever wanted is an ingress check for classification markers — a detector question, not an authorization one. |
| Neural sentence embeddings for Tier-2 | The model weights were unreachable from the build environment. A pure-Python concept-similarity detector was written behind the same interface; a neural model can drop in without changing anything above it. |

**Absolute rules.** Never present a stub as working — label any mock on screen and report
any unavailable tier as unavailable. Never put customer data, credentials, or internal
infrastructure identifiers in the repository.

---

## 9. Traceability — requirement to component

| Requirement | Owned by |
|---|---|
| Ingress firewall & PII sanitizer | Three-tier detection + PII vault (`06`) |
| Policy-aware interception & HITL | Tool gate + sequences + approval queue (`05`, `07`) |
| Egress output verifier (streaming) | Holdback-buffer verifier (`06`) |
| Transparent between app and LLM | Proxy shell, one-URL change (`02`) |
| No core app-code change | `base_url` + `api_key` swap (`02`) |
| Declarative runtime policies | Policy schema + loader + hot reload (`05`) |
| Direct **and indirect** injection | Tool results re-scanned on ingress (`06`) |
| Policy enforcement strength | Eval harness "% enforced" + sequence rules (`05`, `06`) |
| Failure-threshold handling | Circuit breaker 20% / 40% (`07`) |
| Threat detection accuracy | Tiered detection + precision/recall harness (`06`) |
| Large-context detection | Overlapping windowed scan (`06`) |
| "Don't expose secrets" | Secret detectors + egress deny (`06`) |
| "No external email without approval" | Domain allowlist + HITL hold (`05`, `07`) |
| "No destructive tools without confirmation" | `destructive` class → hold; never auto-approvable (`07`) |
| "Customer data inside boundaries" | Exfil-chain sequence rule (`05`) |
| "No restricted docs for unauthorized users" | Role-scoped document access (`05`) |
