# 0001 — Engine contract and cross-cutting invariants

## Context

The engine (`src/llmshield/engine/`) must be testable on plain dicts,
independent of the transport in front of it (proxy today; anything else
later), and every later milestone plugs into stages built here. Retrofitting
the invariants below after stages exist is a large, error-prone refactor —
they are built in M1 even though M1 itself has nothing interesting to gate.

## Decisions

- **No HTTP types in the engine.** `engine/` never imports fastapi, httpx,
  starlette, or requests. The pipeline takes and returns plain dicts and
  strings; the proxy owns all transport concerns.
- **One mode gate.** Every verdict — including ones a stage decides without
  the rule engine (a PII `block`, a budget ceiling, a breaker lockdown) —
  passes through `GuardedPipeline._apply_mode`. In `monitor` mode this
  downgrades any non-allow verdict to `ALLOW`, records the withheld action on
  `Verdict.would_have`, and leaves risk/evidence intact. This is the reason a
  stage can never quietly escape monitor mode.
- **One decision tail.** Every verdict — including HITL resolutions —
  passes through `GuardedPipeline._post` exactly once, which updates session
  bookkeeping and appends one hash-chained audit event. "Every decision is
  recorded" is structurally true because there is exactly one path that
  records anything.
- **`Verdict.would_have` and `Verdict.relaxed_by` are first-class fields**,
  not strings parsed out of evidence. Monitor mode must be able to report
  the exact verdict it withheld; an auto-approved hold (future milestone)
  must be distinguishable from a deliberate non-enforcement.
- **Tamper-evident audit ledger.** `h_0 = "0"*64`, `h_i = sha256(h_{i-1} +
  canonical(event_i))`. Hashes live in a parallel list, never on the event
  itself (putting the hash on the event would change the canonical form it
  hashes over). `verify_chain()` reports the first index where the chain
  breaks.
- **Tenant isolation is structural.** Shared state is a `team_id -> object`
  hub (`AuditHub` here; every later hub — HITL waiters, PII vault — follows
  the same shape). There is no global instance of any of these, so
  cross-tenant leakage is impossible by construction, not merely prevented
  by a check.
- **Workflow correlation mints on the newest message's role.** `user` ->
  new workflow id (every prompt is its own trace, identical re-runs
  included); `tool`/`function`/`assistant` -> continue the session's current
  id. A counting heuristic was considered and rejected — it collapses every
  prompt on a long-lived session into one trace.

## Consequence for future milestones

Any new stage or side-effect (budget, breaker, A2A, tool trust) must route
through `_apply_mode` and `_post`. If a milestone's design tempts a shortcut
around either, that is a sign the design needs to change, not the invariant.
