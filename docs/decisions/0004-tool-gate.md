# 0004 — Tool gate: class resolution, sequences, document access

## Context

The tool gate is the first stage where a single call's outcome depends on
more than one evaluator (rule engine, class gate, document access, sequence
matcher), and where history across separate HTTP requests matters.

## Decisions

- **Class resolution: registry -> keyword heuristic -> `default_class`.** A
  class with no `ToolClassSpec` at all is a fail-closed deny
  (`tool-class:<c> has no policy`) — an unregistered, unclassifiable tool
  must never default to allow. The heuristic matches whole name tokens
  (see 0002) to avoid substring false positives.
- **Risk is a property of the class, not the configured action.** A fixed
  table (`read 0.3, write 0.5, destructive 0.9, external_egress 0.7,
  unknown 0.6`) reports the inherent danger of a class regardless of
  whether the team's policy allows, holds, or denies it — risk and action
  are deliberately decoupled.
- **An approved domain allows at *half* the class's risk**, not zero — the
  call is still worth a lower-confidence record, not treated as risk-free.
  A domain present but not on the list still falls through to the normal
  class action, just with an evidence line recording the miss.
- **Sequence matching is stateless.** Every evaluation re-matches the
  ordered history rather than tracking a cursor, so hot-swapping a policy
  mid-session can never corrupt an in-progress match. The *last* step must
  match the call being evaluated right now; earlier steps are an ordered,
  possibly-gapped subsequence of prior history within the configured
  window. Canonical rule: `read+customer_data -> external_egress` = deny
  (the exfiltration chain — each call alone is legal).
- **Document access is rule-free by design.** A team that classifies
  documents is protected whether or not anyone remembers to author a rule.
  Classification reads the call's *argument values* (glob match, never
  fetched content — fetching first to classify would be the exact thing
  being prevented). Fails closed twice: no `X-LLMShield-User-Role` header
  denies (naming the header in the evidence), and a classification with no
  `access` list configured is readable by nobody. Authorized reads are
  audited too, not just denials — "who read this" must be answerable.
- **Combination is strongest-action-wins across four independent
  evaluators** (rule engine, class gate, document access, sequence
  matcher), all reading the same enriched context
  (`tool.class`/`tool.target_domain`/`document.*`/`history.*`), built once
  per call before any of them run.
- **Strictest verdict wins across a batch of tool calls in one response**,
  but **every attempted call is appended to session history regardless of
  its own verdict** — a denied call must still count as history for a later
  request's sequence matching, or a policy could be defeated by making the
  first (denied) call of a chain "invisible."

## Consequence for future milestones

HITL (M5) hooks in exactly where a `HOLD` verdict comes out of this
combination — the tool gate itself does not need to know whether a hold
gets resolved by a human or a timeout.
