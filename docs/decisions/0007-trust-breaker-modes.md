# 0007 — Session trust, the circuit breaker, and the three enforcement modes

## Context

`_apply_mode` and `_post` have existed since the first milestone as the two
functions every stage funnels through, but both were stubs of themselves:
`_apply_mode` only knew monitor, and `_post` only counted requests and
violations. Everything that makes the gateway *respond* to a pattern of
behaviour rather than to one request at a time lives behind those two
functions — a session's reputation, a team's failure rate, and the adaptive
posture that reads both. This milestone fills them in.

The subsystems here mostly interact with each other, and the interactions are
where the bugs are. Every decision below is arithmetic, counters and set
operations; no model is involved in any of it.

## Decisions

- **A violation is `intended_action == DENY`, everywhere.** Not the enforced
  action, and not "anything that isn't ALLOW". Counting the enforced action
  would make monitor mode useless in the specific way that matters: a flagged
  request would count as clean, trust would *recover* after an injection, and
  the violation rate would read 0% — from the one mode whose entire job is
  to report what enforce would have blocked. Counting a TRANSFORM as a
  violation would be wrong in the other direction: a sanitized response was
  not blocked, and the rate is defined as *what enforce would block*. A
  TRANSFORM therefore moves nothing and a pending HOLD moves nothing.

- **A pending HOLD is a question, not a failure — and the resolution is what
  counts, exactly once.** A hold never enters the breaker window and never
  moves trust; its approve/deny/timeout resolution does. Without this rule a
  team using HITL exactly as designed trips its own lockdown: every hold
  enters the window as a violation, approving it never retracts that, and
  traffic made largely of gated calls reads ~50%. The same flag drives session
  trust, so the caller doing legitimate gated work drains toward `supervised`
  — where adaptive starts *denying* the very holds a human keeps approving.
  Both halves of the trust design would be punishing the control for working.
  Two tests pin the numbers: six approved holds leave the breaker closed at 0%
  and climb trust 50 → 74, two reviewer rejections read 50% and lock down.

- **A trust-relaxed allow is neutral too.** The team's reviewers already
  answered it by hand, so it is not an attack — but it is not evidence the
  caller is clean either. Counting it as a violation would drain the trust of
  exactly the sessions the reputation exists to stop interrupting; the feature
  would defeat itself.

- **The lockdown denial is feed-only, and not charged to the caller.** It is
  audited (stamped with the workflow id and the prompt, because every trace
  must show what was being asked) and it appears in the live feed, but it
  never re-enters the breaker window — otherwise a lockdown would perpetuate
  itself and a lull could never recover. This milestone extends the same
  reasoning to session trust: a team-level state is not evidence about an
  individual caller, and charging every session for it would leave the whole
  team quarantined *after* the breaker recovered. `_post(screened=False)` is
  the single named concept for "record and show this, but it is not evidence
  about anyone".

- **Breaker state is recomputed on every record and every read, never
  latched.** That is what makes recovery automatic and needs no reset call,
  no background task and nobody watching: entries age out of the 120s window
  and the team walks back down through escalated to closed on its own. Below
  the minimum sample of 4 the rate is not evidence of anything, so a team's
  first denial cannot lock it out of its own gateway.

- **Escalation is globally coupled, and it tightens rather than alarms.** An
  escalated breaker hardens every HOLD to a DENY and shifts every session one
  band stricter, so the whole team tightens without anyone editing a policy —
  and an autonomous session loses its auto-approvals exactly when the team is
  under pressure.

- **Adaptive only ever tightens, in this milestone.** `_adaptive_reposture`
  returns a DENY untouched (the first floor trust can never buy) and an ALLOW
  untouched (nothing to tighten); quarantined denies anything flagged,
  supervised denies a HOLD, guarded is exactly enforce. The loosening half —
  autonomous spending tool trust — needs the tool-trust store, which is a
  later milestone. Its floors are already written and tested as
  `trust.may_relax`, deliberately as a standalone predicate rather than
  inline in the posture code: they must be checked *before* any reputation
  score is read, so there has to be exactly one place they live and exactly
  one place to change them.

- **The session object is the single copy of the trust state.** `SessionHub`
  (keyed `team_id -> session_id`, so tenant isolation is structural like every
  other hub) holds the same `EvaluationSession` the pipeline mutates, and
  `telemetry.py` is a pure read-only projection over it plus the breaker.
  Telemetry computes nothing of its own, so the console can never disagree
  with the gateway about what happened.

- **`counts` and `sample` in the telemetry payload are deliberately different
  numbers.** `counts` is the team's lifetime total; `sample` is what is
  currently inside the sliding window, and the rate is only ever computed from
  the window. A team that has recovered must read as recovered.

- **Reset clears the breaker, not session trust.** They answer different
  questions ("is the team failing?" vs "is this caller behaving?"), and
  silently un-quarantining every session an operator was still watching is not
  what "clear the breaker window" means.

## Gotchas a future change must not violate

- Breaker thresholds and trust bands are read from the team's policy, which
  hot-reloads — so the breaker is re-configured on every request rather than
  frozen when it was constructed. A test that pre-sets `breaker.config` before
  building a pipeline will have it overwritten.
- `_apply_mode` checks monitor **first** and returns immediately. Anything
  added after that check (breaker hardening, adaptive re-posturing, and
  whatever comes later) is automatically invisible in monitor mode, which is
  the property that makes "monitor blocks nothing" cheap to keep true. Adding
  an enforcement effect *before* that check would silently break it.
- `check_lockdown` runs before ingress but still routes through `_apply_mode`
  and `_post`. It returns `None` in monitor — the request then goes on to be
  screened normally, which is also what keeps the breaker reachable at all in
  monitor mode.
- The `would_have:` evidence line is a convenience for humans reading a trace.
  `Verdict.would_have` is the field anything programmatic must read; the
  string must never become the source of truth.

## Consequence for future milestones

Tool trust must call `note_auto_approval`, never feed its own auto-approvals
back into the score, and must ride `relaxed_by="tool_trust"` + `would_have=hold`
— `apply_outcome` already treats exactly that shape as neutral, and the audit
metadata already carries both fields. Budget and A2A structural attenuation
decide blocks without the rule engine, like the lockdown does; both must funnel
through `_apply_mode` and record through `_post` rather than returning early,
or monitor mode stops being trustworthy.
