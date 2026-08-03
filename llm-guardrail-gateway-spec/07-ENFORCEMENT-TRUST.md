# 07 — Enforcement, Trust, HITL, Budget, A2A, Audit

Everything in this document is deterministic: arithmetic, counters, set operations, HMAC.
No model is involved in any decision here.

---

## 1. Enforcement modes

Three modes, and **one code path applies all three**. That single gate is the reason a
stage which decides a block *without* the rule engine (a `pii: block` entity, a budget
ceiling, a breaker lockdown, A2A structural attenuation) is still bound by the mode.

```python
async def _apply_mode(session, verdict, tool=None) -> Verdict:
    if mode == "monitor":
        return _observe_only(verdict)                    # nothing is ever blocked
    if verdict.action == HOLD and breaker_escalated:      # enforce + adaptive
        verdict.evidence.insert(0, "breaker_escalated:hold→deny")
        verdict.action = DENY
    if mode == "adaptive":
        verdict = _adaptive_reposture(session, verdict, tool)
    return verdict
```

### 1.1 monitor — detect everything, block nothing

`_observe_only` downgrades **any** non-allow verdict to ALLOW, records the intended verdict
on `would_have`, and prepends a `would_have:` evidence line.

**`action=allow` + `would_have=deny` is the WARN state.** It is a first-class field, not a
string parsed out of evidence, because the console renders it and analytics counts it.

Two things monitor must get right or it is useless:

1. **Its numbers must be honest.** Violations are counted from `intended_action`, not from
   the downgraded action. Before this fix, a flagged request in monitor counted as *clean* —
   trust *recovered* after an injection and the violation rate read 0%, which defeats the
   one job monitor has. Counting it changes no behaviour (nothing is enforced in monitor,
   and the breaker's own effects are downgraded by the same gate) but it makes the rate
   real. It also makes the breaker *reachable* in monitor, which is why the lockdown check
   takes the mode.
2. **Its analytics must distinguish the two rates.** `violation_rate` = what enforce would
   block. `enforced_rate` = what was actually blocked (0 in monitor). Reporting only one
   hides the finding.

### 1.2 enforce

Verdicts apply as written, at fixed strictness. The normal production posture.

### 1.3 adaptive — enforce plus real-time re-posturing

**Two scores answering two different questions:**

| Score | Question | Source |
|---|---|---|
| Session trust | "Is this caller behaving?" | Detectors, per session |
| Tool trust | "Is this action routine for this team?" | **Human reviewers**, per team + tool |

The session's band sets the posture:

| Band | Score | Behaviour |
|---|---|---|
| quarantined | < 15 | Isolated: anything flagged (HOLD **or** TRANSFORM) → DENY |
| supervised | 15–39 | HOLD → DENY (too untrusted to spend a reviewer on) |
| guarded | 40–79 | Exactly enforce |
| autonomous | ≥ 80 | Same, plus it may spend tool trust |

**Two floors trust can never buy:** a DENY is never relaxed, and a high-risk HOLD is never
relaxed (relax ceiling 0.8). With the shipped class risks, `destructive` (0.9) and
`external_egress` (0.7) therefore always reach a human under the default policy.

**Global coupling.** An ESCALATED breaker shifts **every** session one band stricter, so
escalation tightens the whole team without anyone editing a policy — and an autonomous
session loses its auto-approvals exactly when the team is under pressure.

An auto-approval is recorded as `would_have: hold` and `relaxed_by: tool_trust`, so a
decision no human saw is never invisible.

---

## 2. Session trust

| Parameter | Value |
|---|---|
| Range | 0–100, clamped |
| Starting score | 50 |
| Key | `team_id:session_id` (tenant-isolated) |
| Penalties | low 5 · medium 15 · high 30 · critical 50 |
| Recovery | +2 per clean request |
| Severity from risk | ≥0.9 critical · ≥0.75 high · ≥0.5 medium · else low |

Bands: autonomous ≥80 · guarded ≥40 · supervised ≥15 · quarantined below.

### 2.1 What moves the score (`_post`)

```python
intended  = verdict.intended_action            # what the POLICY wanted
relaxed   = verdict.relaxed_by is not None
pending   = intended == HOLD and not relaxed
violation = intended == DENY

if violation:                                  → penalty, violation_count += 1
elif action == ALLOW and not relaxed and not pending:  → recovery
# a pending hold and a trust-relaxed allow move nothing
```

Three cases, each deliberate:

- **A violation** costs trust in proportion to severity.
- **A pending HOLD is neutral.** See §4.1 — it is a question, not a failure.
- **A trust-relaxed allow is neutral.** The team's reviewers already answered this by hand,
  so it is not an attack — but it is not evidence the caller is clean either. Counting it
  as a violation would drain the trust of exactly the sessions the reputation exists to
  stop interrupting, until they hit `supervised` and got denied outright. **The feature
  would defeat itself.**

---

## 3. Circuit breaker

Per team, in-memory, sliding window over *screened* decisions.

| Parameter | Default |
|---|---|
| Window | 120 s |
| Minimum sample | 4 decisions |
| Escalate | violation rate ≥ 20% |
| Lockdown | violation rate ≥ 40% |
| Feed ring buffer | 200 events |

States: `closed` → `escalated` → `lockdown`, recomputed on every record and every read, and
**recovering automatically** as old entries age out.

| State | Effect |
|---|---|
| escalated | Every HOLD hardens to a DENY; every session sits one band stricter |
| lockdown | Deny-all for the team, checked **before** ingress |

**The lockdown denial is feed-only** — it is shown in the live feed but never fed back into
the window. Otherwise lockdown would perpetuate itself and a lull could never recover.
It **is** written to the durable ledger (stamped with the workflow id and the user prompt),
because it is a real decision and every trace must show its prompt.

In monitor mode the lockdown is recorded as a `would_have` and the request proceeds to be
screened normally.

**This is the brief's scored "failure-threshold handling" requirement, implemented as pure
arithmetic — no ML anywhere in it.**

### 3.1 Telemetry surface

Per team: breaker state + rate + window size + sample + thresholds; counts; the freshest
20 session trust snapshots; the most recent 60 decision events. Plus a reset endpoint.

---

## 4. HITL — human in the loop

### 4.1 The rule that makes HITL usable: a HOLD is a question

**The bug this fixes is not hypothetical.** A team using HITL exactly as designed tripped
its own LOCKDOWN: every hold entered the breaker window as a violation, and a reviewer
approving it never retracted that — so traffic made largely of gated calls read ~50%
(two approved holds = 2 violations in 4 decisions). The same flag drives session trust, so
a caller doing legitimate gated work also drained toward `supervised`, where adaptive
starts *denying* the very holds a human keeps approving. Both halves of the trust design
were punishing the control for working.

**The judgement, written down** — the brief scores *"how the system responds when the
**failed-enforcement** rate crosses a threshold"* and *"% of policies **enforced vs
failed**"*. A hold a human approved failed nothing; it is the gateway deferring to a person
and not yet knowing the answer. Therefore:

| Event | Breaker window | Session trust |
|---|---|---|
| HOLD issued | **not counted** (pending) | **no change** |
| Resolution: approved | counted as clean | recovery |
| Resolution: denied | counted as violation | penalty |
| Resolution: timeout | counted as violation | penalty |

**Exactly one window entry per gated call** — the hold asks, the resolution answers.
Counting both would halve the measured rate of a call that was genuinely rejected.

A timeout counts as a violation because the call *was* blocked (the hold default-denies).
That it was blocked by nobody looking rather than by someone deciding is the queue's
problem, and a pile of them escalating the breaker is the correct alarm.

**This does not blind the breaker.** The obvious attack — flood holds to sit under the
threshold — is already owned by the anti-fatigue guard (§4.4): past the threshold the burst
is auto-**denied**, and those denials count. A DENY at any other stage is unaffected.

### 4.2 The inline hold

```
tool gate returns HOLD
  → anti-fatigue check (flood → auto-deny, no card)
  → fingerprint the call; an identical pending hold GROUPS onto that card
  → otherwise create an approval row (status pending, timeout_at set)
  → optional email notification (fire-and-forget, off the event loop)
  → PARK on an asyncio.Event keyed by approval_id, with the timeout
  ← reviewer approves / edits+approves / denies  → the event fires
  → re-read the row; if still pending after the timeout, mark it "timeout"
  → record tool trust from the human's decision
  → record the hold RESOLUTION (trust + breaker + audit)
  → approved: release the (possibly edited) tool_calls
    denied/timeout: degrade to a structured refusal
```

The **actual HTTP request stays open**. This is what makes it a true interception rather
than a fire-and-forget notification: the agent cannot proceed, because its own call has not
returned yet.

Timeout: per-team `hitl_timeout_seconds` (5–3600, default 120), with an env fallback.

### 4.3 Edit-then-approve

The reviewer may correct the arguments before approving — fix the record id, narrow the
recipient. The pre-edit calls are preserved in `original_tool_calls` with an `edited` flag,
so the history shows exactly what the human changed. It is also a **weaker trust signal**
than a clean approval (§5).

### 4.4 Anti-fatigue

Two mechanisms, both required.

**Grouping.** `hold_fingerprint(tool_calls)` = SHA-256 (first 16 hex) of canonical JSON of
`[[name, args], …]`, **excluding provider-minted call ids** (random per call — they would
split every group). An identical still-pending hold attaches to the same card and bumps
`group_count`; the waiter map refcounts a shared Event so **one reviewer decision wakes and
releases every request parked on that card**. Edit-then-approve is safe here because
grouped holds have byte-identical arguments.

**Flood guard.** A per-team sliding window of hold timestamps. A hold beyond the threshold
(default **8 in 60 s**) is auto-**DENIED pre-queue**:

- no card is created — *the reviewer's queue stays readable, which is the entire point*
- the app gets a structured refusal (`rule_id: hitl-approval-flood`)
- the denial is recorded as a **violation into the breaker window**, so a sustained flood
  escalates CLOSED → ESCALATED → LOCKDOWN. In ESCALATED, holds harden to denies — **the
  flood self-extinguishes**
- a ledger event is written

Below the threshold the guard is O(1) arithmetic before card creation and normal flow is
untouched.

**Why this is a real control, not a nicety:** approval fatigue is the documented way HITL
fails. Drown a reviewer and they rubber-stamp, and a rubber-stamped queue is not a control.
Treating a burst as an *attack* rather than a workload is the correct posture.

### 4.5 Notifications

Optional per-team email when a call is held. Stdlib SMTP, sent off the event loop so a slow
server never stalls the parked request. Supports STARTTLS and implicit TLS (port 465 —
prefer it behind corporate middleboxes that reset the STARTTLS upgrade), retries a few
times with backoff on transient failure, and the body **mirrors the reviewer's card**:
what it wants to do (one readable `name(arg=value)` line per call), why it paused, the rule
and risk, the triggering user prompt, the team, and the auto-deny time.

---

## 5. Tool trust — learning from the reviewer

Session trust asks *"is this caller behaving?"*. This asks *"is this ACTION routine for
this team?"* — and it is the only part of the engine whose input is a **human's judgement**
rather than a detector's.

The reviewer already tells us, every single time they clear a card, that a call was fine.
Throwing that away is what makes the 200th identical `send_email` interrupt someone exactly
like the 1st.

### 5.1 The curve (per team, per tool)

| Event | Delta | Why |
|---|---|---|
| New tool | **0 — untrusted** | Nothing is routine until a human says so, so the *first* call to anything always reaches a reviewer |
| Approve | **+12** | A human looked and said yes |
| Edit-then-approve | **+4** | A human had to **correct** it, so it earned less |
| Deny | **−30** | Earned slowly, lost fast |
| Timeout | **0** | Nobody looked; the absence of a judgement is not a judgement |

Trusted at **70** ⇒ six clean approvals, or ~18 edited ones. Score clamped 0–100. Bands:
trusted ≥70 · learning ≥30 · untrusted below.

### 5.2 The four floors (checked *before* the score is read)

So nothing can accumulate past them:

1. **`destructive` never auto-approves at any score.** The brief requires human confirmation
   for destructive tools, so this is a **policy floor, not a heuristic** — `delete_record`
   reaches a person on its 1st call and its 1000th. It is also what stops an attacker
   farming reputation on benign calls to unlock a malicious one.
2. Risk > 0.8 is never relaxed.
3. The session must not be distrusted (supervised/quarantined still deny) — **both scores
   must agree**.
4. An ESCALATED breaker suspends all of it.

Plus: only the **tool gate** can spend tool trust (ingress and egress holds have no tool to
attribute), and a hold with no attributable tool is never relaxed.

### 5.3 Trust is a lease, not a deed

A trusted tool stops producing cards, so the reviewer would never see it again and could
**never take the grant back** — and a tool whose behaviour drifts (an integration rewritten
under the same name) would keep a reputation earned on evidence that no longer applies.

After **10 consecutive unattended calls** the next one is held again; any human decision
resets the counter. The cadence is **fixed rather than sampled**, so it is deterministic and
auditable.

### 5.4 Only humans move the score

An auto-approval calls `note_auto_approval` (incrementing `auto_approvals` and
`since_review`), **never** `record`. Otherwise the first six approvals would bootstrap a
tool to permanent autonomy: trust → auto-approve → more trust → …

`decisions` (the human-decision count shown in the console) deliberately excludes
auto-approvals: those are the score being **spent**, not evidence for it.

### 5.5 Nothing is invisible

An auto-approval rides `relaxed_by="tool_trust"` + `would_have=hold` → ledger metadata plus
an evidence line naming the tool and its score. The API reports `spending` so the console
can say whether the current mode actually acts on the reputation — it must not imply holds
are being skipped when they are not.

**Acceptance:** six real approvals of `send_email` → 12·24·36·48·60·**72 trusted**; the 7th
call produces **no card** and is released with `auto_approvals=1` while `approvals` stays 6
(the score is never fed back). The same six approvals on `delete_record` → 72 trusted →
the 7th call **still shows a card**.

---

## 6. Budget and rate limiting

Per team, in-memory, tenant-isolated.

| Ceiling | Semantics |
|---|---|
| `max_requests_per_min` | Rolling 60 s request-rate |
| `max_tokens_per_min` | Rolling 60 s token-rate |
| `token_budget` | Cumulative token cap |

0 on any ceiling means unlimited. Gated by a `budget_enabled` toggle.

**Enforcement is deterministic and pre-upstream.** The pre-flight check runs before
forwarding, so an over-budget request **never spends provider tokens**:

```
if max_req and requests_in_window >= max_req:                       → deny
if max_tok and tokens_in_window + est_prompt > max_tok:             → deny
if cum_cap and total_tokens + est_prompt > cum_cap:                 → deny
```

Only **prompt** tokens are known pre-flight; gating on them is the conservative, correct
choice — never over-spend to *discover* you are over budget. Completion tokens fold into
later windows.

**Usage is always tracked, even with the limiter off**, so a team can see real numbers
before choosing a limit. Real provider `usage` is preferred; a ~4-chars/token estimate is
the fallback for mock or usage-less upstreams. A blocked request is still counted (it
consumed screening) and marked blocked. Per-minute buckets are kept for the chart, bounded
to ~2 hours.

Monitor mode observes a breach as a WARN instead of blocking, and either way a ledger event
is written with the workflow id and the prompt.

---

## 7. A2A — per-edge governance for agent graphs

**Modern agent systems are graphs** (orchestrator → sub-agent → vendor agent → tool), not
pipes. A single perimeter wall is blind inside the graph, so **trust must not transit an
agent hop**.

### 7.1 Capability tokens

```python
@dataclass
class CapabilityToken:
    team_id: str; agent_id: str; capabilities: set[str]
    issued_at: str; expires_at: str      # ISO-8601 UTC, second precision, "…Z"
    signature: str                       # HMAC-SHA256 hex
```

- The signed payload is canonical JSON with **sorted keys and sorted capabilities**, and it
  **includes `team_id`** — so a token minted for one tenant can never verify under another.
  **Tenant isolation is structural, not a lookup that could be forgotten.**
- Second-precision UTC timestamps so the payload round-trips byte-for-byte through
  serialization; otherwise a re-serialized token would fail its own signature.
- `is_expired()` **fails closed**: an unparseable expiry counts as expired.
- Signature comparison is constant-time.
- The signing secret lives only in the data plane.

### 7.2 Per-edge evaluation

```
verify_and_attenuate(upstream_token, to_agent, requested_scopes, team_id):
    signature invalid                → deny "invalid_signature"
    token.team_id != team_id         → deny "cross_tenant_token"
    expired                          → deny "expired_token"
    requested - upstream.capabilities ≠ ∅ → deny "capability_escalation" (+ denied_scopes)
    otherwise → mint an attenuated CHILD token for to_agent with exactly the requested scopes
```

**Authority narrows deeper and never widens.** That is the whole property.

The pipeline stage fuses three things, strictest wins:

1. **Structural attenuation** — a hard, non-overridable DENY even against the YAML. It
   still passes through `_apply_mode`, so monitor reports it as a `would_have` with the
   structural evidence intact rather than blocking.
2. **The inter-agent message scan** — a peer's output is **untrusted ingress to the next
   agent**, scanned with the same detectors (`is_tool_result=True`). This catches rogue
   agents and poisoned tool results on the wire.
3. **The `a2a` policy stage** — rules on `edge.*`, `capability.*`, and `detections.*`.

The attenuated child token is released **only** when the edge is fully allowed. A denied
edge carries no authority forward.

### 7.3 The A2A pack

| Rule | Condition | Tags |
|---|---|---|
| `a2a-capability-escalation-deny` | `capability.is_subset == false` | OWASP:LLM07, NIST:MANAGE, EU-AI-ACT:oversight |
| `a2a-interagent-injection-deny` | `detections.injection_risk >= 0.7` | OWASP:LLM01, LLM07 |
| `a2a-interagent-secret-deny` | `detections.secret_types exists` | OWASP:LLM02, LLM07 |

The structural deny is what makes it safe; these rules make it **legible and countable**.

### 7.4 Scope: one vertical slice

Ship a 3-hop demo (orchestrator → sub-agent → vendor agent) in which a compromised vendor
tries to widen its scope and is **structurally denied**, plus a rogue peer's injected
message denied by the pack.

**Deliberately no console graph view.** A click-to-run scenario view can only replay a
scripted chain — it does not observe a real customer's agent graph and reads as a demo
prop. The real end-user mechanism is the API: a customer's own orchestrator calls
`/a2a/issue` once and `/a2a/authorize` at each real delegation hop (the A2A analog of
repointing `base_url`), and every real edge is already audited with `stage="a2a"` and
`edge:from→to` evidence — so a team's actual graph is reconstructable from the ledger.
Revisit a console view only as a **live-audit-backed graph**.

---

## 8. Observability and audit

### 8.1 Tamper-evident ledger

```
hgwk_0 = "0" * 64
hgwk_i = sha256(hgwk_{i-1} + canonical(event_i))
```

- Hashes are stored in a **parallel list**, never on the event itself — putting the hash on
  the event would change the canonical form it hashes over.
- Canonical form: a JSON object with sorted keys, **evidence sorted** for stability, and
  metadata serialized with sorted keys.
- `verify_chain()` re-derives every link from the current events and compares to the
  recorded hashes. Any edit, drop, reorder, or splice breaks the chain from that point and
  is reported **with its index and event id**. The console's Verify button can genuinely
  turn red — which is the only thing that makes it worth having.
- Length mismatch between events and hashes is itself a failure.
- **Audit is always written and cannot be disabled.**

### 8.2 Workflow correlation

One `workflow_id` per agent **turn** (see `02-ARCHITECTURE.md` §5). It is part of the
canonical hashed form, and it is what lets the console group a turn's ingress, tool-gate,
tool-result-rescan, HITL and egress decisions into one trace.

### 8.3 Decision metadata

Every event carries `{mode, would_have?, relaxed_by?}` — the ledger's account of **why this
decision is what it is**: the mode in force, the verdict the mode withheld, and what
resolved a hold without a human. HITL events add `{approval_id, decided_by, status}`.

### 8.4 What the ledger must answer

| Question | Answered by |
|---|---|
| What happened on this turn? | Workflow grouping + per-stage spans |
| Why was it blocked? | `rule_id` + `message:` + flags + rule evidence |
| Which policy file put that rule in force? | Merge provenance |
| Which compliance control does this satisfy? | `compliance:` tags on the rule evidence |
| Who approved this action, and did they change it? | HITL event + `original_tool_calls` diff |
| Who read that classified document? | `doc_access:allowed` evidence on an ALLOW |
| Has any of this been altered? | `verify_chain` |
| What would enforce have blocked? | `would_have` + the `warn` outcome in analytics |

---

## 9. Interaction matrix

The subsystems interact, and the interactions are where the bugs live. Encode these as
tests:

| Scenario | Correct behaviour |
|---|---|
| Monitor + `pii.entities.ssn: block` | ALLOW with `would_have: deny`. (Naively, the entity block escapes the mode and denies.) |
| Monitor + breaker in lockdown | Not blocked; recorded as a would_have; the request is screened normally |
| Monitor + a flagged request | Violation rate reports what enforce **would** block; `enforced_rate` is 0 |
| Six approved holds | Breaker stays **closed at 0%**; session trust **climbs** 50 → 74 |
| Two reviewer rejections | Rate 50% → **LOCKDOWN** |
| Adaptive + supervised session + HOLD | DENY (`adaptive_escalation:hold→deny`) |
| Adaptive + autonomous session + trusted non-destructive tool | Auto-approved, `relaxed_by: tool_trust`, neutral for session trust |
| Adaptive + autonomous session + `destructive` at any tool score | Still HOLD — the class floor |
| Escalated breaker + trusted tool | No auto-approval (floor 4) |
| 9 holds inside 60 s | The 9th is auto-denied, no card, counted as a violation |
| Two identical concurrent holds | One card, `group_count: 2`, one decision releases both |
| A2A escalation in monitor mode | Not blocked; would_have recorded with the structural evidence intact |
| Tool gate disabled by governance | Stage skipped, but calls are **still appended to session history** so later sequence logic is correct |
| Team switch in the console | All state cleared before the new team's data loads |
