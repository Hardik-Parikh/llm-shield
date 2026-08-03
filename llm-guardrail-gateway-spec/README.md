# LLMShield — LLM Guardrail Gateway Specification Pack

A complete, implementation-ready specification for a **zero-code-change LLM governance
gateway**: an app repoints one URL, and every prompt, tool call, tool result and response
passes through a pipeline that screens for injection, hides PII, pauses risky actions for a
human, verifies the streamed reply, and learns which sessions and actions to trust — all
governed by one declarative YAML rulebook.

These documents were derived by studying a working implementation end to end (database
schema, both services, the full engine, every detection tier, the eval corpora, the SPA,
the deployment stack, and ~400 tests) and describe **what to build and why**, not how one
particular repository is laid out. No source code is reproduced.

## Naming

The product is **LLMShield**. The name appears in these identifier surfaces, and an
implementation should carry it through all of them consistently:

| Identifier | Used for |
|---|---|
| `llmshield` | Python package / service namespace |
| `LLMSHIELD_*` | Environment variables (`LLMSHIELD_JUDGE_ENABLED`, `LLMSHIELD_NER`, …) |
| `X-LLMShield-*` | Response headers (`-Ingress`, `-ToolGate`, `-Egress`, `-Rule`, `-Mode`, `-Breaker`, `-Approval`, `-Workflow`, `-Budget`, `-A2A`, `-User-Role`, `-User-Id`) |
| `llmshield` | The machine-readable block attached to a degraded completion |
| `[LLMShield]` | The prefix on a user-visible refusal message |
| `gwk_` | Gateway-key prefix |

Everywhere else, "guardrail" is used as an ordinary domain term (guardrail middleware,
guardrail policies) and is not part of the product name.

Two of these are part of your **public contract** once shipped and are expensive to change
later: the header prefix (customers read it) and the `X-LLMShield-User-Role` header name
(customer apps send it). Decide those before the first integration.

## Contents

| # | Document | What it covers |
|---|---|---|
| 00 | [Feature Checklist](00-FEATURE-CHECKLIST.md) | 240 enumerated features and design decisions. The extraction artifact and the acceptance checklist |
| 01 | [PRD](01-PRD.md) | Problem, the interception insight, personas, goals, 14 functional requirements, NFRs, metrics, scope decisions |
| 02 | [Architecture](02-ARCHITECTURE.md) | Two planes, key custody, the engine contract, the pipeline, one full agent turn, workflow correlation, dialect translation, state ownership, tenancy, the 8 architectural rules |
| 03 | [Data Model](03-DATA-MODEL.md) | Full DDL for 5 tables, migrations, the JSON fallback, store API, engine types, the evidence vocabulary, process-local state |
| 04 | [API Spec](04-API-SPEC.md) | Portal (auth, teams, governance, policies, admin) and proxy (both LLM dialects, A2A, telemetry, audit, analytics, evals, approvals), headers, error conventions |
| 05 | [Policy Engine](05-POLICY-ENGINE.md) | Policy file, typed schema, field registry, loading, merge with baseline strictness, compilation, evaluation, class gate, sequences, document access, validation, packs, CLI |
| 06 | [AI & Detection](06-AI-DETECTION.md) | The three-tier cascade, checksum-gated PII, person-name hybrid, the concept-similarity detector, the sandboxed judge, large-context windowing, the vault, streaming egress, the eval harness, NL→policy with self-verifying evals |
| 07 | [Enforcement & Trust](07-ENFORCEMENT-TRUST.md) | Three modes, session trust, circuit breaker, HITL and anti-fatigue, tool-trust learning, budget, A2A per-edge governance, the audit chain, and an interaction matrix |
| 08 | [UI Spec](08-UI-SPEC.md) | Design tokens and binding rules, routing and guards, shared components, all 11 screens, client state and polling |
| 09 | [Build Plan](09-BUILD-PLAN.md) | 12 milestones, ordering constraints, full environment surface, deployment, test strategy, the demo arc, and a table of 20 real pitfalls |
| 10 | [Verification](10-VERIFICATION.md) | Checklist → document cross-check (240/240), invariant audit, gaps found and closed, reading order |

## How to use this

Read in order 01 → 02 → 03 → 04, then the subsystem documents as you implement each area.
`09 §1` gives the milestone order; `00` is the acceptance checklist.

**Handing this to an implementer:**

> Build the system specified in `01-PRD.md` through `09-BUILD-PLAN.md`. Follow the
> milestone order in `09 §1`. Treat the architectural rules in `02 §11`, the interaction
> matrix in `07 §9`, and the pitfall table in `09 §7` as acceptance criteria. Use
> `00-FEATURE-CHECKLIST.md` to verify completeness. Where a document states a rationale
> ("why this threshold", "why this is scored neutral"), preserve the behaviour — those are
> the non-obvious decisions.

## The five things that make this design non-obvious

1. **A HOLD is a question, not a failure.** It stays out of the circuit-breaker window and
   does not move trust; the reviewer's *resolution* is what counts. Without this, a team
   using human review exactly as designed trips its own lockdown.
2. **The cascade routes on cost.** Tier 2's score maps onto risk so that a marginal match
   lands exactly at the LLM judge's band floor — its job is largely to decide *who answers*,
   not to answer everything.
3. **Checksum confirms, cue rescues.** A bare digit run must pass its checksum; a value a
   human explicitly labelled survives a typo. And a rejected span is still *claimed*, so a
   shorter pattern cannot grab a fragment of it.
4. **Tool trust is a lease, not a deed.** Reputation is earned only from real human
   decisions, spent only within four floors no score can cross, and re-verified on a fixed
   cadence — otherwise the grant could never be taken back.
5. **One mode gate, one decision tail.** Every verdict — including the ones no rule produced
   — passes through both, which is what makes "monitor blocks nothing" and "every decision
   is recorded" structurally true rather than conventions.
