# 10 — Cross-Verification Report

**Method.** The checklist in `00-FEATURE-CHECKLIST.md` was built first, by reading the
reference implementation directly (schema DDL, both FastAPI services, the whole engine
tree, the policy layer, every detection tier, the eval corpora, all SPA views, the
Compose stack and the test suite). Documents 01–09 were then written *from* the checklist.
This pass walks all 240 items back through the documents and records where each is
specified, plus anything that was found missing and fixed.

**Result: 240 / 240 covered.** Two gaps were found during verification and closed before
this report was finalized (§3).

---

## 1. Section-by-section verification

| Section | Items | Covered in | Verdict |
|---|---|---|---|
| **A. Product framing** | A1–A10 | 01 §1, §2, §4; 02 §1, §2, §9 | ✅ All 10. Zero-code-change, three pillars, two planes, key custody, personas, "LLM never runs tools", deterministic-first, no-stubs rule, tenancy |
| **B. Core engine contract** | B1–B10 | 02 §3; 03 §3 | ✅ All 10. `evaluate` signature, full Verdict incl. `would_have`/`relaxed_by`, four actions, derived properties, session, StageResult, clamping, severity ladder (07 §2) |
| **C. Pipeline stages** | C1–C11 | 02 §4, §4.1, §4.2 | ✅ All 11. Six stage methods, the two shared functions, tool-result rescan, stage-skip, "forward the screened messages" |
| **D. Tier 1** | D1–D22 | 06 §2.1–§2.9 | ✅ All 22. Normalization + homoglyph flag, 14 subtypes, flag map, 0.9 risk, indirect classification, ordered patterns, contextual capture groups, name hybrid, checksum-confirms/cue-rescues, span claiming, 7 checksums, overlap resolution, code regions, placeholders, right-to-left redaction, unapproved URLs, secret shapes, egress leaks, declarative findings, stage-aware flags, one-path rule |
| **E. Tier 2** | E1–E16 | 06 §3.1–§3.6 | ✅ All 16. Concept map (all 12 listed), multi-word phrases, stopwords, uni+bigrams, smoothed IDF + max-IDF-for-unknown, benign-calibrated threshold, score→risk formula, cascade band, corpus hygiene test, MiniLM seam, NER optional/mapping/thresholds/exclusions/`ner_ran`/merge |
| **F. Tier 3** | F1–F12 | 06 §4, §4.1 | ✅ All 12. Band, verbatim template, forced JSON, score-not-instruction, fail-closed 0.75, `max` fusion, regex extraction + clamping, injectable seam, gateway-owned rationale, both dialects + TLS, unavailability reporting, off-loop execution |
| **G. Large context** | G1–G11 | 06 §5.1–§5.3 | ✅ All 11. Exact geometry incl. the 13952 stride, `is_large` gate, no-tail-dropped, overlap guarantee, fusion table, offset rebasing + dedup, whole-context embedded check, report shape, flag reasons, evidence lines, Tier-1-per-window with the documented extension |
| **H. PII vault** | H1–H14 | 06 §6; 03 §5 | ✅ All 14. Four actions, block-before-forward, redact/tokenize/allow, token stability, tokenize-by-default rationale, vocabulary bridge, force-redact, right-to-left, rehydrate toggle, kept-masked path, evidence counters, vault lifecycle (incl. `cleanup_session` — added in §3), monitor/deny skip |
| **I. Tool gate** | I1–I21 | 05 §7.1–§7.3 | ✅ All 21. Registry→heuristic→default, heuristic table, fail-closed class, class-risk table, domain allowlist at half risk, domain extraction, sequence semantics + windows + statelessness, exfil chain, strictest-wins + history append (07 §9), arg scanning, doc access from the call, case-insensitive all-args globbing, both fail-closed paths, rollout loosening, audited allows, deny/hold action, baseline-posture split, identity headers (04 §B1), RAG non-coverage (01 §8) |
| **J. HITL** | J1–J16 | 07 §4.1–§4.5 | ✅ All 16. Inline park, durable row, event bridge, four outcomes, per-team timeout, edit preservation, release/degrade, fingerprint grouping, refcounted wake, flood guard, self-extinguishing loop, email + its transport details, idempotence (04), single-process fail-safe |
| **K. Trust / tool trust / breaker** | K1–K19 | 07 §2, §3, §5 | ✅ All 19. Score/penalties/recovery/bands, breaker parameters and states, lockdown feed-only, escalation effects, hold-is-pending with the full rationale, resolution mapping, one-entry-per-gated-call, intended-action counting, the tool-trust curve, humans-only scoring, the lease, the four floors, tool-gate-only spending, neutral scoring, in-memory rationale, reset endpoints |
| **L. Modes** | L1–L8 | 07 §1.1–§1.3; 01 §4.1 | ✅ All 8. Three modes, kill-switch, per-request override, universal downgrade, first-class field, band behaviour table, two floors, rollout path |
| **M. Budget** | M1–M10 | 07 §6 | ✅ All 10. Three ceilings, rolling windows, pre-upstream, always-track, prompt-only gating, usage-preferred estimation, blocked-still-counted, bounded buckets, monitor WARN, ledger events |
| **N. A2A** | N1–N14 | 07 §7.1–§7.4 | ✅ All 14. Token shape, HMAC over canonical JSON incl. team_id, structural isolation, second-precision round-trip, fail-closed expiry, verify/attenuate order, four denial reasons, three fused properties, peer scan, non-overridable-but-mode-bound deny, conditional token release, constant-time comparison, secret placement, the no-console-graph decision |
| **O. Policy model** | O1–O36 | 05 §2–§8, §10 | ✅ All 36. Pydantic-as-truth, versioning, document/rule/condition/sequence shapes, 5 actions incl. `audit`, 15 operators, depth, severity→risk, registry + dynamic prefix, settings/tools, multi-file sets, merge order, strictness table, locked rules, no-comparator rule with the `approved_domains` rationale, provenance, compliance index, legacy adapters, compilation, missing-field semantics, `deny_overrides`, max-risk, hot reload, overlays, validator checks, set-level warnings, CLI, format policy (01 §8) |
| **P. Packs** | P1–P6 | 05 §9 | ✅ All 6. Pack inventory, tags, audit stamping, the OWASP mapping table, LLM03/09 absence, pure-config |
| **Q. Audit & observability** | Q1–Q14 | 07 §8; 02 §5; 04 §B3 | ✅ All 14. Event shape, chain formula, parallel hashes, verify with index, canonical form, always-on, workflow spanning a turn, role-based minting, header + stamping, pre-ingress events with prompt, append order, decision metadata, the OTel cut, analytics aggregates |
| **R. Evals** | R1–R11 | 06 §8; 04 §B3 | ✅ All 11. Corpora + sizes, record shape, real-engine replay, metric set, iteration table, unavailability rule, tiers block, misses, endpoint + caching, the routing-not-blocking reading, separate acceptance suites |
| **S. NL→policy** | S1–S12 | 06 §9, §9.1 | ✅ All 12. Single constrained call, schema+registry+few-shots prompt, untrusted-data wrapping, retry with feedback, tree-derived positives and near-miss negatives, operator satisfy/falsify table, real-engine replay, accept-only-if-passing, team's own provider, labelled mock, response shape (04), TLS honoring |
| **T. Control plane** | T1–T30 | 04 Part A; 03 §1–§2 | ✅ All 30. Auth, ownership 404, admin-as-deployment-config, promote-on-login, single cross-owner route, risk flags, onboarding, once-only key + snippets, the Anthropic URL gotcha, envelope encryption, revealable gateway key, live verification, stateless test, kill-switch warning, rotation matrix, models-no-rotation, empty-allowlist rejection, no-clear-on-switch, clean/dedupe, provider list, custom requirements, CA + TLS opt-out, `build_verify` incl. partial chain (added in §3), PEM validation, all-clients honoring, policy CRUD, layer visibility, PATCH semantics, next-call application, one SPA |
| **U. Proxy transport** | U1–U16 | 04 Part B; 02 §6 | ✅ All 16. Both endpoints, shared flow, canonical shape + translation, `x-api-key` first, header stripping, SSE re-framing, all-outcomes-stream, single-shot SSE, passthrough allowlist, allowlist check, 502, degradation, all 10 headers, CORS regex, mock upstream, process caches (03 §5) |
| **V. Streaming egress** | V1–V11 | 06 §7, §7.1 | ✅ All 11. Holdback size and window, whitespace cut, cut-before-release, message text, tail scan, three leak classes, inline rehydration, monitor observation, one decision, transport-free generator, hallucinated confirmations |
| **W. UI** | W1–W32 | 08 §1–§5 | ✅ All 32. Stack, hand-rolled SVG, full token set, verdict palette + WARN rationale, typography rules, copy policy, all screens, four guards, loading-wait, first-run rail, redirects, merged Operations, its five regions, the 25-trace cap, empty-span filtering + label map, WARN trace propagation, Approvals' three sections, mode-aware Analytics, Governance panels, Budget, Policies, Keys & Models, Onboarding, Admin, About, polling table, team-switch clearing, the `Z` timestamp rule, `InProgress`, host-derived URLs, 401 handling |
| **X. Deployment** | X1–X11 | 09 §3, §4, §5 | ✅ All 11. Compose services, dual backend, advisory lock, ALTER ordering, JSON mirroring + Windows retry, policy mounts in both, single `.env`, the full env surface, gitignored certs, test distribution + the async-client requirement, the three demo scripts (09 §6) |
| **Y. Scope decisions** | Y1–Y10 | 01 §8; 02 §8; 06 §3.5 | ✅ All 10. Each of the seven "not built" items appears with its reason, plus the in-memory-by-design rationale and the dead-code note |

---

## 2. Cross-cutting invariants — verified present

These are the properties most likely to be lost in a reimplementation. Each was checked to
appear with its rationale, not merely as a rule:

| Invariant | Stated in |
|---|---|
| A HOLD is pending, not a failure — and *why* (a team using HITL correctly tripped its own lockdown) | 07 §4.1, 09 §7 |
| Monitor counts from `intended_action`, or its numbers are a lie | 07 §1.1, 09 §7 |
| Every verdict passes through one mode gate, including non-rule decisions | 02 §11, 07 §1 |
| Every decision passes through one tail | 02 §4, §11 |
| One detection path per signal (duplicates silently undo precision fixes) | 06 §2.9, 09 §7 |
| Unavailable ≠ found nothing | 01 §4.1 G5, 06 §3.6, §8 |
| Fail closed on every unknown, and name the unknown | 01 §6 NFR-3, 05 §7.1/§7.3 |
| Baseline always wins, and weakening is an error not a warning | 05 §5, §1.1 |
| Tenant isolation is structural, not a lookup | 02 §9, 07 §7.1 |
| Risk only ever rises through the cascade | 06 §1, §4 |
| Corpus and eval set must stay disjoint | 06 §3.4, 09 §5 |
| Only humans move tool trust | 07 §5.4 |
| `destructive` is a policy floor, not a heuristic | 07 §5.2 |
| Trust is a lease, not a deed | 07 §5.3 |
| The engine holds no HTTP types | 02 §3, §11, 06 §7 |

---

## 3. Gaps found during verification, and closed

| # | Gap | Where it should have been | Action taken |
|---|---|---|---|
| 1 | **Item T23** — `build_verify` was described only as "adds the CA to default trust". The `VERIFY_X509_PARTIAL_CHAIN` flag was in the checklist but in no document. Without it, a pasted **leaf** certificate (what IT teams usually hand out, rather than a self-signed root) fails with `CERTIFICATE_VERIFY_FAILED` on older interpreters and the feature looks broken. | 04-API-SPEC | Added a dedicated subsection under provider configuration covering the three `verify` return values, the add-don't-replace rule, why the field is not restricted to `custom` providers, the partial-chain flag with its failure mode, PEM validation, and clearing on a provider switch. |
| 2 | **Item H13** — the vault's `tokens_for` and `cleanup_session` operations were listed in the checklist but the data-model table described only the storage shape. | 03-DATA-MODEL §5 | Extended the vault row to name both operations (bulk rehydration and session disposal). |

Both fixes are in place; no other item required a change.

---

## 4. Deliberate simplifications

Three places where the documents specify the *design* rather than transcribing an
implementation detail. Each is called out so a reader knows the difference is intentional:

1. **Module layout is described, not mandated.** `02 §10` gives a component inventory and
   the boundaries that matter (no HTTP types in the engine; the bridge owns fusion; the
   geometry module owns only geometry). File names may differ.
2. **Specific regex bodies are described by intent and by the precision traps they must
   avoid**, not reproduced verbatim — the traps (`act as`, bare `configuration`, exact-length
   PAT matching, naive `sk-`) are what carry the value, and they are all stated in
   `06 §2.2` and `§2.5`.
3. **Dead-but-real modules** in the reference tree (a superseded standalone breaker, an
   older tool gate) are recorded in the checklist (Y10) as a cleanup decision and are not
   reproduced in the design — a clone should simply not create them.

---

## 5. Reading order for the implementer

| Order | Document | Why here |
|---|---|---|
| 1 | `01-PRD` | Problem, the interception insight, goals, and the scope decisions |
| 2 | `02-ARCHITECTURE` | The engine contract and the invariants everything else depends on |
| 3 | `03-DATA-MODEL` | Schema and state ownership; needed before either service |
| 4 | `04-API-SPEC` | Both surfaces end to end |
| 5 | `05-POLICY-ENGINE` | Build this before the tool gate |
| 6 | `06-AI-DETECTION` | The detection tiers, vault, streaming egress, evals, generator |
| 7 | `07-ENFORCEMENT-TRUST` | Modes, trust, HITL, budget, A2A, audit — and §9's interaction matrix |
| 8 | `08-UI-SPEC` | Console and design system |
| 9 | `09-BUILD-PLAN` | Milestones, environment, tests, demo, and the pitfall table |
| ref | `00-FEATURE-CHECKLIST` | Use as the acceptance checklist during implementation |

**Suggested prompt when handing this to an implementer:**

> Build the system specified in `01-PRD.md` through `09-BUILD-PLAN.md`. Follow the
> milestone order in `09 §1`. Treat the architectural rules in `02 §11`, the interaction
> matrix in `07 §9`, and the pitfall table in `09 §7` as acceptance criteria. Use
> `00-FEATURE-CHECKLIST.md` to verify completeness. Where a document states a rationale
> ("why this threshold", "why this is neutral"), preserve the behaviour — those are the
> non-obvious decisions.
