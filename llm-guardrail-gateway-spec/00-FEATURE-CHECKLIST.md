# Master Feature & Decision Checklist

**Purpose.** This is the extraction artifact: every feature, sub-feature, and design
decision found in the reference implementation, enumerated so nothing is lost. It was
built *before* the design documents and is used at the end to cross-verify that the
documents cover everything (see `10-VERIFICATION.md`).

**Legend for the "Doc" column** — which design document specifies the item:
`PRD`=01 · `ARCH`=02 · `DATA`=03 · `API`=04 · `POL`=05 · `AI`=06 · `ENF`=07 · `UI`=08 · `BUILD`=09

---

## A. Product framing

| # | Item | Doc |
|---|---|---|
| A1 | Zero-code-change governance proxy: app changes only `base_url` + `api_key` | PRD, ARCH |
| A2 | Three brief pillars: ingress firewall+PII, policy-aware interception+HITL, egress verifier | PRD |
| A3 | Declarative YAML policy file as a first-class deliverable | PRD, POL |
| A4 | Two planes: control plane (portal, humans author intent) / data plane (proxy, machines enforce) | ARCH |
| A5 | Key custody: two separate HTTP connections; real provider key never leaves the gateway | ARCH |
| A6 | Personas: security engineer (authors policy), platform/app dev (integrates), reviewer (HITL), platform operator (admin) | PRD |
| A7 | "The LLM never runs tools" — the app runs them; the pause is the interception window | PRD, ARCH |
| A8 | Deterministic-first doctrine: ~90%+ plain code; one LLM in the loop (Tier-3 judge) + one offline (NL→policy) | PRD, AI |
| A9 | Never present a stub as working; unavailable tiers report unavailable, never silently degrade | PRD, AI |
| A10 | Multi-tenancy: every piece of state keyed by `team_id`, isolation by construction | ARCH, DATA |

## B. Core engine contract

| # | Item | Doc |
|---|---|---|
| B1 | `evaluate(surface, payload, session) → Verdict` — one interface, transport-agnostic, no HTTP types in engine | ARCH |
| B2 | `Verdict{action, content, risk, evidence, rule_id, stage, latency_ms, would_have, relaxed_by}` | ARCH, DATA |
| B3 | Four actions: `allow / transform / hold / deny` | ARCH |
| B4 | `would_have` = the withheld verdict (monitor) → console WARN state | ENF, UI |
| B5 | `relaxed_by` = a hold the gateway itself resolved (today: `tool_trust`) | ENF |
| B6 | Derived properties: `is_allowed`, `intended_action`, `is_warning`, `is_blocked`, `is_held` | ARCH |
| B7 | `EvaluationSession{session_id, team_id, trust_score, violation_count, request_count, workflow_id, user_role, user_id, tool_calls_this_session, tags}` | DATA |
| B8 | `StageResult{stage, verdict, detections, content}` — content carries rewritten payload | ARCH |
| B9 | Risk clamped to [0,1]; trust clamped to [0,100] | ARCH |
| B10 | Severity ladder from risk: ≥0.9 critical, ≥0.75 high, ≥0.5 medium, else low | ENF |

## C. Pipeline stages

| # | Item | Doc |
|---|---|---|
| C1 | `screen_ingress(session, messages)` — scans the newest user/tool message | ARCH, AI |
| C2 | `screen_tool_calls(session, tool_calls)` — per call, strictest verdict wins the batch | ARCH, ENF |
| C3 | `screen_egress(session, text)` — non-streaming final answer | ARCH, AI |
| C4 | `stream_egress(session, text)` — async generator, holdback buffer | AI |
| C5 | `screen_a2a(session, edge, message, structural)` — per-edge agent delegation | ENF |
| C6 | `record_hold_resolution(session, status, ...)` — the reviewer's answer as its own decision | ENF |
| C7 | `_post(session, verdict)` — the single tail: trust + telemetry + audit for every decision | ARCH |
| C8 | `_apply_mode(session, verdict, tool)` — the single place a verdict becomes an action | ENF |
| C9 | Tool results are re-scanned on ingress (indirect / EchoLeak injection class) | AI |
| C10 | Stage skipped entirely when all its governance features are off (`stage_disabled:` evidence) | ENF |
| C11 | Forwarded messages are the SCREENED ones (`ing.content`), never the raw body | ARCH |

## D. Detection — Tier 1 (deterministic)

| # | Item | Doc |
|---|---|---|
| D1 | Unicode NFKC normalization + explicit homoglyph confusable map + zero-width strip | AI |
| D2 | Homoglyph detection flag raised when normalization changed a matching span | AI |
| D3 | 14 injection subtype regexes (ignore_prev, ignore_broad, system_prompt_extract ×2, credential_extract, persona, dan, policy_bypass, indirect_marker, exfiltration, context_poison, competitor, generic_jailbreak) | AI |
| D4 | Subtype → typed finding flags map (`_INJ_FLAGS`) | AI |
| D5 | Fixed Tier-1 injection risk of 0.9 on any subtype hit | AI |
| D6 | Indirect-injection classification via `is_tool_result` OR embedded-content heuristic (`_looks_embedded`) | AI |
| D7 | Value-shaped PII patterns, ordered (card before Aadhaar so a card is never mis-split) | AI |
| D8 | Contextual patterns capturing group 1 (dob, aws_secret_key ×2, datadog_api_key) | AI |
| D9 | Person-name hybrid: given-name gazetteer + name-introducing cues + JSON `"name"` + name-adjacent-PII + stoplist | AI |
| D10 | Checksum gating: `checksum confirms, cue rescues` — bare digit run needs its checksum; a labelled value survives a typo | AI |
| D11 | Rejected span is still *claimed* so a shorter pattern cannot grab a fragment | AI |
| D12 | Checksums implemented: Luhn, IBAN mod-97, ABA routing, NPI, SSN range validity, Verhoeff (Aadhaar), GSTIN mod-36 | AI |
| D13 | Span-claim overlap resolution (names first, longest-first, no overlapping matches) | AI |
| D14 | Code-region detection: ``` fences + runs of ≥2 code-looking lines → `*_IN_CODE_BLOCK` flags | AI |
| D15 | Canonical `PLACEHOLDER` map per entity → `[REDACTED_X]` | AI |
| D16 | `redact(text, matches)` applies right-to-left so offsets stay valid | AI |
| D17 | Unapproved-URL detection against `DEFAULT_APPROVED_DOMAINS` | AI |
| D18 | Secret shape patterns in the bridge (aws_access_key, github_token ≥20, api_key, bearer_token, openai_key incl. `sk-proj-`/`sk-svcacct-`/`sk-admin-`, private_key) | AI |
| D19 | Egress leak signals: stack trace, DB schema leak, internal class path, system-prompt leak, internal email, internal URL | AI |
| D20 | `flags_from_rules` — rules declare `findings:` in YAML; the evaluator stamps them; taxonomy is declarative | AI |
| D21 | Stage-aware flag naming (`PII_SSN` vs `PII_SSN_IN_EGRESS` vs `PII_EMAIL_IN_CODE_BLOCK`) | AI |
| D22 | Two legacy duplicate detectors deliberately retired (bridge `_PII_PATTERNS`, `RegexInjectionDetector`) — one detection path only | AI |

## E. Detection — Tier 2 (local, offline)

| # | Item | Doc |
|---|---|---|
| E1 | Injection: concept-normalized TF-IDF cosine against a hand-written attack corpus | AI |
| E2 | Concept map (12 concepts: IGNORE, REVEAL, INSTRUCTIONS, PREVIOUS, SYSTEM, PERSONA, CREDENTIAL, EXFILTRATE, DATA, SAFETY, COMMAND, AUTHORITY) | AI |
| E3 | Multi-word concept phrases substituted before tokenizing (longest-first) | AI |
| E4 | Stopword list; unigram + bigram features (bigrams keep word-order signal) | AI |
| E5 | Smoothed IDF; unknown features get max IDF so long benign text cannot score high on one overlap | AI |
| E6 | Threshold 0.35, calibrated from the *benign* corpus ceiling (0.31), not tuned on attacks | AI |
| E7 | Score→risk mapping: threshold hit → 0.45 (routes to Tier-3), strong match → cap 0.85 (below Tier-1's 0.9) | AI |
| E8 | Tier-2 runs ONLY when Tier-1 risk < 0.45 (cheap-first cascade) | AI |
| E9 | Corpus is training data; `evals/corpora/` is held-out. A test fails the build if a phrase is copied across | AI |
| E10 | MiniLM deliberately NOT used (huggingface.co unreachable from build host); same `detect()` seam kept | AI |
| E11 | PII NER: Presidio + spaCy, optional (`requirements-ner.txt`, off by default `LLMSHIELD_NER=0`) | AI |
| E12 | Presidio entity → canonical key map, so an NER hit flows through the same `pii.entities` action | AI |
| E13 | Per-entity NER confidence thresholds (structured lower, free-text higher) | AI |
| E14 | DATE_TIME and LOCATION deliberately excluded from the default entity set (noise) | AI |
| E15 | `ner_ran` recorded so "found nothing" is never confused with "never looked" | AI |
| E16 | NER merges with Tier-1 spans (`ner.merge_matches`) | AI |

## F. Detection — Tier 3 (LLM judge)

| # | Item | Doc |
|---|---|---|
| F1 | Ambiguity band [0.45, 0.8) only — ~5-10% of traffic | AI |
| F2 | Fixed sandboxed prompt template; attacker text wrapped in `<untrusted_input>` markers as DATA | AI |
| F3 | Forced JSON output `{risk, category, reason}`, max_tokens ~100 | AI |
| F4 | Verdict is a score, never an instruction — nothing returned is executed/forwarded/concatenated | AI |
| F5 | Fail-closed to 0.75 on timeout / error / unparseable | AI |
| F6 | `fuse()` is `max` — the judge can escalate but never talk the gateway down | AI |
| F7 | JSON extracted with a regex (model may wrap in prose/fences); risk clamped to [0,1] | AI |
| F8 | Injectable `llm: Callable[[str], str]` seam, so tests/evals run with no key and no network | AI |
| F9 | Gateway-owned (deployment-level `LLMSHIELD_JUDGE_*`), NOT tenant-owned — no team's key pays for screening, no team can point it at a model it controls | AI |
| F10 | Supports both openai and anthropic dialects; private-CA TLS trust; configurable band/timeout/max_tokens | AI |
| F11 | Unconfigured → `available=False` → cascade stops at Tier-2 and reports it | AI |
| F12 | Judge call runs off the event loop (`asyncio.to_thread`) with `wait_for` timeout | AI |

## G. Large-context detection

| # | Item | Doc |
|---|---|---|
| G1 | Window geometry: 4000 tokens (16000 chars), 512-token (2048-char) overlap, 13952-char stride | AI |
| G2 | `is_large` gate: >1 window; small text keeps the byte-for-byte single-pass path | AI |
| G3 | Final window always ends exactly at `len(text)` — no tail dropped | AI |
| G4 | Overlap exceeds any detector pattern → a boundary-straddling span is whole in ≥1 window | AI |
| G5 | Fusion: max injection risk, max system-prompt similarity, union of PII/secret/leak signals and flags | AI |
| G6 | Match offsets rebased to the full text; overlap duplicates de-duped by (entity, start, end) | AI |
| G7 | Whole-context `looks_embedded` check so a deep injection is still classed indirect | AI |
| G8 | `LargeContextReport{total_windows, approx_tokens, flagged[]}` with per-window token ranges | AI |
| G9 | Flag reasons per window: injection ≥0.5, secrets, system-prompt similarity ≥0.6 | AI |
| G10 | Summary + flagged-window evidence lines stamped into the verdict → audit + Operations localize the needle | AI |
| G11 | Currently Tier-1 per window (Tier-2/3 per-window is the documented future hook) | AI |

## H. PII vault

| # | Item | Doc |
|---|---|---|
| H1 | Four per-entity actions: `block` / `redact` / `tokenize` / `allow` | AI, POL |
| H2 | `block` denies the request before anything is forwarded upstream | ENF |
| H3 | `redact` masks irreversibly with the canonical placeholder | AI |
| H4 | `tokenize` swaps in a stable session-scoped vault token `[PII-<ENTITY>-<8hex>]` | AI |
| H5 | Same value → same token within a session (value lookup before minting) | AI |
| H6 | Unconfigured entity defaults to `tokenize` — naming an entity is how you LOOSEN it | AI |
| H7 | `_DETECTOR_TO_POLICY` — single place the YAML vocabulary (`person_name`) meets detector keys (`full_name`) | AI |
| H8 | A TRANSFORM verdict forces redaction of every entity (rule-driven sanitize is stricter) | AI |
| H9 | Rewrites applied right-to-left over the message content | AI |
| H10 | Egress rehydration gated on the `pii_rehydrate` governance toggle | ENF |
| H11 | Rehydration-off path reports `pii_kept_masked:<n>` instead | ENF |
| H12 | Evidence counters: `pii_tokenized:`, `pii_redacted:`, `pii_rehydrated:`, `pii_kept_masked:` | AI |
| H13 | Vault shared process-wide, keyed by session; `cleanup_session` available | DATA |
| H14 | Vault skipped entirely in monitor mode and on a hard DENY | ENF |

## I. Tool gate & policy enforcement

| # | Item | Doc |
|---|---|---|
| I1 | Tool → class resolution: registry first, heuristic keyword fallback, else `default_class` | POL |
| I2 | Heuristic classes: destructive / external_egress / write / read by keyword | POL |
| I3 | Class gate is fail-closed: a class with no `ToolClassSpec` is DENIED | POL |
| I4 | Class risk table: read 0.3, write 0.5, destructive 0.9, external_egress 0.7, unknown 0.6 | POL |
| I5 | Approved-domain allowlist: matching domain → ALLOW at half risk; non-matching → the class action | POL |
| I6 | Target domain extracted from any string argument (URL host or email domain) | POL |
| I7 | Sequence rules over session tool history; steps may be non-adjacent; last step must match the current call | POL |
| I8 | Sequence windows: `session` \| `{last_n_calls: N}` \| `{seconds: N}` (documented fallback when untimestamped) | POL |
| I9 | Sequence matcher is stateless — re-matches history each time, so hot-swap mid-session is safe | POL |
| I10 | Canonical exfil chain: `read+customer_data → external_egress` = DENY | POL |
| I11 | Strictest-wins across the batch of tool calls; every attempted call is appended to session history | ENF |
| I12 | Ingress detectors run over stringified tool arguments | AI |
| I13 | Document access resolved from the CALL's argument values, never the content | POL |
| I14 | Glob matching case-insensitive, walks ALL argument strings (no `id_args` allowlist to sidestep) | POL |
| I15 | Fail closed twice: no role → deny; a classification with no `access` list → readable by nobody | POL |
| I16 | `on_unknown_role: allow` is the deliberate, written-down rollout loosening | POL |
| I17 | Authorized reads are AUDITED too ("who read what" is the question this answers) | POL |
| I18 | `documents.action`: `deny` or `hold` (route the exception to a reviewer) | POL |
| I19 | Baseline owns the posture (`on_unknown_role`), the team owns the taxonomy | POL |
| I20 | End-user identity from `X-LLMShield-User-Role` / `-User-Id` headers, read fresh per request | API |
| I21 | RAG context injected straight into the prompt is deliberately NOT covered (no call to intercept) | PRD |

## J. HITL (human in the loop)

| # | Item | Doc |
|---|---|---|
| J1 | Inline hold: the proxy request PARKS; it does not return a placeholder | ENF |
| J2 | Durable approval row written to `team_approvals` before parking | DATA |
| J3 | In-process `asyncio.Event` keyed by approval id bridges holder ↔ reviewer | ENF |
| J4 | Approve / edit-then-approve / deny; timeout → default deny | ENF |
| J5 | Per-team `hitl_timeout_seconds` governance (5–3600, default 120), env fallback | ENF |
| J6 | Edit preserves `original_tool_calls` + `edited` flag so the record shows what changed | DATA |
| J7 | Approved → the (possibly edited) `tool_calls` are released to the app | ENF |
| J8 | Denied/timeout → degrade to a structured refusal, `tool_calls` stripped | ENF |
| J9 | Anti-fatigue grouping: identical holds (fingerprint of name+args, provider ids excluded) attach to ONE card | ENF |
| J10 | `group_count` on the card; one decision wakes every parked request (refcounted shared Event) | ENF |
| J11 | Flood guard: >8 holds in 60s (configurable) → auto-DENY pre-queue, no card created | ENF |
| J12 | A flood denial IS counted as a violation → drives the breaker toward escalate/lockdown → holds harden → flood self-extinguishes | ENF |
| J13 | Optional SMTP email notification per team (`notification_email`), fire-and-forget off the loop | ENF |
| J14 | Email body mirrors the reviewer's card, includes the triggering prompt, retries on transient SMTP failure, supports STARTTLS and implicit SMTPS | ENF |
| J15 | Idempotent decisions: re-deciding a resolved approval returns "already decided" | API |
| J16 | Single-process design; a decision arriving at another instance falls through to timeout (fail-safe) | ENF |

## K. Trust engine, tool trust, circuit breaker

| # | Item | Doc |
|---|---|---|
| K1 | Per-session trust score 0–100, starts at 50, keyed `team_id:session_id` | ENF |
| K2 | Penalties by severity: low 5, medium 15, high 30, critical 50; recovery +2 per clean request | ENF |
| K3 | Bands: autonomous ≥80, guarded 40–79, supervised 15–39, quarantined <15 | ENF |
| K4 | Circuit breaker: sliding 120s window, min sample 4, escalate ≥20%, lockdown ≥40% | ENF |
| K5 | LOCKDOWN → deny-all for the team pre-ingress; the auto-denial is feed-only so a lull recovers | ENF |
| K6 | ESCALATED → every HOLD hardens to DENY, and every session shifts one band stricter | ENF |
| K7 | **A HOLD is PENDING, not a failure**: it does not enter the breaker window and does not move trust | ENF |
| K8 | The RESOLUTION is what counts: approved → clean, denied → violation, timeout → violation | ENF |
| K9 | Exactly one window entry per gated call | ENF |
| K10 | Violations counted from `intended_action`, so monitor reports the rate enforce would produce | ENF |
| K11 | Tool trust: per team + per tool reputation earned only from human HITL decisions | ENF |
| K12 | Curve: new 0, approve +12, edit-then-approve +4, deny −30, timeout 0; trusted at 70 | ENF |
| K13 | Only humans move the score — an auto-approval calls `note_auto_approval`, never `record` | ENF |
| K14 | Trust is a lease: after 10 consecutive unattended calls the next is held again; any human decision resets | ENF |
| K15 | Four relax floors, checked BEFORE the score is read: destructive class never auto-approves · risk > 0.8 · session must not be distrusted · escalated breaker suspends it | ENF |
| K16 | Only the tool gate can spend tool trust (ingress/egress holds have no tool to attribute) | ENF |
| K17 | An auto-approval is recorded (`relaxed_by=tool_trust`, `would_have=hold`) and scored NEUTRAL for session trust | ENF |
| K18 | Telemetry is in-memory and ephemeral by design; the durable record is the audit ledger | ENF |
| K19 | Reset endpoints for breaker and tool trust (the escape hatches) | API |

## L. Enforcement modes

| # | Item | Doc |
|---|---|---|
| L1 | Three modes: `monitor` / `enforce` / `adaptive` | ENF |
| L2 | Team `enforcement_enabled=false` degrades to monitor regardless of mode | ENF |
| L3 | Team governance mode overrides the compiled policy file's mode, per request, without mutating the cached ruleset | ENF |
| L4 | monitor downgrades ANY non-allow verdict, whoever decided it (rule, `pii: block`, budget, breaker, A2A structural) | ENF |
| L5 | The withheld verdict is a first-class field, not a parsed evidence string | ENF |
| L6 | adaptive band behaviour: quarantined → anything flagged denies · supervised → HOLD denies · guarded → exactly enforce · autonomous → may spend tool trust | ENF |
| L7 | Two floors trust can never buy: a DENY is never relaxed; a high-risk HOLD is never relaxed | ENF |
| L8 | Rollout path monitor → enforce → adaptive; never zero-to-blocking on day one | PRD |

## M. Budget & rate limiting

| # | Item | Doc |
|---|---|---|
| M1 | Three ceilings: `max_requests_per_min`, `max_tokens_per_min`, cumulative `token_budget`; 0 = unlimited | ENF |
| M2 | Rolling 60s windows for the two rate ceilings | ENF |
| M3 | Enforcement is pre-upstream — an over-budget request never spends provider tokens | ENF |
| M4 | Usage is ALWAYS tracked, even with the limiter off, so real numbers exist before a limit is set | ENF |
| M5 | Pre-flight gates on prompt tokens only (conservative; completion is unknown before the call) | ENF |
| M6 | Real provider `usage` preferred; ~4-chars/token estimate as fallback | ENF |
| M7 | Blocked requests are still counted (they consumed screening) and marked blocked | ENF |
| M8 | Per-minute timeline buckets, bounded to ~120 minutes | ENF |
| M9 | Monitor mode observes a budget breach as a WARN instead of blocking | ENF |
| M10 | Budget denials write a real ledger event stamped with workflow + prompt | ENF |

## N. A2A (agent-to-agent) governance

| # | Item | Doc |
|---|---|---|
| N1 | `CapabilityToken{team_id, agent_id, capabilities, issued_at, expires_at, signature}` | ENF |
| N2 | HMAC-SHA256 over canonical JSON (sorted keys, sorted capabilities) that INCLUDES `team_id` | ENF |
| N3 | Cross-tenant isolation is structural (a token signed for one tenant cannot verify under another) | ENF |
| N4 | ISO-8601 UTC second-precision timestamps so the payload round-trips byte-for-byte | ENF |
| N5 | Fail-closed expiry: an unparseable `expires_at` counts as expired | ENF |
| N6 | `verify_and_attenuate`: signature → tenant → expiry → strict-subset; mints an attenuated child on success | ENF |
| N7 | Denial reasons: `invalid_signature`, `cross_tenant_token`, `expired_token`, `capability_escalation` | ENF |
| N8 | Three fused properties: (a) identity+capability per hop, (b) guardrail on every inter-agent message, (c) non-transitive per-edge policy | ENF |
| N9 | Peer messages scanned as untrusted ingress (`is_tool_result=True`) with the SAME detectors | ENF |
| N10 | Structural attenuation is a hard, non-overridable DENY even against the YAML — but still passes through `_apply_mode` | ENF |
| N11 | The attenuated token is released only when the edge is fully allowed (structural AND scan AND policy) | ENF |
| N12 | Constant-time signature comparison (`hmac.compare_digest`) | ENF |
| N13 | A2A signing secret lives only in the data plane | ENF |
| N14 | Deliberately NOT built: a console view for the A2A graph (it would replay a scripted demo, not observe real edges). Ships as CLI demo + audit trail | PRD |

## O. Policy model

| # | Item | Doc |
|---|---|---|
| O1 | Pydantic models are the single source of truth; JSON Schema is exported from them | POL |
| O2 | Schema versioning: `SCHEMA_VERSION` + `SUPPORTED_SCHEMA_VERSIONS`, unsupported version rejected | POL |
| O3 | `PolicyDocument{schema_version, kind, id, name, description, metadata, settings, tools, rules, sequences}` | POL |
| O4 | Three document kinds: `baseline` / `pack` / `policy` | POL |
| O5 | `RuleSpec{id, name, description, stage, severity, priority, enabled, when, action, on_timeout, transform, message, remediation, compliance, findings, risk, locked}` | POL |
| O6 | Four stages: `ingress` / `tool_gate` / `egress` / `a2a` | POL |
| O7 | Five rule actions: allow / transform / hold / deny / **audit** (allow + forced audit event) | POL |
| O8 | `ConditionNode` — leaf `{field, op, value}` or boolean `{all|any|not}`, exactly one form | POL |
| O9 | 15 operators; per-type operator legality enforced by the validator | POL |
| O10 | Max condition depth 5 | POL |
| O11 | Severity → risk map (low .25, medium .5, high .75, critical .95); explicit `risk` overrides | POL |
| O12 | Closed field registry per stage (+ common fields), with descriptions | POL |
| O13 | Dynamic prefix `tool.args.<key>` for tool_gate | POL |
| O14 | `SequenceSpec{id, steps≥2, within, action, severity, compliance, ...}` | POL |
| O15 | `settings`: mode, pipelines, pii, injection, trust, thresholds, a2a, documents | POL |
| O16 | `tools`: default_class, classes (action/rate_limit/hitl_timeout/approved_domains), registry (class + tags) | POL |
| O17 | Multi-file policy set: `policy_set.yaml` lists members in merge order | POL |
| O18 | Merge order: packs (listed) → team policies (listed) → **baseline overlay last and always wins** | POL |
| O19 | Strictness comparators per setting path; a weaker team value is an ERROR and the baseline value is enforced | POL |
| O20 | Strictness ladders: mode monitor<enforce=adaptive · on_failure open<closed · pii allow<tokenize<redact<block · tool class allow<hold<deny · thresholds lower-is-stricter · trust bands higher-is-stricter | POL |
| O21 | Baseline rules/sequences are locked; a pack/team redefining the same id is an error | POL |
| O22 | No-comparator leaves: the team value stands (baseline is a default, e.g. approved_domains) | POL |
| O23 | Provenance recorded per leaf and per rule/sequence (which file it came from) | POL |
| O24 | Compliance index: control tag → rule ids | POL |
| O25 | Legacy flat-YAML adapter (organizers' skeleton shape) → envelope document; `baseline.yaml` becomes kind baseline | POL |
| O26 | Legacy `tools.sequences` (after/then) converted to `SequenceSpec` | POL |
| O27 | Compiler: condition trees → plain callables; rules bucketed per stage and sorted by priority desc | POL |
| O28 | Missing field resolves to `None`; every operator except `exists` is False (fail-safe) | POL |
| O29 | Conflict resolution `deny_overrides`: deny > hold > transform > audit > allow; ties by priority | POL |
| O30 | Risk is the MAX across all matched rules, not just the winner's | POL |
| O31 | Hot reload: mtime watch on every member file, validate-before-swap, keep last good on failure | POL |
| O32 | Team overlays from the DB compose LAST via `set_extra_docs`, rebuilt on a version tag change | POL |
| O33 | Validator: schema, unknown field, illegal operator-for-type, regex compile, catastrophic-backtracking heuristic, duplicate ids, depth | POL |
| O34 | Set-level warnings: unknown sequence class, shadowed identical-condition rules, threshold sanity, band ordering, empty allowlist on a hold class | POL |
| O35 | CLI: `python -m llmshield.core.policy schema \| check --explain \| simulate` | POL |
| O36 | Format policy: YAML native (built); Rego/OPA and self-host Python are roadmap; arbitrary Python is an RCE surface never run on shared SaaS | PRD |

## P. Compliance packs

| # | Item | Doc |
|---|---|---|
| P1 | Packs shipped: owasp, nist, eu_ai_act, dlp, command_protection, git_protection, a2a, runtime_enforcement | POL |
| P2 | Rules carry `compliance: ["OWASP:LLM01", ...]` control tags | POL |
| P3 | Tags land on the audit event, so Analytics doubles as a compliance report | POL |
| P4 | OWASP mappings: LLM01 injection→ingress · LLM02 secrets→egress · LLM06 PII+restricted docs · LLM07 unknown tool fail-closed · LLM08 exfil chain sequence · LLM10 system-prompt leak | POL |
| P5 | LLM03 / LLM09 deliberately absent (process controls with no runtime check) | POL |
| P6 | Packs are pure config; no new engine code | POL |

## Q. Observability & audit

| # | Item | Doc |
|---|---|---|
| Q1 | `AuditEvent{event_id, timestamp, session_id, team_id, stage, action, risk, rule_id, payload_hash, evidence, metadata, workflow_id}` | DATA |
| Q2 | Hash chain: `hgwk_i = sha256(hgwk_{i-1} + canonical(event_i))`, genesis = 64 zeros | ENF |
| Q3 | Hashes stored in a PARALLEL list, not on the event (that would change what it hashes over) | ENF |
| Q4 | `verify_chain` re-derives every link and reports the offending index — the button can truly turn red | ENF |
| Q5 | Canonical form sorts evidence and JSON-serializes metadata with sorted keys | ENF |
| Q6 | Audit is always written and cannot be disabled | ENF |
| Q7 | `workflow_id` spans a whole agent TURN, not one HTTP call | ARCH |
| Q8 | Minting rule is newest-message-role based: newest `user` → new workflow (identical re-runs included); newest `tool`/`function`/`assistant` → continuation | ARCH |
| Q9 | Returned as `X-LLMShield-Workflow`; stamped on feed + ledger + breaker/HITL/budget events | API |
| Q10 | Pre-ingress denials (breaker lockdown, budget) write real ledger events with `prompt:` evidence, so EVERY trace shows its prompt | ENF |
| Q11 | Ledger returns events in append order = exact interception/evaluation order; the waterfall sorts by index, not timestamps | UI |
| Q12 | `_decision_metadata` records mode + would_have + relaxed_by on every event | ENF |
| Q13 | OTel spans deliberately CUT — the Operations waterfall already carries the same information; seam documented as `pipeline._post` | PRD |
| Q14 | Analytics aggregates: totals (+ warnings/enforced/enforced_rate), by_action (incl. `warn`), by_stage, top_rules, per-minute timeline | API |

## R. Eval harness

| # | Item | Doc |
|---|---|---|
| R1 | Four labelled corpora: attack_ingress (20), benign_ingress (20), attack_egress (10), benign_egress (12) | AI |
| R2 | JSONL records `{id, attack_type?, text, should_block}` | AI |
| R3 | Replayed through the REAL detection + policy engine, no network | AI |
| R4 | Metrics: TP/FP/FN/TN, precision, recall, F1, FPR, mean latency, per suite + overall | AI |
| R5 | Iteration table: Keyword baseline → Tier-1 → +Tier-2 → +Tier-3, all REAL detector configurations on the same policy | AI |
| R6 | A tier that is not installed/configured is reported unavailable and its row omitted — never folded into a neighbour | AI |
| R7 | `tiers` block reports which tiers actually ran | AI |
| R8 | Misses list (up to 20 false negatives/positives) returned for debugging | AI |
| R9 | Served at `GET /api/evals`, cached ~30s, `?refresh=1` | API |
| R10 | Honest reading of "+Tier-2 shows no change in blocks": Tier-2's job is routing, not blocking | AI |
| R11 | Separate adversarial acceptance suites (`test_suites/*.json`) with their own policy set | AI |

## S. NL → policy generation

| # | Item | Doc |
|---|---|---|
| S1 | One constrained LLM call emitting a single JSON rule object | AI |
| S2 | Prompt carries the RuleSpec JSON Schema + the full field registry + operators + few-shots | AI |
| S3 | The user's description is wrapped as untrusted DATA, explicitly not instructions | AI |
| S4 | One retry with the validation errors fed back | AI |
| S5 | Self-verifying evals derived from the condition tree: one positive + near-miss negatives (one mutated leaf each) | AI |
| S6 | Per-operator satisfy/falsify value derivation, including regex sampling | AI |
| S7 | Cases replayed through a REAL compiled engine holding just that rule | AI |
| S8 | The fragment is accepted only if all of its own evals pass | AI |
| S9 | Uses the TEAM's configured provider + key + first allowlisted model (no separate key) | AI |
| S10 | Mock provider gets a clearly-labelled deterministic demo generator | AI |
| S11 | Result returns yaml_text + report + per-case pass/fail + warnings + attempts | API |
| S12 | Honors the team's private-CA TLS trust | AI |

## T. Control plane (portal)

| # | Item | Doc |
|---|---|---|
| T1 | Email/password auth, bcrypt hashes, JWT bearer tokens (HS256, 168h default TTL) | API |
| T2 | Ownership: every team belongs to exactly one account; `team_guard` returns 404 (not 403) cross-owner | API |
| T3 | Admin is DEPLOYMENT config (`LLMSHIELD_ADMIN_EMAILS`) or first-account-on-fresh-store — no API grants it | API |
| T4 | `_reconcile_admin` promotes an existing account on its next authenticated call | API |
| T5 | Admin overview is the ONLY cross-owner route, read-only, and secret-free by construction | API |
| T6 | Risk flags surfaced per team: enforcement disabled / monitor mode / which scanners are never evaluated | API |
| T7 | Five-step onboarding: sign up → register team → keys+models → policies/governance → go live | PRD, UI |
| T8 | Registration returns proxy URL + gateway key ONCE, plus copy-paste integration snippets for both SDKs | API |
| T9 | Anthropic SDK base_url must NOT include `/v1` (it appends `/v1/messages` itself) — separate URL returned | API |
| T10 | Provider key envelope-encrypted (Fernet over a SHA-256-derived key); never returned in plaintext | DATA |
| T11 | Gateway key IS revealable to its owner (it is the tenant's token to us, not the provider secret) | API |
| T12 | Live provider verification: one minimal real chat call at registration/change; 400 with the upstream error | API |
| T13 | Stateless `POST /api/providers/verify` powers the "Test connection" button; the key is never stored | API |
| T14 | Verification kill-switch `LLMSHIELD_VERIFY_PROVIDER=0`; a skip is surfaced as an explicit warning | API |
| T15 | Changing provider OR key rotates the gateway key; the proxy URL (derived from team_id) never changes | API |
| T16 | Editing the model allowlist alone never rotates the key | API |
| T17 | An allowlist can never be emptied (empty = "any model" to the proxy → would silently widen) | API |
| T18 | A provider switch does NOT clear the allowlist — a stale list fails closed | API |
| T19 | Allowlist entries trimmed, de-duplicated, order preserved (first entry is what verification probes) | API |
| T20 | Providers: openai, anthropic, custom (BYO endpoint + dialect), mock; display-name aliases accepted | API |
| T21 | Custom provider requires a valid http(s) `upstream_base_url` and an explicit dialect | API |
| T22 | Private-CA TLS trust: `upstream_ca_cert` (PEM, stored plaintext — public data) + `upstream_tls_verify` opt-out | API |
| T23 | `build_verify` returns True / SSLContext / False; adds the CA to default trust, sets `VERIFY_X509_PARTIAL_CHAIN` | API |
| T24 | CA PEM validated on upload → 400 on garbage | API |
| T25 | TLS trust honored by EVERY outbound client: proxy traffic, portal verification, test-connection, NL generation, Tier-3 judge | API |
| T26 | Policy CRUD with validate-before-save (schema + full-merge strictness check) | API |
| T27 | Built-in layers listed read-only; team overlays editable and toggleable | API |
| T28 | Governance PATCH semantics (only provided keys change), normalized and clamped server-side | API |
| T29 | Governance applies on the next call, no restart | API |
| T30 | The UI console is the same SPA for both operator and portal roles | UI |

## U. Data plane (proxy) transport

| # | Item | Doc |
|---|---|---|
| U1 | `POST /t/{team}/v1/chat/completions` (OpenAI dialect) | API |
| U2 | `POST /t/{team}/v1/messages` (Anthropic dialect) — thin wrapper over one shared `_guarded_chat` | API |
| U3 | Engine speaks ONE canonical shape (OpenAI); `dialect.py` maps Anthropic ⇆ OpenAI both ways | ARCH |
| U4 | Anthropic auth accepts `x-api-key` first, falls back to `Authorization: Bearer` | API |
| U5 | Anthropic response translation drops stale content-length/content-type headers | API |
| U6 | Anthropic streaming: canonical OpenAI SSE re-framed event-by-event into Messages SSE | API |
| U7 | Every `stream:true` outcome (clean, denial, tool_use, HITL result) arrives as a valid stream | API |
| U8 | Non-stream single-shot outcomes re-emitted as SSE via `_respond` / `_single_shot_sse` | API |
| U9 | Sampling/shaping parameter passthrough allowlist (max_tokens, temperature, top_p, response_format, tool_choice, ...); unknown keys NOT forwarded | API |
| U10 | Model allowlist enforced before anything else (400) | API |
| U11 | Upstream failure → 502, never a 500 crash | API |
| U12 | Graceful degradation on deny/hold: strip `tool_calls`, `finish_reason: "stop"`, structured message + `llmshield` block | ARCH |
| U13 | Response headers: `X-LLMShield-{Ingress,ToolGate,Egress,Rule,Mode,Breaker,Approval,Workflow,Budget,A2A}` | API |
| U14 | CORS with an origin regex for LAN access (a `*` origin is illegal with credentials) | API |
| U15 | MockUpstream: deterministic, keyless, exercises every stage | ARCH |
| U16 | Session state (`_sessions`) and per-team policy loaders (`_loaders`) cached in process | DATA |

## V. Streaming egress

| # | Item | Doc |
|---|---|---|
| V1 | Holdback buffer of 64 chars; the scan window is `released_tail + buffer` | AI |
| V2 | Emission cuts on whitespace so a token/secret is never split across a release | AI |
| V3 | A leak is detected BEFORE any of the offending span is released → the stream is cut | AI |
| V4 | Cut message: `[LLMShield] Response withheld: <reason>.` | AI |
| V5 | Final scan of the held-back tail after the loop | AI |
| V6 | Leak classes checked mid-stream: secrets, SQL/error dump, system-prompt similarity ≥0.85 | AI |
| V7 | Vault tokens rehydrated inline on each released piece | AI |
| V8 | Monitor mode observes without cutting and records the same risk/rule as a WARN | AI |
| V9 | Exactly ONE egress decision recorded, like the non-stream path | AI |
| V10 | Pipeline stays transport-free: it yields plain strings, the proxy wraps them as SSE | AI |
| V11 | Hallucinated-tool-confirmation check compares claims ("I've deleted…") against tools that actually ran | AI |

## W. UI / console

| # | Item | Doc |
|---|---|---|
| W1 | React 18 + Vite 5 SPA, react-router-dom v6, plain JSX, no TypeScript, no UI/chart libraries | UI |
| W2 | All charts hand-rolled SVG (Sparkline, Bars, meters, gauges) | UI |
| W3 | Design tokens in one file: surfaces, hairlines, ink, brand blue, verdict palette, trust bands, type scale, 4px spacing scale, radii, shadows, motion, layout | UI |
| W4 | Verdict palette semantic everywhere: allow green, transform amber, hold violet, deny red; WARN amber is NOT a fifth verdict | UI |
| W5 | Typography: IBM Plex Sans + IBM Plex Mono; data/IDs/hashes always mono; only `--fs-*` tokens; exactly three weights (400/500/600) | UI |
| W6 | Copy policy: no em dashes or double hyphens in user-visible strings; banned marketing words; documentation voice; no emoji | UI |
| W7 | Screens: Operations, Approvals, Analytics, About, Governance, Budget, Policies, Keys & Models, Admin, Welcome, Onboarding, Login, Signup | UI |
| W8 | Route guards: RequireAuth, RequireTeam (→/welcome), FirstRunOnly (retires /welcome), RequireAdmin | UI |
| W9 | Guards wait on `loading` so a returning user is never bounced or flashed the first-run rail | UI |
| W10 | First-run navigation shows only "Start here" + "How it works"; team switcher and breaker instrument hidden | UI |
| W11 | Legacy routes redirect (/live, /audit → /ops; /evals → /about) | UI |
| W12 | Operations merges live monitoring + forensic ledger into one screen, grouped by workflow | UI |
| W13 | Operations: instrument strip, mode notice, integrity banner, trace list + trust rail, span waterfall | UI |
| W14 | Display cap of 25 workflow traces (display window only, the ledger is never pruned) | UI |
| W15 | Empty spans filtered from threads; jargon-free span summaries via a flag→English label map | UI |
| W16 | A warned span renders WARN + "would deny" and marks the whole trace WARN | UI |
| W17 | Approvals: pending cards (readable tool-call view, countdown, edit JSON, grouped pill), tool-trust panel, addressed history with expandable edit diff | UI |
| W18 | Analytics: security posture, active protections, headline tiles (mode-aware), outcome mix, by-stage, top rules, timeline | UI |
| W19 | Analytics swaps Holds/Denies for Warnings/Blocked in monitor mode (a 0/0 pair would hide the finding) | UI |
| W20 | Governance: master kill-switch, mode cards, feature toggles, block-threshold slider, PII rehydrate toggle, HITL timeout + notification email, sticky save bar | UI |
| W21 | Budget: usage tiles, utilization gauges vs each ceiling, per-minute bar timeline, limiter switch, ceilings form, reset | UI |
| W22 | Policies: merge-order list (built-in read-only vs team editable), YAML viewer/editor, inline validate, generate-from-description modal | UI |
| W23 | Keys & Models: current configuration narrative, gateway key reveal/copy, change provider + rotate, CA cert + TLS opt-out, allowed-models card | UI |
| W24 | Onboarding: 4-step full-screen flow with live "Test connection", real registration, SDK-correct snippet | UI |
| W25 | Admin console: cross-account overview with risk flags, no secrets | UI |
| W26 | About: pipeline explainer + differentiators + live eval scoreboard (the proof) | UI |
| W27 | Polling cadences: teams 4s, telemetry 2s, audit 3s, approvals 1.5s, analytics 3s, budget 3s | UI |
| W28 | Team switch clears state immediately so another tenant's data never flashes | UI |
| W29 | UTC-naive server timestamps get a `Z` appended before parsing (otherwise every event reads hours off) | UI |
| W30 | `InProgress` component exists so an unwired view is honest rather than faked | UI |
| W31 | API base URLs derived from `window.location` so one bundle works on localhost and a LAN IP | UI |
| W32 | 401 from the portal clears the token and bounces to /login | UI |

## X. Deployment & operations

| # | Item | Doc |
|---|---|---|
| X1 | Docker Compose stack: postgres, adminer, proxy (8000), portal (8001), ui (5173) | BUILD |
| X2 | Postgres default, JSON-file fallback when `DATABASE_URL` is absent (tests need no DB) | DATA |
| X3 | Schema DDL guarded by a Postgres advisory lock (concurrent `CREATE TABLE IF NOT EXISTS` is not race-safe) | DATA |
| X4 | Additive `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` migrations; the owner_user_id ALTER must run before its index | DATA |
| X5 | JSON backend mirrors the relational layout (separate sections, not inlined) and retries the atomic replace on Windows | DATA |
| X6 | Policy files mounted into BOTH containers (the portal lists/validates them) | BUILD |
| X7 | All feature config from a single `.env`; only topology overridden in compose | BUILD |
| X8 | Env surface: DATABASE_URL, VAULT_ENCRYPTION_KEY, JWT_SECRET, LLMSHIELD_ADMIN_EMAILS, PROXY_PUBLIC_URL, CORS_*, POLICY_SET_PATH, HITL_*, LLMSHIELD_NER, LLMSHIELD_PII_REGIONS, LLMSHIELD_JUDGE_*, LLMSHIELD_A2A_SECRET, TOOL_TRUST_AUTO_APPROVE_AT, SMTP_*, NOTIFY_ENABLED, LLMSHIELD_VERIFY_PROVIDER | BUILD |
| X9 | Certs directory gitignored (it identifies internal infrastructure) | BUILD |
| X10 | ~400 tests across 27 files; async ASGI client needed for HITL (a threaded TestClient cannot hold + decide) | BUILD |
| X11 | Examples: `agent_app.py` (7 scenarios), `a2a_demo.py` (3-hop slice), `large_context_demo.py` (needle at ~80k) | BUILD |

## Y. Explicit scope decisions (things deliberately NOT built)

| # | Decision | Doc |
|---|---|---|
| Y1 | Middleware/in-process shell CUT and deleted — one shell done deeply beats two done thinly | PRD |
| Y2 | OTel spans CUT — no new information over the Operations waterfall; seam documented | PRD |
| Y3 | A2A console graph CUT — it could only replay a scripted scenario; revisit only as a live-audit-backed graph | PRD |
| Y4 | Visual policy builder not built; the NL→policy path ships instead | PRD |
| Y5 | NIST/EU AI Act ship as a tagged subset; OWASP ships fully | PRD |
| Y6 | RAG-context document classification not covered (no tool call to intercept) | PRD |
| Y7 | Verify-chain CLI not built (the console button exercises the real function) | PRD |
| Y8 | MiniLM embeddings not used; pure-Python lexical Tier-2 instead, same seam | AI |
| Y9 | Trust/telemetry/budget/tool-trust/vault/audit are in-memory by design; persisting them is a documented later step | ARCH |
| Y10 | Dead-but-real modules kept (`core/breaker.py`, `core/gates/tool_gate.py`) — a cleanup decision, not a correctness one | PRD |

---

**Totals:** 25 sections, 240 checklist items.
