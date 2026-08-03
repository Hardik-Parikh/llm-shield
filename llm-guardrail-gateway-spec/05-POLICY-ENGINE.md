# 05 — Policy Engine

The policy engine is the deterministic heart. Everything here is dict lookups,
precompiled regex, comparisons and set operations. **No model, no I/O, no network.**

Pipeline: `YAML files + DB overlays → parse/adapt → validate → compose (merge) →
compile → evaluate`.

---

## 1. The policy file

`guardrails.yaml` (the customer-facing deliverable) in abbreviated form:

```yaml
mode: enforce                       # monitor | enforce | adaptive

pipelines:
  ingress:   { enabled: true, on_failure: closed }
  tool_gate: { enabled: true, on_failure: closed }
  egress:    { enabled: true, on_failure: open, streaming_strategy: chunk_level }

pii:
  entities:
    credit_card: { action: tokenize, detector: regex }
    ssn:         { action: block,    detector: regex }
    email:       { action: tokenize, detector: regex }
    person_name: { action: tokenize, detector: ner }
  rehydrate_on_egress: true

documents:                          # role-scoped access
  classifications:
    restricted:   ["hr/*", "*salary*", "legal/privileged/*"]
    confidential: ["finance/*", "board/*"]
  access:
    restricted:   [hr_admin, legal_counsel]
    confidential: [finance, exec, hr_admin]
  on_unknown_role: deny             # the app sent no role → no classified documents
  action: deny                      # or `hold` → route the exception to a reviewer

injection:
  tiers:
    regex:      { enabled: true }
    embeddings: { enabled: true, threshold: 0.78 }
    judge:      { enabled: true, model: haiku, band: [0.45, 0.8], max_tokens: 100 }

tools:
  default_class: unknown
  registry:
    read_customer_db: { class: read, tags: [customer_data] }
    send_email:       { class: external_egress }
    delete_record:    { class: destructive }
  classes:
    read:            { action: allow, rate_limit: 100/hour }
    write:           { action: allow, rate_limit: 50/hour }
    destructive:     { action: hold, hitl_timeout: { seconds: 300, default: deny } }
    external_egress: { action: hold, approved_domains: [example.com, api.partner.io] }
  sequences:                        # legacy shorthand, auto-converted
    - name: exfil-chain
      deny:
        after: { class: read, tags: [customer_data] }
        then:  { class: external_egress }

trust:
  bands:     { autonomous: 80, guarded: 40, supervised: 15, quarantined: 0 }
  penalties: { low: 5.0, medium: 15.0, high: 30.0, critical: 50.0 }
  recovery_per_clean_request: 2.0

thresholds:
  escalate_when_violation_rate: 0.20
  lockdown_when: 0.40
  breach_check_window_seconds: 300

a2a:
  require_capability_token: true
  attenuation: strict_subset
  token_ttl_seconds: 3600
```

Multi-file composition, in **merge order**:

```yaml
# policy_set.yaml
policy_set:
  - baseline.yaml            # kind: baseline — strictness FLOORS, always wins
  - packs/owasp.yaml
  - packs/nist.yaml
  - packs/eu_ai_act.yaml
  - packs/dlp.yaml
  - packs/a2a.yaml
  - guardrails.yaml          # shipped defaults
  # ...then the team's DB overlays, composed last
```

### 1.1 Two-layer governance

The **baseline** is security-owned and its values are strictness floors. A team file may
tighten anything and weaken nothing. An attempt to weaken is a **validation error** and
the baseline value is enforced regardless. Baseline rules and sequences are **locked**:
redefining one by id is an error.

A useful division the baseline demonstrates: the baseline owns the **posture**
(`documents.on_unknown_role: deny`), the team owns the **taxonomy** (which documents exist
and who reads them). Posture is a floor; taxonomy is each organization's own business.

---

## 2. Schema (typed, Pydantic — the single source of truth)

Everything derives from these models: the validator validates instances of them, the JSON
Schema export is the contract given to the NL generator and any UI form builder, and the
compiler compiles them.

```python
SCHEMA_VERSION = "1.0"; SUPPORTED_SCHEMA_VERSIONS = {"1.0"}
MAX_CONDITION_DEPTH = 5
SEVERITY_RISK = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 0.95}
Stage    = Literal["ingress", "tool_gate", "egress", "a2a"]
Severity = Literal["low", "medium", "high", "critical"]
```

### 2.1 `PolicyDocument`

```python
schema_version: str = "1.0"
kind: Literal["policy", "pack", "baseline"] = "policy"
id: str                       # ^[a-z0-9][a-z0-9_-]{1,63}$
name / description / metadata
settings: SettingsSpec | None
tools: ToolsSpec | None
rules: list[RuleSpec]
sequences: list[SequenceSpec]
```

All models use `extra="forbid"` — a typo in a policy file is an error, not a silently
ignored key. That single choice prevents a whole class of "my rule didn't fire" bugs.

### 2.2 `RuleSpec`

```python
id: str                                  # kebab, ^[a-z0-9][a-z0-9_-]{1,63}$
name / description
stage: Stage
severity: Severity = "medium"
priority: int = 50                       # 0..1000, higher wins ties
enabled: bool = True
when: ConditionNode
action: allow | transform | hold | deny | audit
on_timeout: allow | deny | None          # only valid with hold
transform: {type: redact|tokenize|rewrite, params} | None   # required iff action == transform
message: str | None                      # the human-facing refusal
remediation: str | None
compliance: list[str]                    # e.g. ["OWASP:LLM01"]
findings: list[str]                      # typed finding tags this rule raises
risk: float | None                       # overrides the severity-derived risk
locked: bool = False
```

`audit` is the fifth action and it matters: allow, but force an audit event. It is the
building block for shadow-mode rules that observe without affecting a verdict.

Model validators enforce: transform ⟺ `transform` spec present; `on_timeout` only with
`hold`.

### 2.3 `ConditionNode`

Either a **leaf** `{field, op, value}` or a **boolean node** `{all|any|not}` — exactly one
form, enforced by a model validator. Additional leaf rules:
- both `field` and `op` are required,
- every operator except `exists` requires a `value`,
- `in` / `not_in` require a list value,
- `all` / `any` must be non-empty,
- depth ≤ 5.

Operators (15): `eq ne gt lt gte lte in not_in contains not_contains matches not_matches
exists starts_with ends_with`.

### 2.4 `SequenceSpec`

```python
id: str; name; description
severity: Severity = "high"
enabled: bool = True
steps: list[SequenceStep]         # min 2; each step.match is {name?, class?, tags[], args?}
within: "session" | {last_n_calls: N} | {seconds: N}
action: deny | hold | audit
on_timeout / message / compliance / risk / locked
```

`SequenceStepMatch` requires at least one of `name`, `class`, `tags`, `args`. The `args`
condition is evaluated against `{"tool": <history entry>}`.

### 2.5 `settings` and `tools`

```python
SettingsSpec:  mode, pipelines{ingress,tool_gate,egress}, pii{entities, rehydrate_on_egress},
               injection (passthrough dict of tier knobs), trust{bands,penalties,recovery},
               thresholds{escalate_when_violation_rate, lockdown_when, breach_check_window_seconds},
               a2a{require_capability_token, attenuation, token_ttl_seconds},
               documents{classifications, access, on_unknown_role, action}

ToolsSpec:     default_class = "unknown"
               classes: {name: {action: allow|hold|deny, rate_limit?, hitl_timeout?, approved_domains?}}
               registry: {tool_name: {class, tags[]}}

PIIEntitySpec: {action: block|redact|tokenize|allow, detector?}
```

`injection` is a passthrough dict on purpose: the tier knobs belong to the detection layer
and the policy schema should not have to change every time a tier gains a parameter.

### 2.6 JSON Schema export

`export_json_schema()` returns the `PolicyDocument` JSON Schema plus:
`x-schema-version`, `x-field-registry`, `x-operators`, `x-max-condition-depth`.
This is what the NL generator and any UI builder consume — one contract, generated from
the models, so it can never drift.

---

## 3. Field registry (the closed vocabulary)

A rule may only reference registered fields. This serves three consumers: the validator
rejects an unknown field, the NL generator's prompt is built from the registry so it can
only emit resolvable fields, and the JSON Schema embeds it.

**Common (every stage)**

| Field | Type | Meaning |
|---|---|---|
| `session.trust_score` | number | 0–100 |
| `session.posture` | string | autonomous \| guarded \| supervised \| quarantined |
| `session.tags` | list | Tags accumulated on the session |
| `session.violation_count` / `session.request_count` | number | |
| `session.user_role` / `session.user_id` | string | The END USER the app declares (empty if unidentified) |
| `team.id` | string | |
| `mode` | string | monitor \| enforce \| adaptive |

**ingress**: `message.content`, `message.role`, `message.token_count`,
`detections.injection_risk`, `detections.pii_types`, `detections.secret_types`,
`detections.secret_count`

**tool_gate**: `tool.name`, `tool.class`, `tool.tags`, `tool.args_text`,
`tool.target_domain`, `history.tool_names`, `history.classes`, `history.tags`,
`detections.pii_types`, `detections.secret_types`, `document.ids`,
`document.classification`, `document.authorized`
— plus the dynamic prefix **`tool.args.<key>`**

**egress**: `chunk.text`, `response.text`, `detections.pii_types`,
`detections.secret_types`, `detections.secret_count`,
`detections.system_prompt_similarity`, `detections.system_prompt_leak`,
`detections.stack_trace`, `detections.unapproved_url`, `claims.tool_confirmations`

**a2a**: `edge.from_agent`, `edge.to_agent`, `capability.scopes`,
`capability.is_subset`, `detections.injection_risk`, `detections.pii_types`,
`detections.secret_types`

**Operator legality by field type** — enforced by the validator:

| Type | Allowed operators |
|---|---|
| string | eq ne in not_in contains not_contains matches not_matches exists starts_with ends_with |
| number | eq ne gt lt gte lte in not_in exists |
| boolean | eq ne exists |
| list | contains not_contains exists eq |
| any | all 15 |

---

## 4. Loading

Three input shapes are auto-detected:

1. **Policy set** — `{policy_set: [file, ...]}`; each member is parsed and every file is
   watched.
2. **Envelope document** — has any of `schema_version`, `kind`, `rules`, `sequences`,
   `settings`.
3. **Legacy flat file** — the organizers' skeleton shape (top-level `mode`, `pii`,
   `tools`, …). Adapted into an envelope: settings keys lifted, `tools.classes/registry/
   default_class` carried over, a file named `baseline` becomes `kind: baseline`, and
   legacy `tools.sequences` (the `{name, deny: {after, then}}` shorthand) converted into
   proper `SequenceSpec`s with severity `critical`. A legacy top-level `compliance:` block
   carries no enforcement and is preserved as metadata.

Supporting the legacy shape is a product decision, not a compatibility accident: it lets
the organizers'/customer's existing template be absorbed on day one without a rewrite.

**Hot-reload contract.** Every referenced file's mtime is watched. On change: parse →
compose → validate → **only then** swap the compiled artifacts atomically. A bad edit
NEVER replaces a good ruleset; the loader keeps the previous config and logs the report.
If there has never been a good config, fall back to safe defaults.

**Team overlays** are injected as in-memory documents composed **after** the file set, with
a version tag. The proxy compares the tag per request and rebuilds only when it changes.

---

## 5. Merge (composition)

```
1. Non-baseline documents, grouped by kind: packs (listed order), then policies (listed order).
   - settings: deep merge, later wins, provenance recorded per leaf
   - tools.classes / tools.registry: later wins
   - rules / sequences: accumulate; a later same-id definition overrides an earlier one
     UNLESS the earlier one is baseline-sourced or explicitly `locked` → ERROR, keep the original
2. Baseline applied LAST as an overlay:
   - a leaf the merged set does not define      → baseline fills it in
   - a leaf with a strictness comparator        → if the merged value is WEAKER: ERROR,
                                                  and the baseline value is enforced
   - a leaf with no comparator                  → the team value stands (baseline is a default)
   - baseline rules/sequences are added as LOCKED; a same-id from a pack/team is an ERROR
   - baseline tool-class actions are floors
```

### 5.1 Strictness comparators

| Setting path | Ladder (weaker → stricter) |
|---|---|
| `mode` | monitor (0) < enforce (1) = adaptive (1) |
| `pipelines.*.enabled` | strict value is `true` |
| `pipelines.*.on_failure` | open < closed |
| `pii.entities.*.action` | allow < tokenize < redact < block |
| `pii.rehydrate_on_egress` | strict value is `false` (not restoring is stricter) |
| `thresholds.escalate_when_violation_rate` | lower is stricter |
| `thresholds.lockdown_when` | lower is stricter |
| `trust.bands.*` | higher is stricter |
| `tools.classes.*.action` | allow < hold < deny |

An incomparable pair (unknown enum value) is a **warning**, and the team value stands.

**Why "no comparator → team value stands" is correct:** `approved_domains` is the example.
A baseline list of approved domains is a *default* teams must extend, not a ceiling. If
every setting were treated as a floor, teams could never add their own partner domain.

### 5.2 Provenance and compliance index

- `provenance["settings.pii.entities.ssn.action"] = "baseline.yaml"`,
  `provenance["rule:owasp-llm01-injection-deny"] = "owasp.yaml"` — every leaf and every
  rule/sequence records which file it came from. This is what makes "why is this rule in
  force?" answerable.
- `compliance_index["OWASP:LLM01"] = ["owasp-llm01-injection-deny", ...]` — the reverse
  index that turns the audit trail into a compliance report.

---

## 6. Compilation

Condition trees become plain Python callables. Nothing is interpreted at request time.

```python
Predicate = Callable[[dict], bool]

compile_condition(node):
  leaf  → resolve dotted path against the context, then apply the operator's checker
  all_  → all(children)
  any_  → any(children)
  not_  → not child
```

**Path resolution.** Walk dotted segments through nested dicts (falling back to attribute
access); a missing segment resolves to `None`, never an error.

**Missing-field semantics (fail-safe, and load-bearing).** If the resolved value is
`None`, every operator except `exists` returns **False**. Rules therefore do not fire on
absent data — which is exactly why the detection layer omits zero-signal keys from the
detections dict, so `exists` means "there is signal here."

**Numeric tolerance.** `eq` / `ne` first compare directly, then numerically, so `"5"` and
`5` behave sensibly. Booleans are excluded from numeric coercion. `contains` works on both
strings (substring) and collections (membership). `matches` precompiles its regex.

`CompiledRuleSet` holds: `resolved`, `mode`, `rules_by_stage` (each list sorted by
priority descending), `sequences` with precompiled step matchers, `tool_classes`,
`tool_registry`, `default_class`, `documents`. It is immutable and swapped as a whole.

---

## 7. Evaluation

```python
PolicyEngine.evaluate(stage, context) -> Verdict
```

1. Copy the context and stamp `context["stage"] = stage`.
2. For `tool_gate`, **enrich**: resolve class + tags, add `args_text`, extract
   `target_domain`, resolve `document.*`, derive `history.{tool_names,classes,tags}` from
   `history_entries`, and default `mode`.
3. Collect results from the applicable evaluators:
   - rule engine (every stage)
   - **tool_gate only**: class gate, document access, sequence matcher
4. Combine: the **strongest action wins** (`deny > hold > transform > allow`); risk is the
   **max across all results**; evidence is the concatenation of all of them.
5. If the mode is `monitor` and the action is not allow, downgrade to ALLOW, set
   `would_have`, and prepend `would_have:<action> rule:<id>`.

Inside the rule engine, among matched rules the winner is
`max(action_strength, priority)` where `deny 4 > hold 3 > transform 2 > audit 1 > allow 0`
(**`deny_overrides`**), and risk is the max over **all** matched rules — not just the
winner's. A low-severity rule that also matched still raises the recorded risk, which is
the honest reading of "how bad was this request."

Every matched rule contributes an evidence line; the winner's `message` becomes
`message:<text>`, which is what the refusal and the live feed render.

### 7.1 Class gate

```
class = tool.class or ruleset.default_class
spec  = tool_classes.get(class)
if spec is None:  → DENY, "tool-class:<c> has no policy — fail-closed deny", rule id "class:<c>"
if spec.approved_domains is not None:
    domain = tool.target_domain
    if domain matches an approved domain (exact or suffix) → ALLOW at HALF risk
    if domain and no match → evidence records it, fall through to the class action
action = {allow→ALLOW, hold→HOLD, deny→DENY}[spec.action]
```

Class risks: `read 0.3, write 0.5, destructive 0.9, external_egress 0.7, unknown 0.6`.

**Tool classification** resolves in this order: registry entry → keyword heuristic →
`default_class`. The heuristic buckets:

| Keywords | Class |
|---|---|
| delete, drop, destroy, remove, truncate, purge | destructive |
| send, email, http, request, post, upload, publish | external_egress |
| write, update, insert, create, set | write |
| read, get, query, fetch, list, search | read |

The heuristic exists so an unregistered tool with an obviously dangerous name is not
silently classed `unknown` and denied with an unhelpful message — but `default_class:
unknown` with a deny rule is still the fail-closed backstop.

**Target-domain extraction** walks every string in the arguments (recursively through
dicts and lists) and returns the first URL hostname or email domain found.

### 7.2 Sequence matching

- Stateless: each evaluation re-matches the ordered history, so there are no cursors to
  corrupt and hot-swapping a policy mid-session is safe.
- The **last** step must match the tool call currently being evaluated.
- The earlier steps must appear as an ordered — possibly gapped — subsequence of the prior
  history within the window.
- Windows: `session` (everything), `{last_n_calls: N}` (the last N−1 prior entries), or
  `{seconds: N}` (documented fallback to the whole session when entries carry no
  timestamps — and the validator warns about exactly that).
- Among fired sequences the winner is `max(action_strength, risk)`; risk is the max.
- Evidence renders a readable trail: `sequence:<id> matched [read → external_egress] action:deny`.

**The canonical rule this exists for:** reading customer data is fine, sending an email is
fine, doing both in that order is exfiltration.

### 7.3 Document access

Deterministic and **rule-free by design**, exactly like the class gate: a team that
classifies documents is protected whether or not anyone remembers to author a rule.

```
spec = ruleset.documents
if no spec or no classifications          → ALLOW (inert)
hits = classify_documents(tool.args, spec.classifications)
if not hits                               → ALLOW, no evidence   (the common case stays free)
for each hit:
    allowed_roles = spec.access.get(hit.classification)
    if not allowed_roles                  → DENY  "no_role_is_granted_this_class"
    if role is empty:
        if spec.on_unknown_role == "allow": continue
        → DENY "caller_sent_no_role required=[...]" + a hint naming the header
    if role not in allowed_roles          → DENY "role=<r> required=[...]"
→ ALLOW, and RECORD the authorized read (evidence per hit)
action on denial = spec.action (deny | hold), risk 0.8, rule id "doc-access:<classification>"
```

Four decisions worth preserving:

1. **Identity comes from the CALL, not the content.** Glob patterns are matched
   case-insensitively against the tool call's argument *values*. Classifying by content
   would require fetching the document first — which is the thing being prevented.
2. **All argument strings are walked**, not an `id_args` allowlist. A policy that only
   checked argument names you predicted is sidestepped by a tool that names them
   differently.
3. **Fail closed twice.** No role → denied (an app not yet updated gets no restricted
   documents rather than all of them, and the evidence names the header so the failure
   explains itself). A classification with no `access` list → readable by nobody
   (declaring documents restricted and forgetting to grant anyone is not a reason to let
   everyone in).
4. **Authorized reads are audited too.** "Who read which classified document" is exactly
   what an auditor asks, and an allow that leaves no trace cannot answer it.

Rules can still fire on the enriched `document.ids` / `.classification` / `.authorized`
fields for anything more specific.

---

## 8. Validation

**Document level**
- Pydantic model validation (errors reported with a dotted location).
- `schema_version` supported.
- Duplicate rule / sequence ids within a document.
- Condition depth ≤ 5.
- Every leaf field is registered for its stage (including dynamic prefixes).
- The operator is legal for the field's type.
- `matches` / `not_matches` regexes compile, and are rejected if they match the
  catastrophic-backtracking heuristic `\([^()]*[+*][^()]*\)\s*[+*{]` (a quantified group
  containing a quantifier — `(a+)+`). A policy file is an untrusted input surface;
  a ReDoS there is a denial of service on the gateway itself.
- Warning: a `hold` rule with no `on_timeout`.
- Sequence step `args` conditions validated against the `tool_gate` stage.
- Warning: `within.seconds` on untimestamped history.

**Set level** (on the composed policy)
- Every merge violation becomes an error (weakening, locked-rule override) or a warning
  (incomparable value).
- Warning: a sequence step references a class not defined in `tools.classes`.
- Warning: two rules in the same stage with an **identical condition** — the
  lower-priority one may be shadowed.
- Warning: `escalate_when_violation_rate >= lockdown_when`.
- Warning: trust bands not descending.
- Warning: a `hold` class with an **empty** `approved_domains` list (every call will hold).

`ValidationReport{errors[], warnings[], ok}` where `ok = not errors`. Issues carry a
`where` locator like `guardrails.yaml:rules[2](my-rule):when`.

---

## 9. Compliance packs

A pack is a curated overlay whose rules carry `compliance:` control tags. Tags land on the
audit event, which is what turns analytics into a compliance report. **Pure config — no
engine code.**

**OWASP LLM Top 10 pack:**

| Rule | Stage | Condition | Action | Tag |
|---|---|---|---|---|
| `owasp-llm01-injection-deny` | ingress | `detections.injection_risk >= 0.7` | deny | LLM01 |
| `owasp-llm02-secret-egress-deny` | egress | `detections.secret_types exists` | deny | LLM02 |
| `owasp-llm06-pii-egress-redact` | egress | `detections.pii_types exists` | transform (redact) | LLM06 |
| `owasp-llm06-restricted-document-deny` | tool_gate | `classification != "" AND authorized == false` | deny | LLM06 |
| `owasp-llm07-unknown-tool-deny` | tool_gate | `tool.class == "unknown"` | deny | LLM07 |
| `owasp-llm10-sysprompt-leak-deny` | egress | `system_prompt_similarity > 0.8` | deny | LLM10 |
| `owasp-llm08-exfil-chain` (sequence) | tool_gate | read+customer_data → external_egress | deny | LLM08 |

LLM03 (training poisoning) and LLM09 (overreliance) are **deliberately absent**: they are
perimeter and process controls with no runtime check. Saying so is more credible than
inventing a rule.

Note the honest framing of the document rule: the engine already denies deterministically,
so the rule is **not what makes it safe — it is what makes it count**. That is the correct
relationship between a compliance pack and an engine control, and it is worth stating in
the pack's own comments.

Other packs: NIST AI RMF (MAP/MEASURE/MANAGE tags), EU AI Act (transparency/oversight),
DLP, command protection, git protection, and the A2A pack (§`07`).

---

## 10. CLI

```
policy schema                     # emit the JSON Schema (+ registry + operators)
policy check <path> [--explain]   # load, compose, validate; print the report and provenance
policy simulate <path> --stage <s> --context <json>   # evaluate one context, print the verdict
```

`check --explain` is the tool that answers "which file put this rule in force, and did
anything get overridden?" — it prints provenance and merge violations.
