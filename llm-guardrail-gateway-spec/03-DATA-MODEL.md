# 03 — Data Model

Two categories of state: **durable** (Postgres, with a zero-dependency JSON-file fallback
so tests need no database) and **process-local** (live operational state and the audit
chain). Section 5 explains why each in-memory structure is in memory.

---

## 1. Durable schema (Postgres)

### 1.1 `users`

```sql
CREATE TABLE IF NOT EXISTS users (
    user_id        TEXT PRIMARY KEY,             -- "u-" + 8 hex
    email          TEXT UNIQUE NOT NULL,         -- lowercased, trimmed
    password_hash  TEXT NOT NULL,                -- bcrypt
    name           TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    is_admin       BOOLEAN NOT NULL DEFAULT FALSE
);
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE;
```

`is_admin` is **deployment configuration, not a tenant role**. It is set from an
`ADMIN_EMAILS` allowlist, or from being the first account on a fresh store so a new
deployment is never left with no operator. **No API route grants it**, so admin is not an
escalation target. An account that already existed when its email was added to the
allowlist is promoted on its next authenticated call.

Public projection (never includes the hash): `{user_id, email, name, created_at, is_admin}`.

### 1.2 `teams`

```sql
CREATE TABLE IF NOT EXISTS teams (
    team_id                TEXT PRIMARY KEY,     -- slug(name) + "-" + 6 hex
    name                   TEXT NOT NULL,
    gateway_key            TEXT UNIQUE NOT NULL, -- "gwk_" + random; the tenant's api_key TO us
    provider               TEXT NOT NULL,        -- openai | anthropic | custom | mock
    upstream_base_url      TEXT NOT NULL,
    provider_key_encrypted TEXT NOT NULL,        -- envelope-encrypted; ciphertext only
    upstream_dialect       TEXT NOT NULL DEFAULT 'openai',   -- custom only: openai | anthropic
    upstream_ca_cert       TEXT NOT NULL DEFAULT '',         -- PEM; PUBLIC data, stored plaintext
    upstream_tls_verify    BOOLEAN NOT NULL DEFAULT TRUE,    -- explicit dev-only opt-out
    model_allowlist        JSONB NOT NULL DEFAULT '[]',
    policy_set_path        TEXT NOT NULL DEFAULT 'policy_set.yaml',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    owner_user_id          TEXT REFERENCES users(user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_teams_gateway_key ON teams (gateway_key);
CREATE INDEX IF NOT EXISTS idx_teams_owner       ON teams (owner_user_id);
```

Everything the proxy needs to serve a request is on this row:
`team_id` + `gateway_key` authenticate · `provider` + `upstream_base_url` + encrypted key
say who to forward to · `model_allowlist` says what may be called · `policy_set_path` says
which policy file to load.

**Redacted projection** (what any API returns): drop `provider_key_encrypted` entirely,
replace `gateway_key` with a 12-character `gateway_key_preview`, and normalize governance.

**Provider key encryption.** Fernet (AES-128-CBC + HMAC) with a key derived
`SHA-256(VAULT_ENCRYPTION_KEY)` → urlsafe-b64. Stored with a `fernet:` prefix. A
clearly-labelled `b64:` fallback exists only so the demo runs if the crypto library is
missing — never production. Decryption tolerates legacy plaintext.

**Why the CA cert is stored in plaintext:** a CA certificate is public data. Treating it
as a secret would be theatre and would prevent showing it in the console.

### 1.3 `team_governance`

One row per team. A proper configuration table — **never a file, never a JSON blob on the
team row**, so it is tenant-scoped by primary key and cascade.

```sql
CREATE TABLE IF NOT EXISTS team_governance (
    team_id              TEXT PRIMARY KEY REFERENCES teams(team_id) ON DELETE CASCADE,
    enforcement_enabled  BOOLEAN NOT NULL DEFAULT TRUE,
    mode                 TEXT    NOT NULL DEFAULT 'enforce',   -- monitor|enforce|adaptive
    block_threshold      DOUBLE PRECISION NOT NULL DEFAULT 0.78,
    prompt_injection     BOOLEAN NOT NULL DEFAULT TRUE,
    pii                  BOOLEAN NOT NULL DEFAULT TRUE,
    secrets              BOOLEAN NOT NULL DEFAULT TRUE,
    tool_protection      BOOLEAN NOT NULL DEFAULT TRUE,
    egress_verification  BOOLEAN NOT NULL DEFAULT TRUE,
    pii_rehydrate        BOOLEAN NOT NULL DEFAULT TRUE,
    budget_enabled       BOOLEAN NOT NULL DEFAULT FALSE,
    max_requests_per_min INTEGER NOT NULL DEFAULT 0,           -- 0 = unlimited
    max_tokens_per_min   INTEGER NOT NULL DEFAULT 0,
    token_budget         BIGINT  NOT NULL DEFAULT 0,
    hitl_timeout_seconds INT     NOT NULL DEFAULT 120,
    notification_email   TEXT    NOT NULL DEFAULT '',
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

| Field | Semantics the runtime actually implements |
|---|---|
| `enforcement_enabled` | Team-level kill switch. Off ⇒ the team runs in **monitor** whatever `mode` says |
| `mode` | Overrides the compiled policy file's mode, per request |
| `block_threshold` | Risk at/above which a decision counts as a block |
| `prompt_injection`, `pii`, `secrets`, `tool_protection`, `egress_verification` | **Off means not even evaluated.** The detector never runs, so no signal exists and no rule can fire on it. This is the contract — not "detected but allowed" |
| `pii_rehydrate` | On: egress restores the real value from the vault. Off: the app receives the mask; the real value never leaves the gateway. Irreversible `redact` is unaffected |
| `budget_enabled` + three ceilings | Pre-upstream limiter; 0 = unlimited |
| `hitl_timeout_seconds` | Clamped 5–3600 |
| `notification_email` | Empty disables email |

**Normalization is mandatory on read and write.** A partial or arbitrary governance dict
is coerced onto the known schema: unknown keys dropped, bad types replaced with the
default, `mode` restricted to the enum, floats clamped to [0,1], integers floored at 0,
timeout clamped. Also migrate a legacy `{ingress,tool_gate,egress}_enabled` shape onto the
feature model so pre-existing rows keep working.

**Update semantics are PATCH**: merge the provided keys onto current, normalize, persist.

### 1.4 `team_policies`

Team-authored overlay documents (uploaded YAML or NL-generated rules). Built-in packs stay
as files; only a team's own documents live here.

```sql
CREATE TABLE IF NOT EXISTS team_policies (
    team_id     TEXT NOT NULL REFERENCES teams(team_id) ON DELETE CASCADE,
    policy_id   TEXT NOT NULL,        -- slug(name) + "-" + 4 hex
    name        TEXT NOT NULL,
    yaml_text   TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, policy_id)
);
```

**Change detection without a version column:** the store computes a cheap
`policies_version(team)` tag by joining `policy_id:enabled:updated_at` over the team's
rows, sorted. The proxy compares it and rebuilds the compiled ruleset only when it
changes.

### 1.5 `team_approvals`

The durable record of every held tool call and every human decision.

```sql
CREATE TABLE IF NOT EXISTS team_approvals (
    team_id             TEXT NOT NULL REFERENCES teams(team_id) ON DELETE CASCADE,
    approval_id         TEXT NOT NULL,      -- "apr-" + 8 hex
    session_id          TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending',   -- pending|approved|denied|timeout
    tool_calls          JSONB NOT NULL DEFAULT '[]',       -- what will be RELEASED
    original_tool_calls JSONB,                             -- set only when the reviewer edited
    edited              BOOLEAN NOT NULL DEFAULT FALSE,
    evidence            JSONB NOT NULL DEFAULT '[]',
    rule_id             TEXT,
    risk                DOUBLE PRECISION NOT NULL DEFAULT 0,
    reason              TEXT,
    fingerprint         TEXT NOT NULL DEFAULT '',          -- identity of WHAT is held
    group_count         INTEGER NOT NULL DEFAULT 1,        -- how many requests this card covers
    decided_by          TEXT,
    decision_note       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at          TIMESTAMPTZ,
    timeout_at          TIMESTAMPTZ,
    PRIMARY KEY (team_id, approval_id)
);
```

- `fingerprint` = SHA-256 (first 16 hex) of the canonical JSON of `[[name, args], …]`,
  **excluding provider-minted call ids** (they are random per call and would split every
  group). Unparseable string args are hashed raw.
- Deciding is **idempotent**: a non-pending approval is returned unchanged.
- On approve-with-edit, the pre-edit calls move to `original_tool_calls` and `edited` is
  set, so the history shows exactly what the human changed.

### 1.6 Migration and concurrency notes

- All later columns are added with `ALTER TABLE … ADD COLUMN IF NOT EXISTS` so existing
  databases keep working. **Order matters:** the `owner_user_id` ALTER must run *before*
  the index that references it, because on an existing database the `CREATE TABLE IF NOT
  EXISTS` above is a no-op and the ALTER is what actually adds the column.
- Portal and proxy boot concurrently against the same database, and Postgres'
  `CREATE TABLE IF NOT EXISTS` is **not race-safe** (concurrent creates collide on the
  internal type row). Serialize schema creation with a transaction-scoped advisory lock
  on a fixed key; the loser simply waits and then finds the tables present.
- Use a shared connection pool per DSN.

### 1.7 JSON-file fallback backend

Selected when `DATABASE_URL` is absent. One lock-guarded file mirroring the relational
layout — **governance in its own section, never inlined on the team** — so the two
backends stay 1:1 and code is backend-agnostic:

```json
{ "users": {}, "teams": {}, "team_governance": {}, "team_policies": {}, "team_approvals": {} }
```

Cascade deletes are emulated on team delete. Writes are atomic (temp file + replace) with
a short retry loop, because Windows denies replacing a file another handle briefly holds
open. A legacy flat file (`{team_id: record}`) is migrated on read.

---

## 2. Store API

One facade over both backends. Portal writes, proxy reads, both call the same methods.

```
# users
create_user(email, password_hash, name, is_admin) -> User
get_user / get_user_by_email / list_users / count_users
set_admin(user_id, is_admin)                       # reconcile with deployment config only

# teams
register(name, provider, provider_key, upstream_base_url, model_allowlist,
         policy_set_path, governance, upstream_dialect, upstream_ca_cert,
         upstream_tls_verify, owner_user_id) -> (Team, gateway_key)   # key returned ONCE
get(team_id) / get_by_gateway_key(key) / list() / list_for_owner(user_id) / delete()
update_provider(...) -> (Team, new_gateway_key | None)
get_governance(team_id) / update_governance(team_id, patch) -> Team

# policies
list_policies / get_policy / upsert_policy / delete_policy / policies_version

# approvals
create_approval(team_id, session_id, tool_calls, evidence, rule_id, risk, reason,
                timeout_seconds, fingerprint) -> dict
find_pending_duplicate(team_id, fingerprint)      # anti-fatigue grouping
bump_group(team_id, approval_id)
get_approval / list_approvals(team_id, status)    # None|"all" all, "resolved", or exact
decide_approval(team_id, approval_id, status, tool_calls?, decided_by?, note?)
```

### 2.1 `update_provider` rotation rules

| Change | Rotates gateway key? | Notes |
|---|---|---|
| Provider changed | **Yes** | Also resets upstream URL to the new provider's default if none supplied; leaving `custom` clears dialect/CA/TLS opt-out unless explicitly supplied |
| Provider key changed | **Yes** | |
| Upstream URL / dialect / CA / TLS flag only | No | |
| Model allowlist only | **No** | Which models may be served ≠ who may reach the gateway |

The allowlist is **never cleared** on a provider switch: an empty allowlist means "any
model" to the proxy, so clearing it would silently *widen* what the team may call. A stale
list fails closed instead — the new vendor's models are refused until named.

---

## 3. Engine types

```python
class VerdictAction(str, Enum): ALLOW="allow"; TRANSFORM="transform"; HOLD="hold"; DENY="deny"
class MessageRole(str, Enum):   SYSTEM; USER; ASSISTANT; TOOL

@dataclass class ToolCall:  id: str; name: str; arguments: dict
@dataclass class Message:   role: MessageRole; content: str; tool_calls: list[ToolCall]; tool_call_id: str|None
```

`Verdict`, `EvaluationSession`, `StageResult` — see `02-ARCHITECTURE.md` §3.

### 3.1 `AuditEvent`

```python
@dataclass
class AuditEvent:
    event_id: str          # uuid4
    timestamp: datetime    # UTC-naive
    session_id: str
    team_id: str
    stage: str             # ingress|tool_gate|egress|a2a|hitl|budget|breaker
    action: VerdictAction
    risk: float
    rule_id: str | None
    payload_hash: str      # sha256 of the input, when carried
    evidence: list[str]
    metadata: dict         # {mode, would_have?, relaxed_by?, approval_id?, decided_by?, ...}
    workflow_id: str = ""
```

### 3.2 `PolicyConfig`

The engine-wide flattened view the resolved policy maps onto: mode, per-pipeline
enabled/on_failure, `pii_entities`, `rehydrate_on_egress`, `injection_tiers`,
`tool_classes`, `sequence_rules`, `trust_bands`, `escalate_violation_rate`,
`lockdown_violation_rate`, plus the typed `rules` / `sequences` / `tool_registry` /
`compliance_index` / `provenance`. Rule and sequence lists are typed `Any` in this
container purely to avoid a types↔policy import cycle.

### 3.3 Detection context (the policy-visible dict)

Only keys **with signal** are included, so `exists` conditions behave correctly:

```python
{
  "injection_risk": 0.0..1.0,          # always present
  "pii_types": ["ssn", "credit_card"], # only if non-empty
  "secret_types": ["aws_access_key"],
  "secret_count": 1,
  "sql_dump": True,
  "stack_trace": True,
  "system_prompt_leak": True,
  "unapproved_url": True,
  "system_prompt_similarity": 0.0..1.0,
  "large_context": {"windows": 23, "approx_tokens": 83000, "flagged_windows": [22]}
}
```

The full internal detection object additionally carries `matches` (spans), `injection_flags`,
`egress_flags`, and the tier-ran booleans `ner_ran` / `tier2_ran` / `tier2_score` /
`tier3_ran` — recorded so the audit can distinguish *"the tier found nothing"* from
*"the tier never looked."*

---

## 4. Evidence vocabulary

Evidence is a list of strings, and it is a **contract** — the console, the analytics
aggregator, the flag layer, and the audit all parse it. Keep these prefixes stable:

| Prefix | Meaning |
|---|---|
| `rule:<id> action:<a> severity:<s> [compliance:…] [findings:…]` | A rule matched |
| `sequence:<id> matched [a → b] action:<a>` | A sequence fired |
| `message:<text>` | The human-facing reason (rendered as the refusal and in the feed) |
| `audit:<id>` | An `audit`-action rule fired |
| `would_have:<action> rule:<id>` | Monitor withheld this verdict (fallback for older events) |
| `flag:<TYPED_FINDING>` | One entry per typed finding (`flag:PII_SSN`, `flag:PROMPT_INJECTION`) |
| `prompt:<first 280 chars>` | The user prompt that opened this turn |
| `pii_tokenized:<n>` / `pii_redacted:<n>` / `pii_rehydrated:<n>` / `pii_kept_masked:<n>` | Vault counters |
| `pii_blocked:<entities>` | A `block`-configured entity denied the request |
| `injection_subtypes:<a,b>` | Tier-1 subtypes that matched |
| `tier2_semantic:<score> nearest=<phrase>` | Tier-2 fired |
| `tier3_judge:<risk> category=<c> reason=<r> [(failed_closed)]` | Tier-3 ran |
| `tier2_ner:ran` | The NER pass actually executed |
| `large_context: N windows over ~T tokens; F flagged` | Windowed scan summary |
| `window[i] tokens~A-B risk=R (reasons)` | Which window held the threat |
| `tool:<name> class:<c> class-action:<a>` | Class-gate decision |
| `tool-class:<c> has no policy — fail-closed deny` | Unknown class |
| `domain:<d> is [NOT] on the approved list` | Allowlist check |
| `doc_access:allowed\|denied doc=<d> class=<c> role=<r> [required=…] [reason=…]` | Document authorization |
| `adaptive_escalation:<from>→deny band=<b> trust=<n>` | Adaptive tightened |
| `breaker_escalated:hold→deny` | Escalated breaker hardened a hold |
| `tool_trust_relax:hold→allow tool=<t> tool_trust=<n> band=<b> trust=<n>` | Auto-approved |
| `tool_trust_hold:<tool> <why not>` | Why a hold was NOT relaxed |
| `hitl:<status>` | A reviewer decision |
| `hitl:flood_auto_deny` + `holds_in_window:<n>` | Anti-fatigue |
| `a2a_structural:<reason>` + `denied_scopes:<…>` + `edge:<from>→<to>` | A2A |
| `stage_disabled:<stage>` | Every feature for the stage was off |
| `violation_rate:<r>` / `budget:<reason>` | Breaker / budget denials |

---

## 5. Process-local state

| Structure | Shape | Why in memory |
|---|---|---|
| **Audit ledger** | `events: list[AuditEvent]` + `hashes: list[str]` (parallel) + `prev_hash` | The hash must be stored *beside* the event, not on it, or it would change the canonical form it hashes over |
| **Telemetry** (per team) | breaker window `deque[(ts, is_violation)]`, feed `deque[DecisionEvent]` (ring 200), `sessions: {session_id: snapshot}` | Live operational state; the durable record is the ledger |
| **Session trust** | `{team:session → EvaluationSession}` | Ephemeral score; every move is already audited |
| **Tool trust** (per team) | `{tool → ToolRecord}` | Every human decision behind a score is in the ledger, so scores are reconstructable |
| **Budget** (per team) | token deque, request deque, cumulative counters, minute buckets (≤120) | Rolling window, resettable |
| **PII vault** | `{session_id: {token: value}}`; supports `tokens_for(session)` for bulk rehydration and `cleanup_session(session)` for disposal | Holds real PII. Production upgrade: encrypted store with a TTL |
| **HITL waiters** | `{approval_id → asyncio.Event}` + `{approval_id → waiter_count}` | Refcounted so one decision wakes every grouped request |
| **Anti-fatigue** (per team) | `deque[timestamp]` | Rolling 60s window |
| **Sessions / policy loaders** | `{team:session → session}`, `{team → PolicyLoader}` | Caches |

Hubs are `team_id → object` maps (`TelemetryHub`, `BudgetHub`, `ToolTrustHub`). **There is
no global instance of any of these**, which is what makes cross-tenant leakage impossible
rather than merely prevented.

### 5.1 `DecisionEvent` (the live feed record)

```python
@dataclass
class DecisionEvent:
    ts: float; session_id: str; stage: str; action: str; risk: float
    rule_id: str | None; is_violation: bool; message: str = ""
    workflow_id: str = ""; would_have: str = ""; relaxed_by: str = ""
```

Serialized with `ts_ms` for the console.

### 5.2 `ToolRecord`

```python
@dataclass
class ToolRecord:
    tool: str; score: float = 0.0
    approvals: int; edits: int; denies: int; timeouts: int
    auto_approvals: int      # cleared without a human — the score being SPENT
    since_review: int        # drives the re-check lease
    updated_ms: int
    # derived: band (trusted ≥70 / learning ≥30 / untrusted), decisions (human only)
```

`decisions` deliberately excludes `auto_approvals`: those are the score being spent, not
evidence for it.

---

## 6. Identifier formats

| Id | Format | Notes |
|---|---|---|
| `user_id` | `u-` + 8 hex | |
| `team_id` | `slug(name)` + `-` + 6 hex | The proxy URL is derived from it, so it never changes |
| `gateway_key` | `gwk_` + random | Rotatable; revealable to its owner |
| `policy_id` | `slug(name)` + `-` + 4 hex | |
| `approval_id` | `apr-` + 8 hex | |
| `workflow_id` | `wf-` + 8 hex | One agent turn |
| `event_id` | uuid4 | |
| PII token | `[PII-<ENTITY>-<8 hex>]` | Session-stable per value |
| Redaction placeholder | `[REDACTED_<ENTITY>]` | Irreversible |
