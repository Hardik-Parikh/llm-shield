# 04 — API Specification

Two services. **Portal** (control plane, `:8001`) is JWT-authenticated and owner-scoped.
**Proxy** (data plane, `:8000`) authenticates LLM traffic by gateway key and exposes
operational read APIs the console consumes.

---

## Part A — Portal (control plane)

Auth: `Authorization: Bearer <jwt>` on everything except `/health`, `/api/auth/signup`,
`/api/auth/login`, and `/api/providers/verify`.

Ownership guard: for any `/api/teams/{team_id}/…` route, load the team and require
`team.owner_user_id == current_user.user_id`, else **404** (never 403 — do not confirm
that another tenant's team exists).

### A1 · Auth

| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/api/auth/signup` | `{email, password (≥6), name?}` | 201 `{token, user}` · 409 if email taken |
| POST | `/api/auth/login` | `{email, password}` | `{token, user}` · 401 on bad credentials |
| GET | `/api/auth/me` | – | `{user}` |
| POST | `/api/auth/logout` | – | `{ok: true}` (stateless; the client drops the token) |

- Passwords: bcrypt with a per-password salt.
- Tokens: JWT HS256, claims `{sub, email, iat, exp}`, TTL 168h by default.
- Signup sets `is_admin` if the email is in the deployment allowlist **or** this is the
  first account on a fresh store.
- Every authenticated request reconciles the admin flag against the allowlist, so an
  email added later takes effect on the account's next call.

### A2 · Teams

#### `GET /api/teams`
Teams owned by the caller, redacted. → `{teams: [...]}`

#### `GET /api/teams/{team_id}`
One redacted team.

#### `GET /api/teams/{team_id}/gateway-key`
→ `{team_id, gateway_key}`

The gateway key **is** revealable to its owner: it is the tenant's token *to us*, not the
provider secret. The provider key is never revealable by any route.

#### `POST /api/teams` (201)

```jsonc
{
  "name": "Payments",
  "provider": "openai",             // openai|anthropic|custom|mock, display aliases accepted
  "provider_key": "sk-…",           // required for openai/anthropic/custom
  "upstream_base_url": null,        // REQUIRED for custom; defaults per provider otherwise
  "upstream_dialect": "openai",     // custom only: openai|anthropic
  "upstream_ca_cert": null,         // PEM, for a private/internal endpoint
  "upstream_tls_verify": true,      // false = explicit dev-only opt-out
  "model_allowlist": ["gpt-4o-mini", "gpt-4o"],
  "policy_set_path": "policy_set.yaml",
  "governance": { "mode": "enforce", "pii": true, "…": "…" }
}
```

Validation order, all before anything is stored:
1. Provider supported → else 400.
2. Dialect ∈ {openai, anthropic} → else 400.
3. `custom` requires a valid http(s) `upstream_base_url` → else 400.
4. openai/anthropic/custom require a non-empty `provider_key` → else 400.
5. CA PEM parses → else 400.
6. **Live verification**: one minimal real chat call (~12s timeout) against the effective
   configuration, with the team's TLS trust applied. Failure → 400 carrying the upstream
   error. A team never goes live pointing at a broken key or endpoint.

Response:

```jsonc
{
  "team_id": "payments-a1b2c3",
  "provider": "openai",
  "upstream_dialect": "openai",
  "proxy_base_url":            "http://localhost:8000/t/payments-a1b2c3/v1",
  "proxy_base_url_anthropic":  "http://localhost:8000/t/payments-a1b2c3",
  "gateway_key": "gwk_…",            // shown ONCE
  "model_allowlist": [...],
  "governance": { ... },
  "integration_snippet": {
    "python_openai":    "from openai import OpenAI\nclient = OpenAI(base_url=\"…/v1\", api_key=\"gwk_…\")",
    "python_anthropic": "from anthropic import Anthropic\nclient = Anthropic(base_url=\"…\", api_key=\"gwk_…\")"
  },
  "warnings": ["Provider connection verified live (412 ms)."],
  "note": "Store the gateway_key now; it is not retrievable later."
}
```

**Two URLs on purpose.** The OpenAI SDK expects `base_url` to already include `/v1`; the
Anthropic SDK appends `/v1/messages` itself, so its base URL must have **no** trailing
`/v1`. Getting this wrong is the single most common integration failure — surface both.

**Warnings are never silent.** A disabled verification kill-switch, a TLS-verification
opt-out, and a dialect gotcha all produce an explicit warning string.

#### `DELETE /api/teams/{team_id}`
Cascades governance, policies and approvals. → `{deleted}`

#### `PUT /api/teams/{team_id}/provider`

```jsonc
{ "provider": null, "provider_key": null, "upstream_base_url": null,
  "upstream_dialect": null, "upstream_ca_cert": null, "upstream_tls_verify": null,
  "model_allowlist": null }
```

Rules:
- A non-mock target provider must end up with a key (new, or one already on file).
- A `custom` target must end up with a valid URL (new, or already on file from a previous
  custom configuration — a vendor default never qualifies).
- `model_allowlist` is trimmed, de-duplicated, order preserved; **empty is rejected (400)**
  because an empty allowlist means "any model" to the proxy.
- Verification runs against the **effective post-change** configuration, probing with the
  allowlist as it will be *after* the change — so a team switching vendor and models is
  verified against a model the new vendor can actually serve.
- Rotation per `03-DATA-MODEL.md` §2.1.

Response `{team_id, provider, upstream_dialect, upstream_base_url, model_allowlist,
proxy_base_url, proxy_base_url_anthropic, gateway_key_rotated, gateway_key?, warnings,
note}`. The `note` states which of the three cases happened (rotated / models-only /
no change).

##### Private-CA TLS trust (`upstream_ca_cert` / `upstream_tls_verify`)

Internal AI gateways (a corporate Bedrock proxy, a self-hosted vLLM behind an internal load
balancer) present certificates signed by a private CA that default trust rejects. Build the
value the HTTP client's `verify` parameter accepts:

| Input | Returned |
|---|---|
| `tls_verify = false` | `False` — verification disabled, an explicit dev-only escape hatch, always surfaced as a warning |
| no CA cert | `True` — default system trust |
| CA cert present | An SSL context = **default trust PLUS** the private CA |

Two details that decide whether this works at all:

- **Add to default trust, never replace it.** A team pointing at an internal gateway must
  still be able to reach a public provider through the same client. Because it only *adds*
  trust, the field is inert for public vendors — which is why it is not restricted to the
  `custom` provider (an OpenAI-dialect endpoint behind a corporate load balancer needs it
  too).
- **Set the partial-chain verify flag.** IT teams routinely hand out the *server* (leaf)
  certificate rather than a self-signed root. Without `VERIFY_X509_PARTIAL_CHAIN`, older
  interpreters reject a non-root trust anchor with `CERTIFICATE_VERIFY_FAILED` and the
  pasted certificate appears not to work.

Validate the PEM on upload (header present, and it loads) → 400 on garbage. The CA is
cleared when a provider switch supplies no replacement.

#### `POST /api/providers/verify` (unauthenticated)
Stateless connection test powering the console's "Test connection" button. Same live probe
as registration; **the key is used once and never stored**.
→ `{ok: true, latency_ms, note}` or `{ok: false, error}` (200 either way — this is a test
result, not a request failure).

### A3 · Governance

| Method | Path | Notes |
|---|---|---|
| GET | `/api/teams/{id}/governance` | `{team_id, governance}` |
| PUT | `/api/teams/{id}/governance` | PATCH semantics: only non-null keys change |

Body accepts any subset of: `enforcement_enabled, mode, block_threshold,
prompt_injection, pii, secrets, tool_protection, egress_verification, pii_rehydrate,
budget_enabled, max_requests_per_min, max_tokens_per_min, token_budget,
hitl_timeout_seconds, notification_email`. Values are normalized and clamped server-side.
Response includes the note that this applies on the team's next call, no redeploy.

### A4 · Policies

| Method | Path | Notes |
|---|---|---|
| GET | `/api/teams/{id}/policies` | `{layers: [...]}` — built-in read-only layers **then** team overlays, in the exact merge order the proxy enforces |
| GET | `/api/teams/{id}/policies/{policy_id}` | Team overlay (editable) or built-in layer (read-only): `{id, name, kind, editable, enabled, yaml_text}` |
| POST | `/api/teams/{id}/policies/validate` | `{yaml_text, exclude_policy_id?}` → `{ok, errors[], warnings[]}` |
| POST | `/api/teams/{id}/policies` | Create; **validate first**, on failure `{created: false, report}` |
| PUT | `/api/teams/{id}/policies/{policy_id}` | Patch name/yaml/enabled. Re-validates only when the body changed (a pure enable/disable toggle skips it) |
| DELETE | `/api/teams/{id}/policies/{policy_id}` | Built-ins are not deletable (404) |

Layer metadata: `{id, name, file?, kind: baseline|pack|builtin|team, source: builtin|team,
editable, enabled, counts: {rules, sequences}, valid?, updated_at?}`.

**Validation is two-stage** and this is the important part: (1) the document alone —
schema and semantics; (2) the **whole composed set** with the candidate in its slot, so a
document that would weaken the baseline is rejected *before it can be stored*, not merely
overridden at load time.

#### `POST /api/teams/{id}/policies/generate`

```jsonc
{ "text": "block any response that leaks an API key", "stage_hint": "egress" }
```

→

```jsonc
{
  "ok": true,                      // true only if every derived eval case passed
  "provider": "OpenAI", "model": "gpt-4o-mini",
  "note": "Generated with your configured OpenAI model (gpt-4o-mini).",
  "yaml_text": "id: nl-generated\nrules:\n  - …",
  "report": {"ok": true, "errors": [], "warnings": []},
  "eval_cases": [{"label": "positive", "expect_fire": true, "passed": true},
                 {"label": "negative-0", "expect_fire": false, "passed": true}],
  "warnings": [], "attempts": 1
}
```

Generation uses the **team's own** provider, key, TLS trust and first allowlisted model.
Mock teams get a clearly-labelled deterministic demo generator. The generator's blocking
LLM call runs off the event loop. Upstream failure → 502 naming the provider.

### A5 · Admin (platform operator)

`GET /api/admin/overview` — guarded by `require_admin` (403 for a tenant, 401 for anon).
The **only** route that reads across owners.

```jsonc
{
  "stats": {"users": 4, "admins": 1, "teams": 7, "pending_approvals": 2,
            "teams_not_blocking": 3,
            "by_provider": {"openai": 5, "custom": 2},
            "by_mode": {"enforce": 4, "monitor": 3}},
  "accounts": [{ "user_id": "...", "email": "...", "is_admin": false,
                 "team_count": 2,
                 "teams": [{ "...redacted team...",
                             "has_ca_cert": true, "policy_count": 3,
                             "pending_approvals": 1,
                             "risks": ["Monitor mode: verdicts are recorded as would_have, nothing blocks.",
                                       "Not evaluated: PII, secrets."] }] }],
  "note": "Read-only operator view. Provider keys are envelope-encrypted and never readable here."
}
```

**Secret-free by construction:** the provider ciphertext is dropped and the gateway key is
reduced to the same 12-character preview its owner sees. Assert this in a test.

**Risk flags** are plain statements of what is off, derived from the same governance the
proxy enforces — no scoring, no judgement: enforcement disabled · monitor mode · which
scanners are never evaluated.

Because registration requires an authenticated owner, every team belongs to exactly one
account and the whole picture is reachable by walking accounts. There is deliberately no
"unowned team" concept.

---

## Part B — Proxy (data plane)

### B1 · Governed LLM endpoints

#### `POST /t/{team_id}/v1/chat/completions` — OpenAI dialect

| Header | Purpose |
|---|---|
| `Authorization: Bearer <gateway_key>` | Required. Must map to **this** team, else 403 |
| `X-Session-Id` | Conversation identity; defaults to `"default"` |
| `X-LLMShield-User-Role` | The END USER the app is acting for (role-scoped document access) |
| `X-LLMShield-User-Id` | Optional end-user identifier |

Body: standard OpenAI chat-completions. `model`, `messages`, `tools`, `stream` are owned
by the gateway; a fixed allowlist of sampling/shaping parameters is forwarded untouched:

```
max_tokens, max_completion_tokens, temperature, top_p, frequency_penalty,
presence_penalty, stop, seed, n, response_format, tool_choice,
parallel_tool_calls, user, logit_bias, logprobs, top_logprobs
```

Unknown keys are **not** forwarded. `max_tokens` passthrough is not optional — some
hosted Anthropic models reject a request without it.

Responses:

| Outcome | Shape |
|---|---|
| Clean | The upstream completion, with egress-screened `content` if it changed |
| Ingress deny | A synthetic completion: `[LLMShield] Request blocked (ingress): <reason> (rule: <id>).` + `llmshield` block |
| Tool-gate deny / unapproved hold | The completion with `tool_calls` stripped, `finish_reason: "stop"`, a refusal in `content`, `llmshield` block |
| Egress deny | Synthetic completion, response withheld |
| Breaker lockdown | Synthetic completion explaining the rate and that traffic resumes automatically |
| Budget exceeded | Synthetic completion naming the ceiling; **never forwarded upstream** |
| Model not in allowlist | 400 |
| Missing / mismatched key | 401 / 403 |
| Upstream failure | 502 `{error: {message}}` |

The `llmshield` block on any degraded response:
`{action, stage, rule_id, risk, evidence[], approval_id?}`.

Response headers (all CORS-exposed):

| Header | Values |
|---|---|
| `X-LLMShield-Ingress` | allow / transform / deny |
| `X-LLMShield-ToolGate` | allow / deny / hold / approved / denied / timeout / flood_denied |
| `X-LLMShield-Egress` | allow / transform / deny / screen / stream |
| `X-LLMShield-Rule` | the rule id that decided |
| `X-LLMShield-Mode` | monitor / enforce / adaptive |
| `X-LLMShield-Breaker` | closed / escalated / lockdown |
| `X-LLMShield-Approval` | approval id when a hold was queued |
| `X-LLMShield-Workflow` | `wf-…` |
| `X-LLMShield-Budget` | `deny` when a ceiling blocked it |
| `X-LLMShield-A2A` | the A2A edge decision |

**Streaming.** `stream: true` returns `text/event-stream`. A clean answer streams through
the holdback egress verifier as `content` deltas and is cut mid-stream on a leak. Every
non-egress outcome (denial, tool call, HITL result) is re-emitted as a single-shot SSE
sequence, so a streaming client always receives a valid stream.

#### `POST /t/{team_id}/v1/messages` — Anthropic dialect

Auth accepts `x-api-key` **first** (what the real Anthropic SDK sends), falling back to
`Authorization: Bearer`. The body is translated to canonical shape, runs the **same**
guarded flow, and the reply is translated back. `stream: true` returns real Anthropic
Messages SSE re-framed live from the canonical stream.

When passing headers through from the canonical response, **drop `content-length` and
`content-type`** — they described the original body and the re-encoded body is a different
size. A non-completion body (e.g. a 502) is passed through untranslated.

### B2 · A2A endpoints

#### `POST /t/{team_id}/a2a/issue`
`{agent_id, scopes[], ttl_seconds?}` → `{token: {...}}`
Mints a **root** capability token (the org-granted authority of, e.g., an orchestrator).

#### `POST /t/{team_id}/a2a/authorize`
```jsonc
{ "from_agent": "orchestrator", "to_agent": "sub_agent",
  "requested_scopes": ["read_customer_db"],
  "upstream_token": { ...the delegating agent's signed token... },
  "message": "…the inter-agent message…",
  "session_id": "chain-1" }
```
→
```jsonc
{ "decision": "allow|deny", "reason": "authorized|capability_escalation|invalid_signature|
                                       cross_tenant_token|expired_token|<rule_id>",
  "rule_id": "...", "risk": 0.9, "evidence": [...],
  "edge": {"from_agent": "...", "to_agent": "..."},
  "granted_scopes": [...], "denied_scopes": [...],
  "token": { ...attenuated child, ONLY when fully allowed... },
  "workflow_id": "wf-…" }
```
`upstream_token` is required (400 without it) — mint a root token first.

### B3 · Operational read APIs (consumed by the console)

| Method | Path | Returns |
|---|---|---|
| GET | `/health` | `{status, teams}` |
| GET | `/api/audit?team_id&session_id&limit` | `{events: [...]}` in **append order** (= evaluation order) |
| POST | `/api/audit/verify` | `{valid, error}` — re-derives the whole chain |
| GET | `/api/telemetry/{team}` | `{breaker, counts, sessions, recent}` |
| POST | `/api/telemetry/{team}/reset` | Clears the breaker window |
| GET | `/api/tooltrust/{team}` | `{auto_approve_at, spending, mode, tools[]}` |
| POST | `/api/tooltrust/{team}/reset` | Forgets learned reputations |
| GET | `/api/budget/{team}` | `{enabled, limits, window, totals, timeline}` |
| POST | `/api/budget/{team}/reset` | Clears counters |
| GET | `/api/analytics/{team}?limit` | Ledger aggregates (below) |
| GET | `/api/evals?refresh` | Detection scoreboard, cached ~30s |
| GET | `/api/teams/{team}/approvals?status` | `pending` (default) / `resolved` / `all` / exact status |
| POST | `/api/teams/{team}/approvals/{id}/approve` | `{tool_calls?, decided_by?, note?}` |
| POST | `/api/teams/{team}/approvals/{id}/deny` | `{decided_by?, note?}` |

`spending` on the tool-trust response says whether the current mode actually *acts* on the
reputation — the console must not imply holds are being skipped when they are not.

Approval decisions are idempotent: an already-decided approval returns
`{approval, note: "already decided"}`. Deciding signals the in-process waiter, which wakes
every request parked on that approval id.

#### Telemetry payload

```jsonc
{ "team_id": "...",
  "breaker": {"state": "closed|escalated|lockdown", "violation_rate": 0.12,
              "window_seconds": 120, "sample": 17, "escalate_at": 0.2, "lockdown_at": 0.4},
  "counts": {"total": 17, "violations": 2},
  "sessions": [{"session_id": "...", "trust": 62.0, "posture": "guarded",
                "violations": 1, "requests": 9, "updated_ms": 1712…}],
  "recent": [{"ts_ms": 1712…, "session_id": "...", "stage": "ingress", "action": "deny",
              "risk": 0.9, "rule_id": "owasp-llm01-injection-deny", "is_violation": true,
              "message": "…", "workflow_id": "wf-…", "would_have": "", "relaxed_by": ""}] }
```

#### Analytics payload

```jsonc
{ "team_id": "...",
  "totals": {"total": 120, "violations": 14, "enforced": 9, "warnings": 5,
             "violation_rate": 0.117, "enforced_rate": 0.075},
  "by_action": {"allow": 106, "transform": 0, "hold": 4, "deny": 5, "warn": 5},
  "by_stage": {"ingress": {"total": 60, "violations": 6}, "tool_gate": {...}},
  "top_rules": [{"rule_id": "…", "count": 5, "action": "deny"}],
  "timeline": [{"t_ms": 1712…, "total": 12, "violations": 2}] }
```

**`warn` is its own outcome, not an allow.** A decision the policy wanted to hold or deny
that the mode did not apply counts toward `violation_rate`, so a monitor team sees the
rate an enforce rollout would actually produce instead of a flat 0%.
`violation_rate` = what enforce would block. `enforced_rate` = what was actually blocked
(0 in monitor). Reporting only one of them is what makes monitor mode useless.

#### Evals payload

```jsonc
{ "corpus": {"ingress": 40, "egress": 22, "attacks": 30, "benign": 32, "total": 62},
  "profiles": [ {"name": "Keyword baseline", "recall": 0.20, "precision": 1.0, "fpr": 0.0, "…": "…"},
                {"name": "Tier-1 (regex + checksums)", "…": "…"},
                {"name": "+ Tier-2 (semantic + NER)", "…": "…"},
                {"name": "+ Tier-3 (LLM judge)", "…": "…"} ],
  "scoreboard": {"ingress": {...}, "egress": {...}, "overall": {...}},
  "misses": [{"id": "inj_016", "suite": "ingress", "kind": "false_negative", "type": "...", "text": "..."}],
  "tiers": {"tier2_semantic": true, "tier2_ner": false, "tier3_judge": true},
  "ran_at_ms": 1712… }
```

A tier that is not installed or configured is **omitted** from `profiles` and reported
`false` in `tiers` — never silently folded into a neighbouring row, which would credit it
with another tier's work.

### B4 · CORS

Both services allow the console origin with credentials. Because a `*` origin is illegal
alongside credentials, add an **origin regex** matching any host on the UI port, so the
console works when opened over a LAN IP as well as localhost. The proxy must expose all
`X-LLMShield-*` headers.

---

## Part C — Error conventions

| Status | When |
|---|---|
| 400 | Bad input: unsupported provider, invalid dialect, invalid URL, bad PEM, empty allowlist, model not in allowlist, failed live provider verification (carrying the upstream error), missing A2A upstream token |
| 401 | Missing/invalid gateway key or JWT |
| 403 | Gateway key does not match the team in the URL; non-admin on an admin route |
| 404 | Team not owned by the caller (deliberately not 403); unknown policy or approval |
| 409 | Email already registered |
| 502 | Upstream provider failure; NL generation failure |

Guardrail decisions are **never** HTTP errors. A blocked request returns 200 with a
degraded, structured completion — the agent loop must be able to read the refusal.
