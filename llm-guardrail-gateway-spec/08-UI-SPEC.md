# 08 — Console & Design System

One React SPA serves both roles: the **operator console** (live traffic, approvals,
analytics) and the **control-plane portal** (teams, keys, policies, governance).

**Stack:** React 18, Vite 5, react-router-dom 6, plain JSX (no TypeScript), **no UI
library and no chart library**. Every chart is hand-rolled SVG. That is a deliberate
choice: it keeps the visual language consistent and the bundle honest.

---

## 1. Design system

### 1.1 Goal, stated as a constraint

Clean, enterprise-grade, and specifically **not "AI-generated"**. Light theme, a single
blue accent, semantic verdict colours used consistently everywhere. Quiet hairlines, few
shadows, **no glows**, no decorative badges. Sparse.

Two principles that resolve most arguments:
1. **No label or flag clutter** — only functional signals (verdict tags, risk meters,
   status).
2. **Simple beats flashy** — enterprise hierarchy, whitespace, clear typography.

### 1.2 Tokens (one file, the single source of truth for colour)

```css
:root {
  /* surfaces */
  --bg-void:#f3f5f9; --bg-base:#fff; --bg-panel:#fff; --bg-panel-2:#f5f7fb;
  --bg-inset:#f7f9fc; --bg-rail:#fff;
  /* hairlines */
  --line:#e5e9f0; --line-strong:#d3dae5; --line-faint:#eef1f6; --track:#e7ecf3;
  /* ink */
  --ink:#16202e; --ink-2:#48566b; --ink-3:#6b7889; --ink-4:#99a4b3;
  /* brand */
  --sig:#2563eb; --sig-dim:#1d4ed8; --sig-ghost:rgba(37,99,235,.08); --sig-line:rgba(37,99,235,.26);
  /* verdict semantics — used identically in every view */
  --allow:#159d54; --transform:#c47a09; --hold:#6d4bd8; --deny:#d83a3a;
  --warn:#b45309;                       /* NOT a fifth verdict — see below */
  /* trust bands */
  --trust-autonomous:#159d54; --trust-guarded:#2563eb;
  --trust-supervised:#c47a09; --trust-quarantined:#d83a3a;
  /* type */
  --font-sans:'IBM Plex Sans', system-ui, sans-serif;
  --font-mono:'IBM Plex Mono', ui-monospace, monospace;
  --fs-10 … --fs-34;                    /* 10 11 12 13 14 16 20 26 34 */
  /* spacing — the ONLY steps used for padding/margin/gap */
  --sp-4 --sp-8 --sp-12 --sp-16 --sp-20 --sp-24 --sp-32 --sp-48 --sp-64;
  /* radius, elevation, motion, layout */
  --r-xs:4px … --r-pill:999px;
  --shadow-sm/md/lg; --ease:cubic-bezier(.22,.61,.36,1); --dur:160ms;
  --rail-w:236px; --topbar-h:56px; --maxw:1360px;
}
```

**Each verdict colour also has `-bg` and `-line` variants** at low alpha, for badge fills
and borders.

**WARN is deliberately not a fifth verdict colour.** It marks an ALLOW the mode chose not
to enforce. Amber says "attention" and is visually distinct from the four outcome colours,
so it never reads as a verdict of its own.

### 1.3 Binding rules

**Typography.** Body and headings in Plex Sans; data, IDs, hashes, latencies, scores
**always** mono. Font sizes only via `--fs-*` tokens — never a raw `font-size: 13px`.
Exactly three weights product-wide: 400 / 500 / 600 (no 700+). Line-height 1.4–1.6 body,
1.1–1.3 headings.

**Spacing.** Padding, margin and gap use the 4px scale only, via `var(--sp-N)`. 0/1/2px are
allowed as functional hairlines. No 13px/18px anywhere, including inline JSX styles.

**Copy.**
- No em dashes and no double hyphens in any user-visible string, label, or placeholder.
  Rewrite with periods, commas, colons, or parentheses. (En dash `–` is the empty-cell
  marker in data tables.)
- Banned words: seamless, elevate, unlock, leverage, dive into, unleash, revolutionize,
  empower, game-changer, cutting-edge, robust, holistic, "in today's … world", "at the end
  of the day", "whether you're X or Y".
- No triplet-list rhythm, no marketing voice — state what it does, documentation voice.
- No emoji in product copy. Vary sentence length.
- Button text is specific ("Save as team policy"), never "Get Started" / "Learn More".

**Visual.** No purple-blue gradients (the subtle brand-blue washes and the functional
radio/slider gradients are the sanctioned exceptions). No shadow-on-everything. No
icon-before-every-list-item. Intentional left alignment over centred-everything.

**Screen intros.** Every screen's header paragraph is written for the person *using* it,
not the person who built it: what the screen is for and what the reader can do, in at most
three sentences. Cut internal architecture ("this team's row of the control-plane config
table", "span waterfall", "hot-apply into the proxy"). Keep the facts a user would be wrong
without: the baseline cannot be weakened · a disabled scanner is never evaluated · an
over-budget request is denied before it spends · changes apply on the next call. Do not
restate what a panel subtitle below already says.

---

## 2. Shell and routing

```
/login  /signup                       public
├── /onboarding                       authed, chrome-free full-screen flow
└── AppShell (rail + topbar + content)
    ├── /welcome    FirstRunOnly      no team required
    ├── /about                        no team required
    ├── /admin      RequireAdmin      no team required
    └── RequireTeam
        ├── /            → /ops
        ├── /ops         Operations
        ├── /approvals   ApprovalQueue
        ├── /analytics   Analytics
        ├── /governance  Governance
        ├── /budget      Budget
        ├── /policies    PolicySets
        ├── /keys        KeysModels
        └── /live /audit → /ops    ·  /evals → /about    (legacy redirects)
```

**Guards.**

| Guard | Behaviour |
|---|---|
| `RequireAuth` | No token → `/login` |
| `RequireTeam` | Zero teams → `/welcome`. Every team-dependent screen reports on a *team's* traffic, so with no team they would all render empty |
| `FirstRunOnly` | Once a team exists, `/welcome` redirects to `/ops` |
| `RequireAdmin` | Server-enforced (403); the guard only avoids rendering a permanently failing page |

**Both team-related guards must wait on `loading`.** The team list arrives a tick after
mount; deciding during that tick bounces a returning user off `/ops` and flashes the
first-run rail on every hard refresh.

**Rail.** Two groups — Console (Operations, Approvals, Analytics, How it works) and
Settings (Governance, Budget, Policies, Keys & Models) — plus a Platform group with the
admin console when the user is an admin. In first-run mode the rail shows **only** "Get
started" and "How it works", and the team switcher and breaker instrument are hidden
(both read the selected team's live state, so they have nothing to report).

**Team switcher.** Swatch + name + environment, a menu of teams, and a "New team" action.
It closes on outside click (listen on `mousedown`, so it closes on the press that lands
elsewhere) and on Escape.

**Breaker instrument** in the rail: a coloured LED, the state label, a rate bar, and the
violation-rate percentage.

---

## 3. Shared components

| Component | Notes |
|---|---|
| `Verdict` | The badge. Reads a single `VERDICT` map — one source of truth for labels and classes |
| `Pill` | Generic tone badge (allow/transform/hold/deny/warn/neutral) with an optional dot |
| `RiskMeter` | Thin track + fill + mono value, coloured by risk band |
| `Toggle` | Accessible pressed-state button |
| `Stat` | Eyebrow label, big value, optional unit / sub / sparkline |
| `Sparkline` | Hand-rolled SVG line + gradient area fill |
| `Bars` | Hand-rolled SVG bar chart with opacity proportional to value |
| `Panel` | Section wrapper with header, subtitle, right slot, padded body (or `flush` for tables and self-padded content) |
| `Modal` | Scrim + panel, closes on Escape and scrim mousedown |
| `StageFlow` | The recurring INGRESS → TOOL GATE → EGRESS motif |
| `CopyField` | Mono value + copy button |
| `Empty` | Icon, title, subtitle |
| `InProgress` | **An honest placeholder for a view whose backend is not wired.** Never fake data |
| `BrandMark` | One shield mark, used by the rail, onboarding and the auth screens so it cannot drift |

**Formatting helpers** (one module):

- `parseTs` — **append `Z` when the string carries no timezone.** Server timestamps are
  UTC-naive; without this the browser reads them as local and every event is hours off.
  This is the single most common date bug in this product.
- `stamp` / `stampTime` / `ago` / `ms` (µs / ms / s).
- `VERDICT` map · `warnedAction(ev)` — the *one* place the `would_have` field / metadata /
  evidence-line fallback is read · `riskColor` · `TRUST_BANDS` + `bandFor`.

---

## 4. Screens

### 4.1 Operations — the merged monitoring + forensics screen

Live monitoring and the permanent hash-chained record, **grouped the same way** (by
workflow) so a reviewer never has to reconcile "what is happening now" against "what was
recorded". The instrument strip and trust rail come from ephemeral telemetry; the trace
list and waterfall come from the durable ledger.

**Layout**

```
┌ header: title + LIVE dot + [Verify hash-chain] ───────────────────────────┐
├ instrument strip: Workflows · Circuit breaker (LED+bar) · Violation rate  │
│                   · Active sessions                                       │
├ mode notice (monitor / adaptive only — enforce is the baseline)           │
├ integrity banner: "N events · M workflow traces" + verify status          │
├──────────────── master ────────────────┬──────── detail ──────────────────┤
│ filter input                            │ trace header: verdict, wf id,   │
│ trace rows: dot · wf-id · verdict ·     │   session, span count, duration │
│   span count · time · prompt preview    │ user prompt block               │
│ ─────────────────────────────────────── │ span waterfall:                 │
│ Session trust rail (bars per session)   │   stage · verdict · summary ·   │
│   + [Reset breaker] when not closed     │   risk meter · time · caret     │
│                                          │   expandable: evidence lines,  │
│                                          │   rule, payload hash, mode     │
└──────────────────────────────────────────┴─────────────────────────────────┘
```

**Grouping rules that must be right:**

- Group by `workflow_id`, falling back to `event_id`.
- **Sort spans by the ledger's append index, not by timestamp.** Append order *is* the
  interception and evaluation order, and timestamps can tie within a millisecond.
- Filter out empty spans (nothing detected, no rule, no evidence) — they add no information
  to the thread.
- The trace's verdict is the worst span's action; **if every span is an allow but any span
  was warned, the trace is WARN**. Otherwise a monitor turn where a lot fired reads as
  clean.
- Show the newest **25** traces; a 26th rolls the oldest off screen. **Display cap only —
  the hash-chained ledger is never pruned.**
- The user prompt comes from the `prompt:` evidence line, which is stamped by ingress *and*
  by pre-ingress breaker/budget denials, so every trace has one.

**Span summaries are jargon-free.** Precedence: rule `message:` → HITL status ("Tool call
approved by <who>") → typed flags mapped to English (`PII_SSN` → "SSN detected",
`PROMPT_INJECTION` → "Prompt injection") → PII counters ("PII tokenized (2)") → "Stage
disabled" → a prettified rule id → "Policy violation" (warned) → "No signals detected".

**WARN rendering.** A warned span shows the WARN badge in place of ALLOW and its summary is
suffixed `· would deny`.

**Verify** re-checks the chain and the button turns green (`Chain intact ✓`) or red
(`Chain broken ✕`) with the failing index.

Refreshes every 3 s; clears rows and selection on team switch.

### 4.2 Approvals

Three stacked sections.

**Pending** — a card per held call:
- approval id, risk meter, `GROUPED (n)` pill when the card covers several requests,
  `HELD` pill
- **a readable tool-call view**: the function name, then one labelled row per argument
  (`dt`/`dd`), with masked values (`[PII-…]`, `[REDACTED_…]`) styled distinctly. A reviewer
  must see *what will run* at a glance, not parse a JSON blob
- the reason, the rule id, the session, and a "one decision resolves all of them" note when
  grouped
- a **live countdown** with a draining bar, turning red under 15 s: "auto-deny in Ns (policy
  default on timeout)"
- actions: **Edit** (reveals a JSON textarea; invalid JSON is caught before submit),
  **Deny**, **Approve** / **Approve edited**

**What your decisions taught the gateway** — the tool-trust table. It belongs on this
screen because this is where those decisions get made: the panel is the feedback loop made
visible, and the place someone looks to ask "why did that one not reach me?". Columns:
Tool · Trust (bar + score + Trusted pill) · Approved · Edited · Denied · Released without
you. The subtitle changes with `spending`: *"Tools at 70 or above are released without a
card. Adaptive mode is spending this."* vs *"Recorded, but only adaptive mode acts on it.
In enforce mode every hold still reaches you."*

**Addressed** — the durable history table (Decided · Decision · Tool call · Reviewer ·
Rule · Risk) with expandable detail showing the **edit diff** (`original` → `released`),
the note, the approval/session ids, and the evidence. Decision labels are accurate:
APPROVED · **EDITED & APPROVED** · DENIED · **TIMED OUT → DENIED**.

Refreshes every 1.5 s.

### 4.3 Analytics

**Posture row (two panels).** *Security posture*: enforcement mode pill, breaker pill, live
violation rate, block threshold. *Active protections*: a chip per feature, on/off, with the
subtitle "a disabled scanner is never evaluated, so nothing it would catch can fire", plus
"Decisions enforced (ledger)".

**Headline tiles**, mode-aware: Decisions · Flagged % · then **Holds / Denies** in enforce,
but **Warnings / Blocked** in monitor — because a 0/0 Holds-Denies pair would hide the
entire finding.

**Outcome mix** — one bar per outcome including `warn`, with a subtitle explaining in
monitor that what would have been held or denied counts as WARN.

**By stage** — violations/total per stage with a proportion bar.

**Top rules fired** — rule id, verdict badge, count.

**Decisions over time** — a sparkline of per-minute totals plus the violation count.

### 4.4 Governance

- **Enforcement** panel: the master kill-switch with an Enabled/Disabled pill and copy that
  says exactly what "off" does (runs in monitor: everything still evaluates and audits,
  nothing blocks).
- **Enforcement mode**: three selectable cards with honest descriptions, dimmed and
  non-interactive while enforcement is off.
- **Security features**: five toggles, each with a one-line hint. Panel subtitle: "Turn one
  off and the gateway won't even evaluate it."
- **Block threshold**: a slider with a big mono value and a permissive↔strict scale.
- **PII in responses**: the rehydrate toggle, whose description changes with state, and
  which is disabled with an explanation when PII detection is off.
- **Human-in-the-loop**: HITL timeout (5–3600) and notification email.
- A **sticky save bar** showing "Unsaved changes" / "All changes saved" / the post-save note
  ("The proxy applies this on this team's next request, no redeploy"), with a spacer above
  it so it never covers the last panel.

Dirty state is a JSON comparison against the last saved object.

### 4.5 Budget

Usage tiles (Total tokens with a prompt/completion split · Requests · Successful ·
Blocked) → **Live utilization** gauges against each ceiling (an unlimited ceiling renders
flat and faded, labelled "Unlimited"; ≥70% amber, ≥90% red) with a Reset usage action →
**Tokens per minute** bar timeline → the **Limiter** master switch → the **Ceilings** form
(dimmed when the limiter is off) → sticky save bar.

Saving sends **only** the four budget keys, so it never stomps other governance.

### 4.6 Policies

Two-column: the **merge-order list** and the **document viewer/editor**.

- *Built-in · read-only*: numbered in merge order, rule count, lock icon.
- *Team overlays · editable*: name (with a ⚠ when invalid), rule count, an enable toggle
  (which must stop click propagation so it does not also open the document), plus **+ New**
  and **Generate from a description**.
- Detail: title, kind pill, `read-only` pill; a `<pre>` viewer for built-ins or a textarea
  editor for overlays; an inline issues list (✓ valid with N warnings / ✕ errors / ! warnings);
  a footer with **Validate** and **Save** and the dirty indicator.
- Delete asks for confirmation.
- A new overlay starts from a template containing a real, working example rule.

**Generate modal**: description textarea, optional stage hint, Generate. Results show a
pass/fail pill (`Passed self-tests` / `Needs review`), the provider/model note, **one dot
per derived eval case**, any errors, the YAML preview, and a name + "Save as team policy".
Showing the eval dots is what makes the self-verification legible rather than a claim.

### 4.7 Keys & Models

Three cards.

1. **Current configuration** — the narrative summary: provider pill (+ dialect pill,
   "Private CA on file", "TLS verification off"), upstream endpoint for custom, proxy base
   URL, gateway key (masked, with reveal-eye and copy), model chips. Footer: *"Your app
   changes only these two lines, nothing else"* with the actual `base_url` / `api_key`
   values highlighted. This footer **is** the product's core claim, rendered.
2. **Change provider or rotate key** — provider select, new key field (placeholder says
   "leave blank to keep current key"), and for custom: endpoint URL, dialect, CA textarea,
   skip-TLS checkbox. **Test connection** runs the live probe. A provider switch shows an
   amber warning that models are not changed and must be updated. After a rotation, a
   banner explains that the key is revealed above, the old key no longer works, and the
   proxy URL is unchanged.
3. **Allowed models** — the same chips + free-text picker as onboarding. Copy states that
   saving does **not** change the gateway key, and that listing a model does not check the
   provider serves it. Save is disabled with an empty selection.

### 4.8 Onboarding (full-screen, 4 steps)

Progress pips → **Team** (name, environment) → **Keys & models** (provider, custom
endpoint + dialect + CA + skip-TLS, API key, **Test connection**, model chips with an
"+ Others" free-text reveal) → **Governance** (mode segmented control, scanner toggles,
framework pack chips, HITL timeout, notification email) → **Go live**.

Registration happens on the transition into step 4, against the real portal. The final step
shows the issued proxy URL and gateway key as copy fields and the **SDK-correct** snippet:
the Anthropic variant when the provider or dialect is Anthropic, with the no-trailing-`/v1`
comment. Failure states are explicit and actionable (they name the port the portal should
be on).

### 4.9 Welcome (first run)

Three numbered steps with time estimates — register a team · point your app at the gateway
· send traffic and watch it enforce — one primary action, a link to "how it works", and a
preview grid of what each console screen will show once traffic is flowing. This exists
because a brand-new account otherwise lands on a console where every screen is empty.

### 4.10 About / How it works

The explainer, and the **proof**. A `base_url` diff block; the four pipeline stages as
cards with the verdicts each can produce; the differentiator cards (trust engine +
breaker, sequence rules, per-edge A2A, compliance packs); and then the **live eval
scoreboard**: the iteration table and per-suite confusion matrices pulled from the real
endpoint, with a re-run action.

Putting the measured numbers on the explainer page — rather than hiding them in a
developer view — is what turns "we detect attacks" into "here is our recall, precision and
false-positive rate on a held-out corpus."

### 4.11 Admin console

Platform stats (users, admins, teams, pending approvals, teams-not-blocking, by provider,
by mode) and then account cards, each listing its teams with provider, mode, policy count,
pending approvals, and **risk flags** in plain language. Read-only, no secrets.

---

## 5. Client state and data flow

A single store provider holds: `user` + `userLoading`, `teams` + selected `team` +
`loading`/`error`, and `telemetry` for the selected team, plus `breaker` and
`violationRate` derived from it.

| Data | Source | Cadence |
|---|---|---|
| Teams | portal `/api/teams` | 4 s (so a team registered in another tab appears) |
| Telemetry | proxy `/api/telemetry/{team}` | 2 s |
| Audit ledger | proxy `/api/audit?team_id&limit=500` | 3 s |
| Approvals + tool trust | proxy | 1.5 s |
| Analytics | proxy | 3 s |
| Budget usage | proxy | 3 s |
| Governance / policies | portal | on demand |

**Rules that prevent real bugs:**

- **Clear state immediately on team switch**, then load — so another tenant's data never
  flashes on screen.
- `userLoading` must distinguish "not fetched yet" from "fetched, nobody there", or route
  guards decide during the first tick.
- `refreshUser` is exposed so the login and signup screens can populate the user right
  after auth; the provider mounts once for the whole app, so a one-shot effect would never
  re-fire after a client-side navigation.
- The portal fetch wrapper attaches the bearer token, and on **401** clears the token and
  bounces to `/login`.
- Adopt the first team only when nothing is selected; otherwise re-resolve the current
  selection from the fresh list.
- **API base URLs are derived from `window.location`** (with build-time env overrides), so
  one bundle works over localhost *and* a LAN IP. Hardcoding localhost breaks every API
  call the moment someone opens the console by IP.

**No mock operational data anywhere.** The only static config left client-side is genuine
onboarding configuration: the provider list, per-provider model presets, dialect labels,
default governance toggles, and the team colour palette.
