# 0003 — Policy engine: schema, merge, evaluation

## Context

Enforcement must come entirely from declarative YAML, not scattered Python
thresholds — M2 shipped an ad hoc `risk >= threshold` check specifically so
M3 could replace it with the real thing.

## Decisions

- **Pydantic v2 models with `extra="forbid"` are the single source of
  truth.** A typo in a policy file is a load error, not a silently ignored
  key. The JSON Schema export (for a future NL generator or UI builder) is
  generated from these models, so it cannot drift from what the engine
  actually accepts.
- **Baseline always wins, and weakening it is a merge error, not a
  warning.** Merge order is packs -> policies (later same-id wins) ->
  baseline overlay applied last. For settings with a strictness comparator
  (mode, pipeline on_failure, PII action, tool-class action, thresholds,
  trust bands), a team value weaker than baseline is rejected and the
  baseline value is enforced instead. A setting with **no** comparator (e.g.
  `approved_domains`) is a default, not a floor — the team's own list must
  stand, or teams could never extend it.
- **Provenance is recorded per leaf, not bulk-attributed to whichever
  document happens to introduce a subtree.** The generic deep-merge always
  recurses into a dict even when the base side doesn't have one yet
  (`_deep_merge` in `merge.py`), specifically so "which file put this rule
  in force?" is answerable at the leaf, not just the top-level key.
- **`model_dump(exclude_unset=True)` everywhere in the merge.** A Pydantic
  default that was never explicitly set must not masquerade as an explicit
  value during merge — otherwise the *first* document to omit `mode:`
  silently clobbers an earlier document's real choice with the schema
  default. This was a real bug caught while building this milestone.
- **Missing-field semantics are fail-safe.** A condition's dotted path
  resolves to `None` on any missing segment, and every operator except
  `exists` then returns `False`. Rules never fire on absent data; this is
  exactly why Tier-1's `detections` dict omits zero-signal keys.
- **`eq`/`ne` exclude booleans from numeric coercion.** Python's own
  `True == 1` is not policy truth — a bool must compare only against a bool,
  or a rule meant to check `detections.stack_trace == true` would also
  match `1`. Caught by a test during this milestone.
- **`deny_overrides`, and risk is the max across all matched rules, not just
  the winner's.** A low-severity rule that also matched still raises the
  recorded risk — the honest reading of "how bad was this request," even
  though it didn't decide the action.
- **Mode gating is deliberately not inside `PolicyEngine.evaluate`.**
  `_apply_mode` in `pipeline.py` (see 0001) is the only mode gate. A bare
  `evaluate()` call always returns the raw policy verdict, so there is
  exactly one place mode-downgrade logic can live.
- **Hot reload never swaps in a bad edit.** Parse -> compose -> validate ->
  only then swap the compiled ruleset. If there has never been a good
  config, fall back to a safe (empty) ruleset rather than crash.

## Consequence for future milestones

The tool gate (M4) and any later stage-specific evaluator (A2A, M11) must
plug into the same "collect results, strongest wins" combination point
inside `evaluate()`, not build a parallel enforcement path.
