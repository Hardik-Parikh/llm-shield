"""Composition: packs -> policies -> baseline overlay last, always wins
(05-POLICY-ENGINE.md §5). Baseline always wins; weakening is an error, not a
warning (02-ARCHITECTURE.md §11.8).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from llmshield.engine.policy.compiler import CompiledToolRegistryEntry
from llmshield.engine.policy.schema import PolicyDocument, RuleSpec, SequenceSpec, ToolClassSpec

# ---- strictness comparators --------------------------------------------------

_MODE_RANK = {"monitor": 0, "enforce": 1, "adaptive": 1}
_ON_FAILURE_RANK = {"open": 0, "closed": 1}
_PII_ACTION_RANK = {"allow": 0, "tokenize": 1, "redact": 2, "block": 3}
_TOOL_CLASS_ACTION_RANK = {"allow": 0, "hold": 1, "deny": 2}
_BOOL_TRUE_STRICTER = {True: 1, False: 0}
_BOOL_FALSE_STRICTER = {False: 1, True: 0}

_COMPARATOR_PATTERNS: list[tuple[re.Pattern, str, dict | None]] = [
    (re.compile(r"^settings\.mode$"), "rank", _MODE_RANK),
    (re.compile(r"^settings\.pipelines\.\w+\.enabled$"), "rank", _BOOL_TRUE_STRICTER),
    (re.compile(r"^settings\.pipelines\.\w+\.on_failure$"), "rank", _ON_FAILURE_RANK),
    (re.compile(r"^settings\.pii\.entities\.\w+\.action$"), "rank", _PII_ACTION_RANK),
    (re.compile(r"^settings\.pii\.rehydrate_on_egress$"), "rank", _BOOL_FALSE_STRICTER),
    (re.compile(r"^settings\.thresholds\.escalate_when_violation_rate$"), "lower", None),
    (re.compile(r"^settings\.thresholds\.lockdown_when$"), "lower", None),
    (re.compile(r"^settings\.trust\.bands\.\w+$"), "higher_numeric", None),
    (re.compile(r"^tools\.classes\.\w+\.action$"), "rank", _TOOL_CLASS_ACTION_RANK),
]


def _comparator_for(path: str) -> tuple[str, dict | None] | None:
    for pattern, kind, rank in _COMPARATOR_PATTERNS:
        if pattern.match(path):
            return kind, rank
    return None


def _at_least_as_strict(kind: str, rank: dict | None, merged_value: Any, baseline_value: Any) -> bool | None:
    """True/False if comparable, None if incomparable (-> warning, team value stands)."""
    if kind == "rank":
        m, b = rank.get(merged_value), rank.get(baseline_value)
        if m is None or b is None:
            return None
        return m >= b
    if kind == "lower":
        try:
            return float(merged_value) <= float(baseline_value)
        except (TypeError, ValueError):
            return None
    if kind == "higher_numeric":
        try:
            return float(merged_value) >= float(baseline_value)
        except (TypeError, ValueError):
            return None
    return None


# ---- generic deep merge with provenance --------------------------------------


def _deep_merge(base: dict, overlay: dict, source: str, provenance: dict, prefix: str) -> dict:
    result = dict(base)
    for key, value in overlay.items():
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            # Recurse even on first introduction (base has no dict here yet) so
            # provenance is recorded per leaf, not bulk-attributed to one file.
            base_sub = result.get(key) if isinstance(result.get(key), dict) else {}
            result[key] = _deep_merge(base_sub, value, source, provenance, path)
        else:
            result[key] = value
            provenance[path] = source
    return result


def _get_path(d: dict, path: str) -> Any:
    current: Any = d
    for segment in path.split("."):
        if not isinstance(current, dict) or segment not in current:
            return None
        current = current[segment]
    return current


def _set_path(d: dict, path: str, value: Any) -> None:
    segments = path.split(".")
    current = d
    for segment in segments[:-1]:
        current = current.setdefault(segment, {})
    current[segments[-1]] = value


def _iter_leaf_paths(d: dict, prefix: str = "") -> list[str]:
    paths = []
    for key, value in d.items():
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            paths.extend(_iter_leaf_paths(value, path))
        else:
            paths.append(path)
    return paths


@dataclass
class MergeResult:
    resolved: dict
    rules: list[tuple[RuleSpec, str]]
    sequences: list[tuple[SequenceSpec, str]]
    tool_classes: dict[str, ToolClassSpec]
    tool_registry: dict[str, CompiledToolRegistryEntry]
    default_class: str
    documents: dict
    provenance: dict[str, str] = field(default_factory=dict)
    compliance_index: dict[str, list[str]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def merge_documents(documents: list[tuple[PolicyDocument, str]]) -> MergeResult:
    """`documents` is (doc, source_name) in load order. Baseline docs are applied last."""
    baseline_docs = [(d, s) for d, s in documents if d.kind == "baseline"]
    other_docs = [(d, s) for d, s in documents if d.kind != "baseline"]

    resolved: dict[str, Any] = {"settings": {}, "tools": {}}
    provenance: dict[str, str] = {}
    errors: list[str] = []
    warnings: list[str] = []

    for doc, source in other_docs:
        if doc.settings is not None:
            resolved["settings"] = _deep_merge(
                resolved["settings"], doc.settings.model_dump(exclude_unset=True), source, provenance, "settings"
            )
        if doc.tools is not None:
            tools_dump = doc.tools.model_dump(by_alias=True, exclude_unset=True)
            resolved["tools"] = _deep_merge(resolved["tools"], tools_dump, source, provenance, "tools")

    # rules / sequences: accumulate, later same-id overrides earlier (non-baseline)
    rule_owner: dict[str, tuple[RuleSpec, str, bool]] = {}
    for doc, source in other_docs:
        for rule in doc.rules:
            existing = rule_owner.get(rule.id)
            if existing is not None and (existing[2] or existing[0].locked):
                errors.append(
                    f"rule '{rule.id}' in {source} attempts to override a locked rule from {existing[1]}"
                )
                continue
            rule_owner[rule.id] = (rule, source, False)

    seq_owner: dict[str, tuple[SequenceSpec, str, bool]] = {}
    for doc, source in other_docs:
        for seq in doc.sequences:
            existing = seq_owner.get(seq.id)
            if existing is not None and (existing[2] or existing[0].locked):
                errors.append(
                    f"sequence '{seq.id}' in {source} attempts to override a locked sequence from {existing[1]}"
                )
                continue
            seq_owner[seq.id] = (seq, source, False)

    # baseline settings/tools: overlay with strictness comparators
    for doc, source in baseline_docs:
        if doc.settings is not None:
            baseline_settings = doc.settings.model_dump(exclude_unset=True)
            for path in _iter_leaf_paths(baseline_settings):
                full_path = f"settings.{path}"
                baseline_value = _get_path(baseline_settings, path)
                merged_value = _get_path(resolved["settings"], path)
                if merged_value is None:
                    _set_path(resolved["settings"], path, baseline_value)
                    provenance[full_path] = source
                    continue
                comparator = _comparator_for(full_path)
                if comparator is None:
                    continue  # no comparator: team value stands
                ok = _at_least_as_strict(comparator[0], comparator[1], merged_value, baseline_value)
                if ok is None:
                    warnings.append(
                        f"{full_path}: baseline value '{baseline_value}' and team value "
                        f"'{merged_value}' are not comparable"
                    )
                elif not ok:
                    errors.append(
                        f"{full_path}: team value '{merged_value}' is weaker than baseline "
                        f"'{baseline_value}' — baseline enforced"
                    )
                    _set_path(resolved["settings"], path, baseline_value)
                    provenance[full_path] = source

        if doc.tools is not None:
            baseline_tools = doc.tools.model_dump(by_alias=True, exclude_unset=True)
            for path in _iter_leaf_paths(baseline_tools):
                full_path = f"tools.{path}"
                baseline_value = _get_path(baseline_tools, path)
                merged_value = _get_path(resolved["tools"], path)
                if merged_value is None:
                    _set_path(resolved["tools"], path, baseline_value)
                    provenance[full_path] = source
                    continue
                comparator = _comparator_for(full_path)
                if comparator is None:
                    continue
                ok = _at_least_as_strict(comparator[0], comparator[1], merged_value, baseline_value)
                if ok is None:
                    warnings.append(
                        f"{full_path}: baseline value '{baseline_value}' and team value "
                        f"'{merged_value}' are not comparable"
                    )
                elif not ok:
                    errors.append(
                        f"{full_path}: team value '{merged_value}' is weaker than baseline "
                        f"'{baseline_value}' — baseline enforced"
                    )
                    _set_path(resolved["tools"], path, baseline_value)
                    provenance[full_path] = source

        # baseline rules/sequences: added as LOCKED; a same-id from a pack/team is an
        # error, and baseline always wins regardless — it replaces the conflicting entry.
        for rule in doc.rules:
            existing = rule_owner.get(rule.id)
            if existing is not None:
                errors.append(
                    f"rule '{rule.id}' in {existing[1]} conflicts with a baseline rule from "
                    f"{source} — baseline rule ids are reserved"
                )
            rule_owner[rule.id] = (rule, source, True)

        for seq in doc.sequences:
            existing = seq_owner.get(seq.id)
            if existing is not None:
                errors.append(
                    f"sequence '{seq.id}' in {existing[1]} conflicts with a baseline sequence from "
                    f"{source} — baseline sequence ids are reserved"
                )
            seq_owner[seq.id] = (seq, source, True)

    rules = [(r, s) for r, s, _locked in rule_owner.values()]
    sequences = [(sq, s) for sq, s, _locked in seq_owner.values()]
    for r, s in rules:
        provenance[f"rule:{r.id}"] = s
    for sq, s in sequences:
        provenance[f"sequence:{sq.id}"] = s

    compliance_index: dict[str, list[str]] = {}
    for r, _s in rules:
        for tag in r.compliance:
            compliance_index.setdefault(tag, []).append(r.id)

    tools_resolved = resolved.get("tools", {})
    tool_classes: dict[str, ToolClassSpec] = {}
    for name, spec in tools_resolved.get("classes", {}).items():
        tool_classes[name] = spec if isinstance(spec, ToolClassSpec) else ToolClassSpec(**spec)
    tool_registry: dict[str, CompiledToolRegistryEntry] = {}
    for name, entry in tools_resolved.get("registry", {}).items():
        if isinstance(entry, dict):
            tool_registry[name] = CompiledToolRegistryEntry(
                class_=entry["class"], tags=list(entry.get("tags", []))
            )
        else:
            tool_registry[name] = CompiledToolRegistryEntry(class_=entry.class_, tags=list(entry.tags))
    default_class = tools_resolved.get("default_class", "unknown")

    documents_spec = resolved.get("settings", {}).get("documents", {})

    return MergeResult(
        resolved=resolved,
        rules=rules,
        sequences=sequences,
        tool_classes=tool_classes,
        tool_registry=tool_registry,
        default_class=default_class,
        documents=documents_spec,
        provenance=provenance,
        compliance_index=compliance_index,
        errors=errors,
        warnings=warnings,
    )
