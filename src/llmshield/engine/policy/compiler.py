"""Condition trees -> plain Python callables. Nothing is interpreted at
request time (05-POLICY-ENGINE.md §6).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from llmshield.engine.policy.schema import (
    ConditionNode,
    RuleAction,
    SequenceAction,
    SequenceSpec,
    ToolClassSpec,
)

Predicate = Callable[[dict], bool]


def _resolve_path(context: dict, path: str) -> Any:
    current: Any = context
    for segment in path.split("."):
        if isinstance(current, dict):
            current = current.get(segment)
        else:
            current = getattr(current, segment, None)
        if current is None:
            return None
    return current


def _coerce_numeric(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _eq(a: Any, b: Any) -> bool:
    # Booleans are excluded from numeric coercion (True == 1 is Python truth,
    # not policy truth) — a bool must be compared only against a bool.
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if a == b:
        return True
    na, nb = _coerce_numeric(a), _coerce_numeric(b)
    return na is not None and nb is not None and na == nb


def _op_checker(op: str, target: Any) -> Callable[[Any], bool]:
    if op == "eq":
        return lambda v: _eq(v, target)
    if op == "ne":
        return lambda v: not _eq(v, target)
    if op == "gt":
        return lambda v: (n := _coerce_numeric(v)) is not None and n > target
    if op == "lt":
        return lambda v: (n := _coerce_numeric(v)) is not None and n < target
    if op == "gte":
        return lambda v: (n := _coerce_numeric(v)) is not None and n >= target
    if op == "lte":
        return lambda v: (n := _coerce_numeric(v)) is not None and n <= target
    if op == "in":
        return lambda v: v in target
    if op == "not_in":
        return lambda v: v not in target
    if op == "contains":
        return lambda v: (target in v) if isinstance(v, (str, list, tuple, set)) else False
    if op == "not_contains":
        return lambda v: not ((target in v) if isinstance(v, (str, list, tuple, set)) else False)
    if op == "matches":
        pattern = re.compile(target)
        return lambda v: isinstance(v, str) and pattern.search(v) is not None
    if op == "not_matches":
        pattern = re.compile(target)
        return lambda v: not (isinstance(v, str) and pattern.search(v) is not None)
    if op == "starts_with":
        return lambda v: isinstance(v, str) and v.startswith(target)
    if op == "ends_with":
        return lambda v: isinstance(v, str) and v.endswith(target)
    raise ValueError(f"unknown operator '{op}'")


def compile_condition(node: ConditionNode) -> Predicate:
    if node.all is not None:
        children = [compile_condition(c) for c in node.all]
        return lambda ctx: all(c(ctx) for c in children)
    if node.any is not None:
        children = [compile_condition(c) for c in node.any]
        return lambda ctx: any(c(ctx) for c in children)
    if node.not_ is not None:
        child = compile_condition(node.not_)
        return lambda ctx: not child(ctx)

    # leaf
    field_path = node.field
    op = node.op
    assert field_path is not None and op is not None

    if op == "exists":
        return lambda ctx: _resolve_path(ctx, field_path) is not None

    checker = _op_checker(op, node.value)

    def predicate(ctx: dict) -> bool:
        value = _resolve_path(ctx, field_path)
        if value is None:
            return False  # fail-safe: missing field never fires a non-exists operator
        return checker(value)

    return predicate


@dataclass
class CompiledRule:
    id: str
    stage: str
    severity: str
    priority: int
    enabled: bool
    predicate: Predicate
    action: RuleAction
    on_timeout: str | None
    transform: dict | None
    message: str | None
    remediation: str | None
    compliance: list[str]
    findings: list[str]
    risk: float
    locked: bool
    when_signature: str = ""
    source: str = ""


@dataclass
class CompiledToolRegistryEntry:
    class_: str
    tags: list[str] = field(default_factory=list)


@dataclass
class CompiledSequenceStep:
    name: str | None
    class_: str | None
    tags: list[str]
    args_predicate: Predicate | None


@dataclass
class CompiledSequence:
    id: str
    severity: str
    enabled: bool
    steps: list[CompiledSequenceStep]
    within: str | dict
    action: SequenceAction
    on_timeout: str | None
    message: str | None
    compliance: list[str]
    risk: float
    locked: bool
    source: str = ""


def compile_rule(rule, source: str = "") -> CompiledRule:
    return CompiledRule(
        id=rule.id,
        stage=rule.stage,
        severity=rule.severity,
        priority=rule.priority,
        enabled=rule.enabled,
        predicate=compile_condition(rule.when),
        action=rule.action,
        on_timeout=rule.on_timeout,
        transform=rule.transform.model_dump() if rule.transform else None,
        message=rule.message,
        remediation=rule.remediation,
        compliance=list(rule.compliance),
        findings=list(rule.findings),
        risk=rule.effective_risk(),
        locked=rule.locked,
        when_signature=json.dumps(rule.when.model_dump(exclude_none=True), sort_keys=True),
        source=source,
    )


def compile_sequence(seq: SequenceSpec, source: str = "") -> CompiledSequence:
    steps = []
    for step in seq.steps:
        m = step.match
        steps.append(
            CompiledSequenceStep(
                name=m.name,
                class_=m.class_,
                tags=list(m.tags),
                args_predicate=compile_condition(m.args) if m.args else None,
            )
        )
    within: str | dict
    if seq.within == "session":
        within = "session"
    else:
        within = seq.within.model_dump()
    return CompiledSequence(
        id=seq.id,
        severity=seq.severity,
        enabled=seq.enabled,
        steps=steps,
        within=within,
        action=seq.action,
        on_timeout=seq.on_timeout,
        message=seq.message,
        compliance=list(seq.compliance),
        risk=seq.effective_risk(),
        locked=seq.locked,
        source=source,
    )


@dataclass
class CompiledRuleSet:
    mode: str
    resolved: dict = field(default_factory=dict)
    rules_by_stage: dict[str, list[CompiledRule]] = field(default_factory=dict)
    sequences: list[CompiledSequence] = field(default_factory=list)
    tool_classes: dict[str, ToolClassSpec] = field(default_factory=dict)
    tool_registry: dict[str, CompiledToolRegistryEntry] = field(default_factory=dict)
    default_class: str = "unknown"
    documents: dict = field(default_factory=dict)
    provenance: dict[str, str] = field(default_factory=dict)
    compliance_index: dict[str, list[str]] = field(default_factory=dict)


def compile_ruleset(
    mode: str,
    resolved: dict,
    rules: list[tuple[Any, str]],
    sequences: list[tuple[SequenceSpec, str]],
    tool_classes: dict[str, ToolClassSpec],
    tool_registry: dict[str, CompiledToolRegistryEntry],
    default_class: str,
    documents: dict,
    provenance: dict[str, str],
    compliance_index: dict[str, list[str]],
) -> CompiledRuleSet:
    rules_by_stage: dict[str, list[CompiledRule]] = {"ingress": [], "tool_gate": [], "egress": [], "a2a": []}
    for rule, source in rules:
        compiled = compile_rule(rule, source=source)
        rules_by_stage.setdefault(compiled.stage, []).append(compiled)
    for stage_rules in rules_by_stage.values():
        stage_rules.sort(key=lambda r: r.priority, reverse=True)

    compiled_sequences = [compile_sequence(seq, source=source) for seq, source in sequences]

    return CompiledRuleSet(
        mode=mode,
        resolved=resolved,
        rules_by_stage=rules_by_stage,
        sequences=compiled_sequences,
        tool_classes=tool_classes,
        tool_registry=tool_registry,
        default_class=default_class,
        documents=documents,
        provenance=provenance,
        compliance_index=compliance_index,
    )
