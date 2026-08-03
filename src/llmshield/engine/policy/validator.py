"""Document-level and set-level validation (05-POLICY-ENGINE.md §8).

`ValidationReport{errors, warnings, ok}`. A bad edit never replaces a good
ruleset — the loader only swaps in a config whose report is `ok`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from llmshield.engine.policy import fields
from llmshield.engine.policy.compiler import CompiledRuleSet
from llmshield.engine.policy.schema import (
    ConditionNode,
    PolicyDocument,
    SequenceWithinSeconds,
    redos_risk,
)


@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def extend(self, other: ValidationReport) -> None:
        self.errors.extend(other.errors)
        self.warnings.extend(other.warnings)


def _iter_leaves(node: ConditionNode, loc: str = "when"):
    if node.all is not None:
        for i, child in enumerate(node.all):
            yield from _iter_leaves(child, f"{loc}.all[{i}]")
    elif node.any is not None:
        for i, child in enumerate(node.any):
            yield from _iter_leaves(child, f"{loc}.any[{i}]")
    elif node.not_ is not None:
        yield from _iter_leaves(node.not_, f"{loc}.not")
    else:
        yield node.field, node.op, node.value, loc


def validate_document(doc: PolicyDocument, source: str = "") -> ValidationReport:
    report = ValidationReport()

    seen_rule_ids: set[str] = set()
    for i, rule in enumerate(doc.rules):
        loc = f"{source}:rules[{i}]({rule.id})"
        if rule.id in seen_rule_ids:
            report.errors.append(f"{loc}: duplicate rule id '{rule.id}' in this document")
        seen_rule_ids.add(rule.id)

        for field_name, op, value, subloc in _iter_leaves(rule.when):
            if not fields.is_registered(rule.stage, field_name):
                report.errors.append(
                    f"{loc}:{subloc}: unknown field '{field_name}' for stage '{rule.stage}'"
                )
                continue
            if not fields.operator_legal_for(rule.stage, field_name, op):
                report.errors.append(
                    f"{loc}:{subloc}: operator '{op}' is not legal for field '{field_name}'"
                )
            if op in ("matches", "not_matches"):
                try:
                    re.compile(value)
                except re.error as exc:
                    report.errors.append(f"{loc}:{subloc}: invalid regex '{value}': {exc}")
                else:
                    if redos_risk(value):
                        report.errors.append(
                            f"{loc}:{subloc}: regex '{value}' matches the "
                            f"catastrophic-backtracking heuristic"
                        )

        if rule.action == "hold" and rule.on_timeout is None:
            report.warnings.append(f"{loc}: hold rule has no on_timeout")

    seen_seq_ids: set[str] = set()
    for i, seq in enumerate(doc.sequences):
        loc = f"{source}:sequences[{i}]({seq.id})"
        if seq.id in seen_seq_ids:
            report.errors.append(f"{loc}: duplicate sequence id '{seq.id}' in this document")
        seen_seq_ids.add(seq.id)

        for j, step in enumerate(seq.steps):
            if step.match.args is not None:
                for field_name, op, _value, subloc in _iter_leaves(step.match.args):
                    if not fields.is_registered("tool_gate", field_name):
                        report.errors.append(
                            f"{loc}:steps[{j}].match.args{subloc}: unknown field "
                            f"'{field_name}' for stage 'tool_gate'"
                        )
                    elif not fields.operator_legal_for("tool_gate", field_name, op):
                        report.errors.append(
                            f"{loc}:steps[{j}].match.args{subloc}: operator '{op}' "
                            f"is not legal for field '{field_name}'"
                        )

        if isinstance(seq.within, SequenceWithinSeconds):
            report.warnings.append(
                f"{loc}: within.seconds relies on timestamped tool-call history "
                f"(falls back to the whole session if entries are untimestamped)"
            )

    return report


_BAND_ORDER = ["autonomous", "guarded", "supervised", "quarantined"]


def validate_composed(ruleset: CompiledRuleSet) -> ValidationReport:
    report = ValidationReport()

    thresholds = ruleset.resolved.get("settings", {}).get("thresholds", {})
    escalate = thresholds.get("escalate_when_violation_rate")
    lockdown = thresholds.get("lockdown_when")
    if escalate is not None and lockdown is not None and escalate >= lockdown:
        report.warnings.append(
            f"thresholds.escalate_when_violation_rate ({escalate}) >= "
            f"thresholds.lockdown_when ({lockdown})"
        )

    bands = ruleset.resolved.get("settings", {}).get("trust", {}).get("bands", {})
    present = [b for b in _BAND_ORDER if b in bands]
    values = [bands[b] for b in present]
    if values != sorted(values, reverse=True):
        report.warnings.append(f"trust.bands are not in descending strictness order: {bands}")

    for class_name, spec in ruleset.tool_classes.items():
        if spec.action == "hold" and spec.approved_domains is not None and len(spec.approved_domains) == 0:
            report.warnings.append(
                f"tools.classes.{class_name} is a hold class with an empty "
                f"approved_domains list — every call will hold"
            )

    known_classes = set(ruleset.tool_classes.keys())
    for seq in ruleset.sequences:
        for step in seq.steps:
            if step.class_ and step.class_ not in known_classes:
                report.warnings.append(
                    f"sequence '{seq.id}' references unknown tool class '{step.class_}'"
                )

    seen: dict[tuple[str, str], str] = {}
    for stage, rules in ruleset.rules_by_stage.items():
        for rule in sorted(rules, key=lambda r: -r.priority):
            key = (stage, rule.when_signature)
            if key in seen:
                report.warnings.append(
                    f"rule '{rule.id}' in stage '{stage}' has an identical condition to "
                    f"'{seen[key]}' and may be shadowed"
                )
            else:
                seen[key] = rule.id

    return report
