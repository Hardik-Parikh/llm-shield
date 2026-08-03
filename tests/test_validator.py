from llmshield.engine.policy.compiler import compile_ruleset
from llmshield.engine.policy.schema import (
    ConditionNode,
    PolicyDocument,
    RuleSpec,
    SequenceSpec,
    ToolClassSpec,
)
from llmshield.engine.policy.validator import validate_composed, validate_document


def _rule(id_: str, field: str, op: str, value, stage: str = "ingress", action: str = "deny", **kwargs) -> RuleSpec:
    kwargs_ = {"value": value} if op != "exists" else {}
    return RuleSpec(id=id_, stage=stage, when=ConditionNode(field=field, op=op, **kwargs_), action=action, **kwargs)


def test_unknown_field_is_an_error():
    doc = PolicyDocument(id="doc1", rules=[_rule("r1", "nonexistent.field", "eq", "x")])
    report = validate_document(doc, source="doc1.yaml")
    assert not report.ok
    assert any("unknown field" in e for e in report.errors)


def test_illegal_operator_for_field_type_is_an_error():
    doc = PolicyDocument(id="doc1", rules=[_rule("r1", "detections.stack_trace", "gt", 1, stage="egress")])
    report = validate_document(doc, source="doc1.yaml")
    assert any("not legal for field" in e for e in report.errors)


def test_valid_regex_matches_operator_is_accepted():
    doc = PolicyDocument(id="doc1", rules=[_rule("r1", "tool.name", "matches", r"^delete_", stage="tool_gate")])
    report = validate_document(doc, source="doc1.yaml")
    assert report.ok


def test_invalid_regex_is_an_error():
    doc = PolicyDocument(id="doc1", rules=[_rule("r1", "tool.name", "matches", r"(unterminated", stage="tool_gate")])
    report = validate_document(doc, source="doc1.yaml")
    assert not report.ok
    assert any("invalid regex" in e for e in report.errors)


def test_redos_pattern_is_rejected():
    doc = PolicyDocument(id="doc1", rules=[_rule("r1", "tool.name", "matches", r"(a+)+$", stage="tool_gate")])
    report = validate_document(doc, source="doc1.yaml")
    assert not report.ok
    assert any("catastrophic-backtracking" in e for e in report.errors)


def test_duplicate_rule_id_within_document_is_an_error():
    r1 = _rule("dup", "detections.injection_risk", "gte", 0.5)
    r2 = _rule("dup", "detections.injection_risk", "gte", 0.9)
    doc = PolicyDocument(id="doc1", rules=[r1, r2])
    report = validate_document(doc, source="doc1.yaml")
    assert any("duplicate rule id" in e for e in report.errors)


def test_hold_rule_without_on_timeout_is_a_warning():
    rule = RuleSpec(
        id="hold-rule", stage="tool_gate",
        when=ConditionNode(field="tool.class", op="eq", value="destructive"),
        action="hold",
    )
    doc = PolicyDocument(id="doc1", rules=[rule])
    report = validate_document(doc, source="doc1.yaml")
    assert report.ok  # a warning, not an error
    assert any("no on_timeout" in w for w in report.warnings)


def test_sequence_step_args_validated_against_tool_gate_fields():
    seq = SequenceSpec(
        id="seq1",
        steps=[
            {"match": {"class": "read", "args": {"field": "not.a.real.field", "op": "eq", "value": "x"}}},
            {"match": {"class": "external_egress"}},
        ],
        action="deny",
    )
    doc = PolicyDocument(id="doc1", sequences=[seq])
    report = validate_document(doc, source="doc1.yaml")
    assert not report.ok
    assert any("unknown field" in e for e in report.errors)


def test_within_seconds_produces_a_warning():
    seq = SequenceSpec(
        id="seq1",
        steps=[{"match": {"class": "read"}}, {"match": {"class": "external_egress"}}],
        within={"seconds": 60},
        action="deny",
    )
    doc = PolicyDocument(id="doc1", sequences=[seq])
    report = validate_document(doc, source="doc1.yaml")
    assert any("within.seconds" in w for w in report.warnings)


# ---- set-level (composed) validation ------------------------------------------


def _empty_compiled(**overrides):
    defaults = {
        "mode": "enforce", "resolved": {}, "rules": [], "sequences": [], "tool_classes": {},
        "tool_registry": {}, "default_class": "unknown", "documents": {}, "provenance": {},
        "compliance_index": {},
    }
    defaults.update(overrides)
    return compile_ruleset(**defaults)


def test_escalate_gte_lockdown_is_a_warning():
    ruleset = _empty_compiled(resolved={"settings": {"thresholds": {
        "escalate_when_violation_rate": 0.5, "lockdown_when": 0.4,
    }}})
    report = validate_composed(ruleset)
    assert any("escalate_when_violation_rate" in w for w in report.warnings)


def test_trust_bands_not_descending_is_a_warning():
    ruleset = _empty_compiled(resolved={"settings": {"trust": {"bands": {
        "autonomous": 10, "guarded": 40, "supervised": 15, "quarantined": 0,
    }}}})
    report = validate_composed(ruleset)
    assert any("not in descending" in w for w in report.warnings)


def test_hold_class_with_empty_approved_domains_is_a_warning():
    ruleset = _empty_compiled(tool_classes={
        "external_egress": ToolClassSpec(action="hold", approved_domains=[])
    })
    report = validate_composed(ruleset)
    assert any("empty" in w and "external_egress" in w for w in report.warnings)


def test_sequence_referencing_unknown_class_is_a_warning():
    doc = PolicyDocument(id="doc1", sequences=[SequenceSpec(
        id="seq1",
        steps=[{"match": {"class": "read"}}, {"match": {"class": "ghost_class"}}],
        action="deny",
    )])
    ruleset = _empty_compiled(
        sequences=[(doc.sequences[0], "doc1.yaml")],
        tool_classes={"read": ToolClassSpec(action="allow")},
    )
    report = validate_composed(ruleset)
    assert any("ghost_class" in w for w in report.warnings)


def test_shadowed_identical_condition_rules_produce_a_warning():
    rule1 = _rule("r1", "detections.injection_risk", "gte", 0.7)
    rule1.priority = 90
    rule2 = _rule("r2", "detections.injection_risk", "gte", 0.7)
    rule2.priority = 50
    ruleset = _empty_compiled(rules=[(rule1, "a.yaml"), (rule2, "b.yaml")])
    report = validate_composed(ruleset)
    assert any("shadowed" in w or "identical condition" in w for w in report.warnings)
