from llmshield.engine.policy import fields


def test_common_fields_present_in_every_stage():
    for stage in ("ingress", "tool_gate", "egress", "a2a"):
        registry = fields.registry_for_stage(stage)
        assert "session.trust_score" in registry
        assert "mode" in registry


def test_stage_specific_fields_are_scoped():
    assert "detections.injection_risk" in fields.registry_for_stage("ingress")
    assert "tool.name" in fields.registry_for_stage("tool_gate")
    assert "tool.name" not in fields.registry_for_stage("egress")


def test_dynamic_tool_args_prefix_only_registered_for_tool_gate():
    assert fields.is_registered("tool_gate", "tool.args.record_id") is True
    assert fields.is_registered("egress", "tool.args.record_id") is False
    assert fields.is_registered("tool_gate", "tool.args.") is False


def test_unknown_field_is_not_registered():
    assert fields.is_registered("ingress", "nonexistent.field") is False


def test_operator_legality_by_type():
    assert fields.operator_legal_for("ingress", "detections.injection_risk", "gte") is True
    assert fields.operator_legal_for("ingress", "detections.injection_risk", "contains") is False
    assert fields.operator_legal_for("ingress", "message.content", "matches") is True
    assert fields.operator_legal_for("egress", "detections.stack_trace", "eq") is True
    assert fields.operator_legal_for("egress", "detections.stack_trace", "gt") is False
    assert fields.operator_legal_for("tool_gate", "tool.tags", "contains") is True
    assert fields.operator_legal_for("tool_gate", "tool.tags", "gt") is False


def test_dynamic_field_allows_all_operators():
    assert fields.operator_legal_for("tool_gate", "tool.args.record_id", "eq") is True
    assert fields.operator_legal_for("tool_gate", "tool.args.record_id", "matches") is True


def test_operator_illegal_for_unknown_field_returns_false():
    assert fields.operator_legal_for("ingress", "nonexistent.field", "eq") is False


def test_full_registry_covers_all_four_stages():
    registry = fields.full_registry()
    assert set(registry.keys()) == {"ingress", "tool_gate", "egress", "a2a"}
