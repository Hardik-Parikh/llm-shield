import pytest
from pydantic import ValidationError

from llmshield.engine.policy.schema import (
    ConditionNode,
    PolicyDocument,
    RuleSpec,
    SequenceSpec,
    TransformSpec,
    export_json_schema,
    redos_risk,
)


def test_leaf_condition_requires_field_and_op():
    node = ConditionNode(field="detections.injection_risk", op="gte", value=0.7)
    assert node.depth() == 1


def test_condition_cannot_be_both_leaf_and_boolean():
    with pytest.raises(ValidationError):
        ConditionNode(field="a", op="eq", value=1, all=[ConditionNode(field="b", op="eq", value=2)])


def test_condition_must_be_leaf_or_boolean():
    with pytest.raises(ValidationError):
        ConditionNode()


def test_condition_all_must_be_non_empty():
    with pytest.raises(ValidationError):
        ConditionNode(all=[])


def test_exists_operator_does_not_require_value():
    node = ConditionNode(field="detections.pii_types", op="exists")
    assert node.value is None


def test_non_exists_operator_requires_value():
    with pytest.raises(ValidationError):
        ConditionNode(field="detections.pii_types", op="eq")


def test_in_operator_requires_list_value():
    with pytest.raises(ValidationError):
        ConditionNode(field="tool.name", op="in", value="not-a-list")
    ok = ConditionNode(field="tool.name", op="in", value=["a", "b"])
    assert ok.value == ["a", "b"]


def test_unknown_operator_rejected():
    with pytest.raises(ValidationError):
        ConditionNode(field="a", op="frobnicate", value=1)


def test_condition_depth_computation():
    leaf = ConditionNode(field="a", op="eq", value=1)
    nested = ConditionNode(all=[ConditionNode(any=[leaf, leaf])])
    assert nested.depth() == 3


def test_rule_requires_transform_spec_for_transform_action():
    with pytest.raises(ValidationError):
        RuleSpec(
            id="r1", stage="egress",
            when=ConditionNode(field="detections.pii_types", op="exists"),
            action="transform",
        )
    ok = RuleSpec(
        id="r1", stage="egress",
        when=ConditionNode(field="detections.pii_types", op="exists"),
        action="transform",
        transform=TransformSpec(type="redact"),
    )
    assert ok.transform.type == "redact"


def test_transform_spec_only_valid_with_transform_action():
    with pytest.raises(ValidationError):
        RuleSpec(
            id="r1", stage="egress",
            when=ConditionNode(field="detections.pii_types", op="exists"),
            action="deny",
            transform=TransformSpec(type="redact"),
        )


def test_on_timeout_only_valid_with_hold():
    with pytest.raises(ValidationError):
        RuleSpec(
            id="r1", stage="tool_gate",
            when=ConditionNode(field="tool.class", op="eq", value="destructive"),
            action="deny",
            on_timeout="deny",
        )
    ok = RuleSpec(
        id="r1", stage="tool_gate",
        when=ConditionNode(field="tool.class", op="eq", value="destructive"),
        action="hold",
        on_timeout="deny",
    )
    assert ok.on_timeout == "deny"


def test_rule_id_must_match_pattern():
    with pytest.raises(ValidationError):
        RuleSpec(
            id="Not Valid!", stage="ingress",
            when=ConditionNode(field="detections.injection_risk", op="gte", value=0.5),
            action="deny",
        )


def test_condition_depth_exceeds_max_is_rejected():
    leaf = ConditionNode(field="a", op="eq", value=1)
    node = leaf
    for _ in range(6):
        node = ConditionNode(all=[node])
    with pytest.raises(ValidationError):
        RuleSpec(id="deep-rule", stage="ingress", when=node, action="deny")


def test_sequence_requires_at_least_two_steps():
    with pytest.raises(ValidationError):
        SequenceSpec(
            id="seq1",
            steps=[{"match": {"class": "read"}}],
            action="deny",
        )
    ok = SequenceSpec(
        id="seq1",
        steps=[{"match": {"class": "read"}}, {"match": {"class": "external_egress"}}],
        action="deny",
    )
    assert len(ok.steps) == 2


def test_sequence_step_match_requires_at_least_one_field():
    with pytest.raises(ValidationError):
        SequenceSpec(
            id="seq1",
            steps=[{"match": {}}, {"match": {"class": "external_egress"}}],
            action="deny",
        )


def test_policy_document_extra_forbid_rejects_typo():
    with pytest.raises(ValidationError):
        PolicyDocument(id="doc1", nonexistent_field="oops")


def test_policy_document_id_must_match_pattern():
    with pytest.raises(ValidationError):
        PolicyDocument(id="Not Valid")


def test_unsupported_schema_version_rejected():
    with pytest.raises(ValidationError):
        PolicyDocument(id="doc1", schema_version="9.9")


def test_redos_heuristic_flags_nested_quantifiers():
    assert redos_risk(r"(a+)+") is True
    assert redos_risk(r"^[a-z]+$") is False


def test_export_json_schema_includes_extension_keys():
    schema = export_json_schema(field_registry={"ingress": {}}, operators=("eq", "ne"))
    assert schema["x-schema-version"] == "1.0"
    assert schema["x-operators"] == ["eq", "ne"]
    assert schema["x-max-condition-depth"] == 5
    assert "properties" in schema
