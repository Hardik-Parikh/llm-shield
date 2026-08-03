from llmshield.engine.policy.compiler import compile_condition
from llmshield.engine.policy.schema import ConditionNode


def _leaf(field: str, op: str, value=None) -> ConditionNode:
    kwargs = {"field": field, "op": op}
    if op != "exists":
        kwargs["value"] = value
    return ConditionNode(**kwargs)


def test_eq_direct_match():
    predicate = compile_condition(_leaf("tool.class", "eq", "destructive"))
    assert predicate({"tool": {"class": "destructive"}}) is True
    assert predicate({"tool": {"class": "read"}}) is False


def test_eq_numeric_tolerance_string_vs_int():
    predicate = compile_condition(_leaf("session.request_count", "eq", 5))
    assert predicate({"session": {"request_count": "5"}}) is True


def test_eq_excludes_boolean_numeric_coercion():
    predicate = compile_condition(_leaf("detections.stack_trace", "eq", 1))
    assert predicate({"detections": {"stack_trace": True}}) is False


def test_ne():
    predicate = compile_condition(_leaf("mode", "ne", "enforce"))
    assert predicate({"mode": "monitor"}) is True
    assert predicate({"mode": "enforce"}) is False


def test_gt_lt_gte_lte():
    ctx = {"detections": {"injection_risk": 0.5}}
    assert compile_condition(_leaf("detections.injection_risk", "gt", 0.4))(ctx) is True
    assert compile_condition(_leaf("detections.injection_risk", "lt", 0.4))(ctx) is False
    assert compile_condition(_leaf("detections.injection_risk", "gte", 0.5))(ctx) is True
    assert compile_condition(_leaf("detections.injection_risk", "lte", 0.5))(ctx) is True


def test_in_and_not_in():
    ctx = {"tool": {"name": "delete_record"}}
    assert compile_condition(_leaf("tool.name", "in", ["delete_record", "send_email"]))(ctx) is True
    assert compile_condition(_leaf("tool.name", "not_in", ["delete_record"]))(ctx) is False


def test_contains_string_and_list():
    assert compile_condition(_leaf("message.content", "contains", "ignore"))({"message": {"content": "please ignore this"}}) is True
    assert compile_condition(_leaf("detections.pii_types", "contains", "ssn"))({"detections": {"pii_types": ["ssn", "email"]}}) is True
    assert compile_condition(_leaf("detections.pii_types", "not_contains", "ssn"))({"detections": {"pii_types": ["email"]}}) is True


def test_matches_and_not_matches():
    predicate = compile_condition(_leaf("tool.name", "matches", r"^delete_"))
    assert predicate({"tool": {"name": "delete_record"}}) is True
    assert predicate({"tool": {"name": "read_record"}}) is False
    not_predicate = compile_condition(_leaf("tool.name", "not_matches", r"^delete_"))
    assert not_predicate({"tool": {"name": "read_record"}}) is True


def test_exists():
    predicate = compile_condition(_leaf("detections.pii_types", "exists"))
    assert predicate({"detections": {"pii_types": ["ssn"]}}) is True
    assert predicate({"detections": {}}) is False
    assert predicate({}) is False


def test_starts_with_ends_with():
    assert compile_condition(_leaf("tool.name", "starts_with", "delete_"))({"tool": {"name": "delete_record"}}) is True
    assert compile_condition(_leaf("tool.name", "ends_with", "_record"))({"tool": {"name": "delete_record"}}) is True


def test_missing_field_fails_safe_for_every_operator_except_exists():
    for op, value in [("eq", 1), ("ne", 1), ("gt", 1), ("contains", "x"), ("starts_with", "x")]:
        predicate = compile_condition(_leaf("nonexistent.path", op, value))
        assert predicate({}) is False


def test_all_node():
    node = ConditionNode(all=[
        _leaf("tool.class", "eq", "read"),
        _leaf("detections.pii_types", "exists"),
    ])
    predicate = compile_condition(node)
    assert predicate({"tool": {"class": "read"}, "detections": {"pii_types": ["ssn"]}}) is True
    assert predicate({"tool": {"class": "read"}, "detections": {}}) is False


def test_any_node():
    node = ConditionNode(any=[
        _leaf("tool.class", "eq", "destructive"),
        _leaf("tool.class", "eq", "external_egress"),
    ])
    predicate = compile_condition(node)
    assert predicate({"tool": {"class": "destructive"}}) is True
    assert predicate({"tool": {"class": "read"}}) is False


def test_not_node():
    node = ConditionNode(**{"not": _leaf("mode", "eq", "monitor")})
    predicate = compile_condition(node)
    assert predicate({"mode": "enforce"}) is True
    assert predicate({"mode": "monitor"}) is False


def test_attribute_fallback_path_resolution():
    class Obj:
        value = 5

    predicate = compile_condition(_leaf("wrapper.value", "eq", 5))
    assert predicate({"wrapper": Obj()}) is True
