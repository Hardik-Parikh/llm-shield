from llmshield.engine.policy.compiler import compile_ruleset
from llmshield.engine.policy.evaluator import PolicyEngine
from llmshield.engine.policy.schema import ConditionNode, RuleSpec
from llmshield.engine.types import VerdictAction


def _ruleset(rules, mode="enforce"):
    return compile_ruleset(
        mode=mode, resolved={}, rules=[(r, "test.yaml") for r in rules], sequences=[],
        tool_classes={}, tool_registry={}, default_class="unknown", documents={},
        provenance={}, compliance_index={},
    )


def _rule(id_, field, op, value, action="deny", stage="ingress", **kwargs):
    kwargs_ = {"value": value} if op != "exists" else {}
    return RuleSpec(id=id_, stage=stage, when=ConditionNode(field=field, op=op, **kwargs_), action=action, **kwargs)


def test_no_matching_rule_allows():
    engine = PolicyEngine(_ruleset([]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.1}})
    assert verdict.action == VerdictAction.ALLOW
    assert verdict.risk == 0.0


def test_single_matching_rule_denies():
    rule = _rule("r1", "detections.injection_risk", "gte", 0.7, severity="critical")
    engine = PolicyEngine(_ruleset([rule]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.9}})
    assert verdict.action == VerdictAction.DENY
    assert verdict.rule_id == "r1"
    assert verdict.risk == 0.95  # severity-derived, no explicit override


def test_deny_overrides_hold_regardless_of_priority():
    hold_rule = _rule("hold-rule", "detections.injection_risk", "gte", 0.5, action="hold", priority=100)
    deny_rule = _rule("deny-rule", "detections.injection_risk", "gte", 0.5, action="deny", priority=1)
    engine = PolicyEngine(_ruleset([hold_rule, deny_rule]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.9}})
    assert verdict.action == VerdictAction.DENY
    assert verdict.rule_id == "deny-rule"


def test_ties_broken_by_priority():
    low = _rule("low-priority", "detections.injection_risk", "gte", 0.5, priority=10)
    high = _rule("high-priority", "detections.injection_risk", "gte", 0.5, priority=90)
    engine = PolicyEngine(_ruleset([low, high]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.8}})
    assert verdict.rule_id == "high-priority"


def test_risk_is_max_across_all_matched_rules_not_just_winner():
    low_severity_matches_too = _rule(
        "low-sev", "detections.injection_risk", "gte", 0.1, severity="low", action="audit", priority=10,
    )
    winner = _rule("winner", "detections.injection_risk", "gte", 0.7, severity="medium", action="deny", priority=90)
    engine = PolicyEngine(_ruleset([low_severity_matches_too, winner]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.9}})
    assert verdict.action == VerdictAction.DENY
    assert verdict.risk == 0.5  # winner's severity risk, still >= the audit rule's 0.25


def test_audit_action_renders_as_allow_with_audit_evidence():
    rule = _rule("audit-rule", "detections.injection_risk", "gte", 0.1, action="audit")
    engine = PolicyEngine(_ruleset([rule]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.5}})
    assert verdict.action == VerdictAction.ALLOW
    assert any(e == "audit:audit-rule" for e in verdict.evidence)


def test_winner_message_becomes_message_evidence_line():
    rule = _rule("r1", "detections.injection_risk", "gte", 0.5, message="blocked for a reason")
    engine = PolicyEngine(_ruleset([rule]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.9}})
    assert "message:blocked for a reason" in verdict.evidence


def test_disabled_rule_never_matches():
    rule = _rule("r1", "detections.injection_risk", "gte", 0.5, enabled=False)
    engine = PolicyEngine(_ruleset([rule]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.9}})
    assert verdict.action == VerdictAction.ALLOW


def test_evaluate_does_not_apply_mode_gating_itself():
    # `_apply_mode` in pipeline.py owns mode gating (02-ARCHITECTURE.md §11.3) —
    # a bare evaluate() call under monitor mode still returns the raw verdict.
    rule = _rule("r1", "detections.injection_risk", "gte", 0.5)
    engine = PolicyEngine(_ruleset([rule], mode="monitor"))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.9}})
    assert verdict.action == VerdictAction.DENY
    assert verdict.would_have is None


def test_compliance_and_findings_appear_in_evidence():
    rule = _rule("r1", "detections.injection_risk", "gte", 0.5, compliance=["OWASP:LLM01"], findings=["PROMPT_INJECTION"])
    engine = PolicyEngine(_ruleset([rule]))
    verdict = engine.evaluate("ingress", {"detections": {"injection_risk": 0.9}})
    line = next(e for e in verdict.evidence if e.startswith("rule:r1"))
    assert "compliance:OWASP:LLM01" in line
    assert "findings:PROMPT_INJECTION" in line
