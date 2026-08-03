from llmshield.engine.policy.merge import merge_documents
from llmshield.engine.policy.schema import ConditionNode, PolicyDocument, RuleSpec


def _rule(id_: str, stage: str = "ingress", action: str = "deny", **kwargs) -> RuleSpec:
    return RuleSpec(
        id=id_, stage=stage,
        when=ConditionNode(field="detections.injection_risk", op="gte", value=0.5),
        action=action, **kwargs,
    )


def test_non_baseline_docs_merge_settings_later_wins():
    pack = PolicyDocument(id="pack1", kind="pack", settings={"mode": "monitor"})
    policy = PolicyDocument(id="policy1", kind="policy", settings={"mode": "enforce"})
    result = merge_documents([(pack, "pack.yaml"), (policy, "policy.yaml")])
    assert result.resolved["settings"]["mode"] == "enforce"
    assert result.provenance["settings.mode"] == "policy.yaml"


def test_baseline_fills_gap_when_merged_set_omits_a_leaf():
    baseline = PolicyDocument(id="baseline", kind="baseline", settings={"mode": "enforce"})
    result = merge_documents([(baseline, "baseline.yaml")])
    assert result.resolved["settings"]["mode"] == "enforce"
    assert result.provenance["settings.mode"] == "baseline.yaml"
    assert result.errors == []


def test_baseline_enforced_when_team_value_is_weaker():
    team = PolicyDocument(id="team", kind="policy", settings={"mode": "monitor"})
    baseline = PolicyDocument(id="baseline", kind="baseline", settings={"mode": "enforce"})
    result = merge_documents([(team, "team.yaml"), (baseline, "baseline.yaml")])
    assert result.resolved["settings"]["mode"] == "enforce"
    assert any("weaker than baseline" in e for e in result.errors)


def test_team_value_stands_when_stricter_than_baseline():
    team = PolicyDocument(id="team", kind="policy", settings={
        "pii": {"entities": {"ssn": {"action": "block"}}}
    })
    baseline = PolicyDocument(id="baseline", kind="baseline", settings={
        "pii": {"entities": {"ssn": {"action": "tokenize"}}}
    })
    result = merge_documents([(team, "team.yaml"), (baseline, "baseline.yaml")])
    assert result.resolved["settings"]["pii"]["entities"]["ssn"]["action"] == "block"
    assert result.errors == []


def test_no_comparator_leaf_team_value_stands_even_under_baseline():
    # approved_domains has no strictness comparator (05-POLICY-ENGINE.md §5.1) —
    # the team's own list must not be discarded by a baseline default.
    team = PolicyDocument(id="team", kind="policy", tools={
        "classes": {"external_egress": {"action": "hold", "approved_domains": ["partner.io"]}}
    })
    baseline = PolicyDocument(id="baseline", kind="baseline", tools={
        "classes": {"external_egress": {"action": "hold", "approved_domains": ["example.com"]}}
    })
    result = merge_documents([(team, "team.yaml"), (baseline, "baseline.yaml")])
    assert result.resolved["tools"]["classes"]["external_egress"]["approved_domains"] == ["partner.io"]


def test_tool_class_action_baseline_floor_enforced():
    team = PolicyDocument(id="team", kind="policy", tools={
        "classes": {"destructive": {"action": "allow"}}
    })
    baseline = PolicyDocument(id="baseline", kind="baseline", tools={
        "classes": {"destructive": {"action": "hold"}}
    })
    result = merge_documents([(team, "team.yaml"), (baseline, "baseline.yaml")])
    assert result.resolved["tools"]["classes"]["destructive"]["action"] == "hold"
    assert any("weaker than baseline" in e for e in result.errors)


def test_rules_accumulate_and_later_non_baseline_overrides_earlier():
    doc1 = PolicyDocument(id="doc1", kind="pack", rules=[_rule("shared-id", action="hold")])
    doc2 = PolicyDocument(id="doc2", kind="policy", rules=[_rule("shared-id", action="deny")])
    result = merge_documents([(doc1, "doc1.yaml"), (doc2, "doc2.yaml")])
    assert len(result.rules) == 1
    assert result.rules[0][0].action == "deny"
    assert result.provenance["rule:shared-id"] == "doc2.yaml"


def test_baseline_rules_are_locked_conflict_is_an_error():
    baseline = PolicyDocument(id="baseline", kind="baseline", rules=[_rule("reserved-id")])
    team = PolicyDocument(id="team", kind="policy", rules=[_rule("reserved-id", action="allow")])
    result = merge_documents([(team, "team.yaml"), (baseline, "baseline.yaml")])
    assert len(result.rules) == 1
    assert result.rules[0][1] == "baseline.yaml"
    assert any("reserved" in e for e in result.errors)


def test_explicitly_locked_rule_cannot_be_overridden_by_a_later_non_baseline_doc():
    doc1 = PolicyDocument(id="doc1", kind="pack", rules=[_rule("locked-id", locked=True)])
    doc2 = PolicyDocument(id="doc2", kind="policy", rules=[_rule("locked-id", action="allow")])
    result = merge_documents([(doc1, "doc1.yaml"), (doc2, "doc2.yaml")])
    assert len(result.rules) == 1
    assert result.rules[0][1] == "doc1.yaml"
    assert any("locked rule" in e for e in result.errors)


def test_compliance_index_built_from_merged_rules():
    rule = _rule("tagged-rule", stage="ingress")
    rule.compliance.append("OWASP:LLM01")
    doc = PolicyDocument(id="doc1", kind="policy", rules=[rule])
    result = merge_documents([(doc, "doc1.yaml")])
    assert result.compliance_index["OWASP:LLM01"] == ["tagged-rule"]


def test_incomparable_rank_value_is_reported_as_a_warning():
    from llmshield.engine.policy.merge import _at_least_as_strict

    result = _at_least_as_strict("rank", {"allow": 0, "hold": 1, "deny": 2}, "unknown-value", "hold")
    assert result is None
