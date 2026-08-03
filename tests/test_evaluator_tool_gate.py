from llmshield.engine.policy.compiler import CompiledToolRegistryEntry, compile_ruleset
from llmshield.engine.policy.evaluator import PolicyEngine, classify_tool, extract_target_domain
from llmshield.engine.policy.schema import ToolClassSpec
from llmshield.engine.types import VerdictAction


def _ruleset(**overrides):
    defaults = {
        "mode": "enforce", "resolved": {}, "rules": [], "sequences": [], "tool_classes": {},
        "tool_registry": {}, "default_class": "unknown", "documents": {}, "provenance": {},
        "compliance_index": {},
    }
    defaults.update(overrides)
    return compile_ruleset(**defaults)


# ---- classification ----------------------------------------------------------


def test_classify_tool_registry_entry_wins():
    registry = {"my_tool": CompiledToolRegistryEntry(class_="read", tags=["customer_data"])}
    class_, tags = classify_tool(registry, "unknown", "my_tool")
    assert class_ == "read"
    assert tags == ["customer_data"]


def test_classify_tool_heuristic_fallback():
    assert classify_tool({}, "unknown", "delete_record")[0] == "destructive"
    assert classify_tool({}, "unknown", "send_email")[0] == "external_egress"
    assert classify_tool({}, "unknown", "update_profile")[0] == "write"
    assert classify_tool({}, "unknown", "get_customer")[0] == "read"


def test_classify_tool_falls_back_to_default_class():
    assert classify_tool({}, "unknown", "frobnicate")[0] == "unknown"


def test_extract_target_domain_from_url():
    assert extract_target_domain({"url": "https://api.partner.io/v1/send"}) == "api.partner.io"


def test_extract_target_domain_from_email():
    assert extract_target_domain({"to": "customer@example.com"}) == "example.com"


def test_extract_target_domain_walks_nested_args():
    assert extract_target_domain({"payload": {"recipients": ["a@b.com"]}}) == "b.com"


def test_extract_target_domain_empty_when_none_found():
    assert extract_target_domain({"note": "no domain here"}) == ""


# ---- class gate ----------------------------------------------------------------


def test_unknown_class_with_no_policy_fails_closed_deny():
    ruleset = _ruleset()  # no tool_classes at all
    engine = PolicyEngine(ruleset)
    verdict = engine.evaluate("tool_gate", {"tool": {"name": "frobnicate", "arguments": {}}})
    assert verdict.action == VerdictAction.DENY
    assert verdict.rule_id == "class:unknown"
    assert any("has no policy" in e for e in verdict.evidence)


def test_registered_class_action_is_honored():
    ruleset = _ruleset(
        tool_registry={"read_customer_db": CompiledToolRegistryEntry(class_="read", tags=["customer_data"])},
        tool_classes={"read": ToolClassSpec(action="allow")},
    )
    engine = PolicyEngine(ruleset)
    verdict = engine.evaluate("tool_gate", {"tool": {"name": "read_customer_db", "arguments": {}}})
    assert verdict.action == VerdictAction.ALLOW
    assert verdict.risk == 0.3


def test_destructive_class_holds():
    ruleset = _ruleset(
        tool_registry={"delete_record": CompiledToolRegistryEntry(class_="destructive")},
        tool_classes={"destructive": ToolClassSpec(action="hold")},
    )
    engine = PolicyEngine(ruleset)
    verdict = engine.evaluate("tool_gate", {"tool": {"name": "delete_record", "arguments": {"id": 4521}}})
    assert verdict.action == VerdictAction.HOLD
    assert verdict.risk == 0.9


def test_approved_domain_allows_at_half_risk():
    ruleset = _ruleset(
        tool_registry={"send_email": CompiledToolRegistryEntry(class_="external_egress")},
        tool_classes={"external_egress": ToolClassSpec(action="hold", approved_domains=["example.com"])},
    )
    engine = PolicyEngine(ruleset)
    verdict = engine.evaluate(
        "tool_gate", {"tool": {"name": "send_email", "arguments": {"to": "a@example.com"}}}
    )
    assert verdict.action == VerdictAction.ALLOW
    assert verdict.risk == 0.35  # half of external_egress's 0.7
    assert any("is on the approved list" in e for e in verdict.evidence)


def test_unapproved_domain_falls_through_to_class_action():
    ruleset = _ruleset(
        tool_registry={"send_email": CompiledToolRegistryEntry(class_="external_egress")},
        tool_classes={"external_egress": ToolClassSpec(action="hold", approved_domains=["example.com"])},
    )
    engine = PolicyEngine(ruleset)
    verdict = engine.evaluate(
        "tool_gate", {"tool": {"name": "send_email", "arguments": {"to": "a@evil.net"}}}
    )
    assert verdict.action == VerdictAction.HOLD
    assert verdict.risk == 0.7
    assert any("is NOT on the approved list" in e for e in verdict.evidence)


def test_class_gate_evidence_names_the_tool():
    ruleset = _ruleset(
        tool_registry={"read_customer_db": CompiledToolRegistryEntry(class_="read")},
        tool_classes={"read": ToolClassSpec(action="allow")},
    )
    engine = PolicyEngine(ruleset)
    verdict = engine.evaluate("tool_gate", {"tool": {"name": "read_customer_db", "arguments": {}}})
    assert any(e.startswith("tool:read_customer_db class:read class-action:allow") for e in verdict.evidence)


# ---- document access enrichment feeds tool_gate rules -------------------------


def test_document_access_denial_wins_even_if_class_gate_allows():
    ruleset = _ruleset(
        tool_registry={"read_docs": CompiledToolRegistryEntry(class_="read")},
        tool_classes={"read": ToolClassSpec(action="allow")},
        documents={
            "classifications": {"restricted": ["hr/*"]},
            "access": {"restricted": ["hr_admin"]},
            "on_unknown_role": "deny",
            "action": "deny",
        },
    )
    engine = PolicyEngine(ruleset)
    verdict = engine.evaluate(
        "tool_gate",
        {"tool": {"name": "read_docs", "arguments": {"path": "hr/salaries.csv"}},
         "session": {"user_role": "support_agent"}},
    )
    assert verdict.action == VerdictAction.DENY
    assert verdict.rule_id == "doc-access:restricted"


# ---- sequences feed into the same combination point ---------------------------


def test_sequence_denial_across_two_calls():
    ruleset = _ruleset(
        tool_registry={
            "read_customer_db": CompiledToolRegistryEntry(class_="read", tags=["customer_data"]),
            "send_email": CompiledToolRegistryEntry(class_="external_egress"),
        },
        tool_classes={"read": ToolClassSpec(action="allow"), "external_egress": ToolClassSpec(action="hold")},
    )
    from llmshield.engine.policy.compiler import CompiledSequence, CompiledSequenceStep
    seq = CompiledSequence(
        id="exfil", severity="critical", enabled=True,
        steps=[
            CompiledSequenceStep(name=None, class_="read", tags=["customer_data"], args_predicate=None),
            CompiledSequenceStep(name=None, class_="external_egress", tags=[], args_predicate=None),
        ],
        within="session", action="deny", on_timeout=None, message=None, compliance=[], risk=0.95, locked=False,
    )
    ruleset.sequences.append(seq)
    engine = PolicyEngine(ruleset)

    history_entries = [{"name": "read_customer_db", "arguments": {}}]
    verdict = engine.evaluate(
        "tool_gate",
        {"tool": {"name": "send_email", "arguments": {}}, "history_entries": history_entries},
    )
    assert verdict.action == VerdictAction.DENY
    assert verdict.rule_id == "sequence:exfil"
