from llmshield.engine.policy.doc_access import classify_documents, evaluate_document_access
from llmshield.engine.types import VerdictAction

_DOCS_SPEC = {
    "classifications": {
        "restricted": ["hr/*", "*salary*", "legal/privileged/*"],
        "confidential": ["finance/*", "board/*"],
    },
    "access": {
        "restricted": ["hr_admin", "legal_counsel"],
        "confidential": ["finance", "exec", "hr_admin"],
    },
    "on_unknown_role": "deny",
    "action": "deny",
}


def test_classify_documents_matches_case_insensitive_glob():
    hits = classify_documents({"path": "HR/Salaries-2026"}, _DOCS_SPEC["classifications"])
    assert any(h.classification == "restricted" for h in hits)


def test_classify_documents_walks_all_argument_strings():
    hits = classify_documents({"nested": {"list": ["irrelevant", "finance/q3-report.pdf"]}}, _DOCS_SPEC["classifications"])
    assert any(h.classification == "confidential" for h in hits)


def test_no_classifications_configured_is_inert():
    result = evaluate_document_access({"path": "hr/salaries-2026"}, {}, user_role="hr_admin")
    assert result.verdict is None
    assert result.authorized is True


def test_no_hits_is_allow_with_no_evidence():
    result = evaluate_document_access({"path": "public/readme.txt"}, _DOCS_SPEC, user_role="support_agent")
    assert result.verdict is None
    assert result.evidence == []


def test_hr_admin_allowed_restricted_document():
    result = evaluate_document_access({"path": "hr/salaries-2026"}, _DOCS_SPEC, user_role="hr_admin")
    assert result.verdict is None
    assert result.authorized is True
    assert any("doc_access:allowed" in e for e in result.evidence)


def test_support_agent_denied_restricted_document():
    result = evaluate_document_access({"path": "hr/salaries-2026"}, _DOCS_SPEC, user_role="support_agent")
    assert result.verdict is not None
    assert result.verdict.action == VerdictAction.DENY
    assert result.verdict.risk == 0.8
    assert result.verdict.rule_id == "doc-access:restricted"
    assert any("doc_access:denied" in e for e in result.evidence)


def test_no_role_sent_denies_and_names_the_header():
    result = evaluate_document_access({"path": "hr/salaries-2026"}, _DOCS_SPEC, user_role="")
    assert result.verdict is not None
    assert result.verdict.action == VerdictAction.DENY
    assert any("X-LLMShield-User-Role" in e for e in result.evidence)


def test_on_unknown_role_allow_is_the_documented_rollout_loosening():
    spec = {**_DOCS_SPEC, "on_unknown_role": "allow"}
    result = evaluate_document_access({"path": "hr/salaries-2026"}, spec, user_role="")
    assert result.verdict is None
    assert result.authorized is True
    assert any("on_unknown_role:allow" in e for e in result.evidence)


def test_classification_with_no_access_list_is_readable_by_nobody():
    spec = {
        "classifications": {"restricted": ["hr/*"]},
        "access": {},  # nobody granted
        "on_unknown_role": "allow",
        "action": "deny",
    }
    result = evaluate_document_access({"path": "hr/salaries-2026"}, spec, user_role="hr_admin")
    assert result.verdict is not None
    assert result.verdict.action == VerdictAction.DENY
    assert any("no_role_is_granted_this_class" in e for e in result.evidence)


def test_action_hold_routes_to_a_reviewer_instead_of_deny():
    spec = {**_DOCS_SPEC, "action": "hold"}
    result = evaluate_document_access({"path": "hr/salaries-2026"}, spec, user_role="support_agent")
    assert result.verdict.action == VerdictAction.HOLD


def test_authorized_reads_are_audited_too():
    result = evaluate_document_access({"path": "finance/q3.pdf"}, _DOCS_SPEC, user_role="finance")
    assert result.verdict is None
    assert result.evidence  # not empty — an allow still leaves a trace
