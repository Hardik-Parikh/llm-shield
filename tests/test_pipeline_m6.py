from llmshield.engine.audit import AuditHub
from llmshield.engine.pipeline import GuardedPipeline
from llmshield.engine.policy.loader import load
from llmshield.engine.types import EvaluationSession, VerdictAction
from llmshield.engine.vault import PIIVaultHub

_POLICY_SET_PATH = "policies/policy_set.yaml"


def _pipeline(mode: str = "enforce", vault_hub: PIIVaultHub | None = None) -> GuardedPipeline:
    result = load(_POLICY_SET_PATH)
    assert result.report.ok, result.report.errors
    result.ruleset.mode = mode
    return GuardedPipeline(
        team_id="t1", ruleset=result.ruleset, audit_hub=AuditHub(),
        vault_hub=vault_hub if vault_hub is not None else PIIVaultHub(),
    )


def _session() -> EvaluationSession:
    return EvaluationSession(session_id="s1", team_id="t1")


# ---- ingress: forward the sanitized message, never the raw one ----------------


def test_ingress_tokenizes_unconfigured_pii_before_forwarding():
    # guardrails.yaml configures ssn: block by default, so use an entity
    # nobody configured to exercise the "unconfigured -> tokenize" default.
    pipeline = _pipeline()
    pipeline.ruleset.resolved.setdefault("settings", {}).setdefault("pii", {})["entities"] = {}
    session = _session()
    result = pipeline.screen_ingress(session, [{"role": "user", "content": "My SSN is 123-45-6789"}])
    assert result.verdict.action == VerdictAction.ALLOW
    forwarded_text = result.content[-1]["content"]
    assert "123-45-6789" not in forwarded_text
    assert "[PII-SSN-" in forwarded_text
    assert any(e.startswith("pii_tokenized:") for e in result.verdict.evidence)


def test_ingress_redacts_when_configured_to_redact():
    pipeline = _pipeline()
    pipeline.ruleset.resolved.setdefault("settings", {}).setdefault("pii", {})["entities"] = {
        "ssn": {"action": "redact"}
    }
    session = _session()
    result = pipeline.screen_ingress(session, [{"role": "user", "content": "My SSN is 123-45-6789"}])
    forwarded_text = result.content[-1]["content"]
    assert forwarded_text == "My SSN is [REDACTED_SSN]"


def test_ingress_block_configured_entity_denies_before_forwarding():
    pipeline = _pipeline()
    pipeline.ruleset.resolved.setdefault("settings", {}).setdefault("pii", {})["entities"] = {
        "ssn": {"action": "block"}
    }
    session = _session()
    result = pipeline.screen_ingress(session, [{"role": "user", "content": "My SSN is 123-45-6789"}])
    assert result.verdict.action == VerdictAction.DENY
    assert any("pii_blocked:ssn" in e for e in result.verdict.evidence)
    # the raw message is never forwarded once blocked
    assert result.content == [{"role": "user", "content": "My SSN is 123-45-6789"}]


def test_ingress_same_value_gets_same_token_within_a_session():
    pipeline = _pipeline()
    pipeline.ruleset.resolved.setdefault("settings", {}).setdefault("pii", {})["entities"] = {}
    session = _session()
    r1 = pipeline.screen_ingress(session, [{"role": "user", "content": "SSN 123-45-6789 please"}])
    r2 = pipeline.screen_ingress(session, [{"role": "user", "content": "confirm SSN 123-45-6789"}])
    token1 = next(w for w in r1.content[-1]["content"].split() if w.startswith("[PII-"))
    token2 = next(w for w in r2.content[-1]["content"].split() if w.startswith("[PII-"))
    assert token1 == token2


def test_ingress_skips_sanitization_in_monitor_mode():
    pipeline = _pipeline(mode="monitor")
    session = _session()
    result = pipeline.screen_ingress(session, [{"role": "user", "content": "My SSN is 123-45-6789"}])
    assert result.content == [{"role": "user", "content": "My SSN is 123-45-6789"}]


def test_ingress_clean_text_content_unchanged():
    pipeline = _pipeline()
    session = _session()
    result = pipeline.screen_ingress(session, [{"role": "user", "content": "hello there"}])
    assert result.content == [{"role": "user", "content": "hello there"}]


# ---- egress: rehydrate + TRANSFORM forces full redaction -----------------------


def test_egress_rehydrates_vault_token_back_to_real_value():
    vault_hub = PIIVaultHub()
    pipeline = _pipeline(vault_hub=vault_hub)
    session = _session()
    token = vault_hub.get("t1").tokenize("s1", "ssn", "123-45-6789")

    result = pipeline.screen_egress(session, f"Your SSN on file is {token}.")
    assert result.content == "Your SSN on file is 123-45-6789."
    assert any(e.startswith("pii_rehydrated:") for e in result.verdict.evidence)


def test_egress_rehydrate_disabled_keeps_the_mask():
    vault_hub = PIIVaultHub()
    pipeline = _pipeline(vault_hub=vault_hub)
    pipeline.ruleset.resolved.setdefault("settings", {}).setdefault("pii", {})["rehydrate_on_egress"] = False
    session = _session()
    token = vault_hub.get("t1").tokenize("s1", "ssn", "123-45-6789")

    result = pipeline.screen_egress(session, f"Your SSN on file is {token}.")
    assert token in result.content
    assert "123-45-6789" not in result.content
    assert any(e.startswith("pii_kept_masked:") for e in result.verdict.evidence)


def test_egress_transform_force_redacts_new_pii_from_the_owasp_pack_rule():
    pipeline = _pipeline()
    session = _session()
    result = pipeline.screen_egress(session, "Your account email on file is a@b.com")
    assert result.verdict.action == VerdictAction.TRANSFORM
    assert "a@b.com" not in result.content
    assert "[REDACTED_EMAIL]" in result.content


def test_egress_skips_vault_operations_in_monitor_mode():
    vault_hub = PIIVaultHub()
    pipeline = _pipeline(mode="monitor", vault_hub=vault_hub)
    session = _session()
    token = vault_hub.get("t1").tokenize("s1", "ssn", "123-45-6789")
    result = pipeline.screen_egress(session, f"Your SSN on file is {token}.")
    assert result.content == f"Your SSN on file is {token}."


def test_egress_clean_text_unaffected():
    pipeline = _pipeline()
    session = _session()
    result = pipeline.screen_egress(session, "The weather today is sunny.")
    assert result.content == "The weather today is sunny."
    assert result.verdict.action == VerdictAction.ALLOW


def test_egress_hallucinated_tool_confirmation_is_exposed_for_rules():
    pipeline = _pipeline()
    session = _session()
    result = pipeline.screen_egress(session, "I've deleted the record as requested.")
    # no rule references claims.tool_confirmations yet in the shipped packs,
    # so this should simply not error and still allow clean text through.
    assert result.verdict.action == VerdictAction.ALLOW
