from llmshield.engine.detection.tier1 import PIIMatch
from llmshield.engine.vault import (
    PIIVault,
    PIIVaultHub,
    apply_pii_actions,
    blocked_entities,
    rehydrate_text,
    resolve_action,
)

# ---- resolve_action -----------------------------------------------------------


def test_unconfigured_entity_defaults_to_tokenize():
    assert resolve_action("ssn", {}) == "tokenize"


def test_unconfigured_credential_shaped_entity_defaults_to_redact_not_tokenize():
    # tokenize would restore the real secret on egress rehydration, and
    # egress detection can't see a credential through its own vault token —
    # silently round-tripping a leaked secret straight back to the client.
    assert resolve_action("openai_key", {}) == "redact"
    assert resolve_action("aws_access_key", {}) == "redact"
    assert resolve_action("github_token", {}) == "redact"


def test_credential_shaped_entity_honors_an_explicit_override():
    assert resolve_action("openai_key", {"openai_key": {"action": "allow"}}) == "allow"
    assert resolve_action("openai_key", {"openai_key": {"action": "tokenize"}}) == "tokenize"


def test_configured_entity_uses_its_action():
    assert resolve_action("ssn", {"ssn": {"action": "block"}}) == "block"


def test_configured_entity_as_object_with_action_attribute():
    class Spec:
        action = "redact"

    assert resolve_action("email", {"email": Spec()}) == "redact"


def test_spec_present_but_missing_action_key_defaults_to_tokenize():
    assert resolve_action("email", {"email": {}}) == "tokenize"


# ---- PIIVault --------------------------------------------------------------------


def test_tokenize_same_value_same_token_within_a_session():
    vault = PIIVault()
    t1 = vault.tokenize("s1", "ssn", "123-45-6789")
    t2 = vault.tokenize("s1", "ssn", "123-45-6789")
    assert t1 == t2


def test_tokenize_different_values_different_tokens():
    vault = PIIVault()
    t1 = vault.tokenize("s1", "ssn", "123-45-6789")
    t2 = vault.tokenize("s1", "ssn", "987-65-4320")
    assert t1 != t2


def test_tokenize_same_value_different_sessions_different_tokens():
    vault = PIIVault()
    t1 = vault.tokenize("s1", "ssn", "123-45-6789")
    t2 = vault.tokenize("s2", "ssn", "123-45-6789")
    assert t1 != t2


def test_token_shape():
    vault = PIIVault()
    token = vault.tokenize("s1", "credit_card", "4111111111111111")
    assert token.startswith("[PII-CREDIT_CARD-")
    assert token.endswith("]")


def test_rehydrate_restores_the_real_value():
    vault = PIIVault()
    token = vault.tokenize("s1", "ssn", "123-45-6789")
    text = f"Your SSN on file is {token}."
    restored, count = vault.rehydrate("s1", text)
    assert restored == "Your SSN on file is 123-45-6789."
    assert count == 1


def test_rehydrate_handles_repeated_tokens():
    vault = PIIVault()
    token = vault.tokenize("s1", "ssn", "123-45-6789")
    text = f"{token} appears twice: {token}"
    restored, count = vault.rehydrate("s1", text)
    assert restored.count("123-45-6789") == 2
    assert count == 2


def test_rehydrate_unknown_session_is_a_no_op():
    vault = PIIVault()
    text = "nothing to rehydrate here"
    restored, count = vault.rehydrate("ghost-session", text)
    assert restored == text
    assert count == 0


def test_tokens_for_returns_a_copy():
    vault = PIIVault()
    vault.tokenize("s1", "ssn", "123-45-6789")
    tokens = vault.tokens_for("s1")
    tokens["fake"] = "value"
    assert "fake" not in vault.tokens_for("s1")


def test_cleanup_session_disposes_state():
    vault = PIIVault()
    token = vault.tokenize("s1", "ssn", "123-45-6789")
    vault.cleanup_session("s1")
    assert vault.tokens_for("s1") == {}
    # a value tokenized again after cleanup gets a fresh token, not reused
    new_token = vault.tokenize("s1", "ssn", "123-45-6789")
    assert new_token != token


def test_vault_hub_isolates_teams():
    hub = PIIVaultHub()
    assert hub.get("team-a") is hub.get("team-a")
    assert hub.get("team-a") is not hub.get("team-b")


def test_vault_hub_teams_do_not_share_tokens_for_the_same_session_id():
    hub = PIIVaultHub()
    t1 = hub.get("team-a").tokenize("default", "ssn", "123-45-6789")
    t2 = hub.get("team-b").tokenize("default", "ssn", "123-45-6789")
    assert t1 != t2


# ---- blocked_entities -------------------------------------------------------------


def test_blocked_entities_reports_only_block_configured_ones():
    matches = [
        PIIMatch(entity="ssn", start=0, end=5, value="x", accepted=True),
        PIIMatch(entity="email", start=6, end=10, value="y", accepted=True),
    ]
    config = {"ssn": {"action": "block"}, "email": {"action": "tokenize"}}
    assert blocked_entities(matches, config) == {"ssn"}


def test_blocked_entities_empty_when_nothing_configured_to_block():
    matches = [PIIMatch(entity="ssn", start=0, end=5, value="x", accepted=True)]
    assert blocked_entities(matches, {}) == set()


# ---- apply_pii_actions ----------------------------------------------------------


def test_apply_pii_actions_tokenizes_unconfigured_entity():
    text = "SSN: 123-45-6789 on file"
    matches = [PIIMatch(entity="ssn", start=5, end=16, value="123-45-6789", accepted=True)]
    result = apply_pii_actions(
        text, matches, {}, team_id="t1", session_id="s1", vault_hub=PIIVaultHub(),
    )
    assert "123-45-6789" not in result.text
    assert "[PII-SSN-" in result.text
    assert "pii_tokenized:1" in result.evidence


def test_apply_pii_actions_redacts_when_configured():
    text = "SSN: 123-45-6789 on file"
    matches = [PIIMatch(entity="ssn", start=5, end=16, value="123-45-6789", accepted=True)]
    result = apply_pii_actions(
        text, matches, {"ssn": {"action": "redact"}},
        team_id="t1", session_id="s1", vault_hub=PIIVaultHub(),
    )
    assert result.text == "SSN: [REDACTED_SSN] on file"
    assert "pii_redacted:1" in result.evidence


def test_apply_pii_actions_allow_leaves_value_untouched():
    text = "SSN: 123-45-6789 on file"
    matches = [PIIMatch(entity="ssn", start=5, end=16, value="123-45-6789", accepted=True)]
    result = apply_pii_actions(
        text, matches, {"ssn": {"action": "allow"}},
        team_id="t1", session_id="s1", vault_hub=PIIVaultHub(),
    )
    assert result.text == text
    assert result.evidence == []


def test_apply_pii_actions_block_does_not_rewrite_and_reports_entity():
    text = "SSN: 123-45-6789 on file"
    matches = [PIIMatch(entity="ssn", start=5, end=16, value="123-45-6789", accepted=True)]
    result = apply_pii_actions(
        text, matches, {"ssn": {"action": "block"}},
        team_id="t1", session_id="s1", vault_hub=PIIVaultHub(),
    )
    assert result.blocked_entities == {"ssn"}
    assert "123-45-6789" in result.text  # not rewritten — caller denies before this matters


def test_apply_pii_actions_force_redact_ignores_configured_tokenize():
    text = "SSN: 123-45-6789 on file"
    matches = [PIIMatch(entity="ssn", start=5, end=16, value="123-45-6789", accepted=True)]
    result = apply_pii_actions(
        text, matches, {"ssn": {"action": "tokenize"}},
        team_id="t1", session_id="s1", vault_hub=PIIVaultHub(), force_redact=True,
    )
    assert result.text == "SSN: [REDACTED_SSN] on file"


def test_apply_pii_actions_rewrites_right_to_left_multiple_matches():
    text = "Card 4111111111111111 and SSN 123-45-6789 both on file"
    matches = [
        PIIMatch(entity="credit_card", start=5, end=21, value="4111111111111111", accepted=True),
        PIIMatch(entity="ssn", start=31, end=42, value="123-45-6789", accepted=True),
    ]
    result = apply_pii_actions(
        text, matches, {"credit_card": {"action": "redact"}, "ssn": {"action": "redact"}},
        team_id="t1", session_id="s1", vault_hub=PIIVaultHub(),
    )
    assert "[REDACTED_CREDIT_CARD]" in result.text
    assert "[REDACTED_SSN]" in result.text


def test_apply_pii_actions_same_value_reuses_token_across_calls():
    vault_hub = PIIVaultHub()
    value = "123-45-6789"
    text = f"SSN {value} mentioned twice: {value}"
    first = text.index(value)
    second = text.rindex(value)
    matches = [
        PIIMatch(entity="ssn", start=first, end=first + len(value), value=value, accepted=True),
        PIIMatch(entity="ssn", start=second, end=second + len(value), value=value, accepted=True),
    ]
    result = apply_pii_actions(text, matches, {}, team_id="t1", session_id="s1", vault_hub=vault_hub)
    tokens = [word for word in result.text.replace(":", " ").split() if word.startswith("[PII-")]
    assert len(tokens) == 2
    assert tokens[0] == tokens[1]  # both occurrences got the identical token


# ---- rehydrate_text ---------------------------------------------------------------


def test_rehydrate_text_enabled_restores_value():
    hub = PIIVaultHub()
    token = hub.get("t1").tokenize("s1", "ssn", "123-45-6789")
    text, evidence = rehydrate_text(f"SSN: {token}", team_id="t1", session_id="s1", vault_hub=hub, enabled=True)
    assert text == "SSN: 123-45-6789"
    assert "pii_rehydrated:1" in evidence


def test_rehydrate_text_disabled_keeps_mask_and_reports_kept_masked():
    hub = PIIVaultHub()
    token = hub.get("t1").tokenize("s1", "ssn", "123-45-6789")
    text, evidence = rehydrate_text(f"SSN: {token}", team_id="t1", session_id="s1", vault_hub=hub, enabled=False)
    assert text == f"SSN: {token}"
    assert "pii_kept_masked:1" in evidence


def test_rehydrate_text_no_tokens_present_no_evidence():
    hub = PIIVaultHub()
    text, evidence = rehydrate_text("nothing to see", team_id="t1", session_id="s1", vault_hub=hub, enabled=True)
    assert text == "nothing to see"
    assert evidence == []
