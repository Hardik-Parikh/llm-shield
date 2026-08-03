"""PII vault: hide then restore (06-AI-DETECTION.md §6).

Four per-entity actions: block (deny before forwarding) / redact
(irreversible) / tokenize (restorable, session-stable) / allow. An entity
nobody configured is tokenized — naming an entity in policy is how a team
*loosens* it, never how protection starts. This inverts the usual default
on purpose: forgetting to list an entity must not mean it passes raw.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any

from llmshield.engine.detection.tier1 import PIIMatch, canonical_entity_name, placeholder_for

DEFAULT_ACTION = "tokenize"

# Credential-shaped "entities" must never *default* to tokenize: tokenize
# restores the real value on egress, and egress detection can't see a
# credential through its own vault token (it isn't secret-shaped anymore) —
# so an unconfigured secret would be silently round-tripped right back to
# the client, defeating the point of hiding it at all. A team may still
# explicitly configure one of these to `tokenize` or `allow`; only the
# *unconfigured* default changes.
CREDENTIAL_ENTITIES = {
    "aws_access_key", "aws_secret_key", "github_token", "api_key",
    "bearer_token", "openai_key", "private_key", "datadog_api_key", "slack_token",
}


def resolve_action(entity: str, pii_entities_config: dict[str, Any]) -> str:
    """Looks up the configured action for a detected entity.

    The policy YAML and the detectors are expected to share one entity
    vocabulary; if a real mismatch is ever introduced (e.g. an NER model's
    own entity names in M9), this is the single place to translate between
    them — today the lookup is a direct match.
    """
    default = "redact" if entity in CREDENTIAL_ENTITIES else DEFAULT_ACTION
    spec = pii_entities_config.get(entity)
    if spec is None:
        return default
    if isinstance(spec, dict):
        return spec.get("action", default)
    return getattr(spec, "action", default)


class PIIVault:
    """Session-scoped {token: value} store. Same value -> same token within
    a session, so the model can refer to "the customer" coherently across
    turns without ever seeing the real value."""

    def __init__(self) -> None:
        self._by_session: dict[str, dict[str, str]] = {}
        self._reverse: dict[str, dict[tuple[str, str], str]] = {}

    def tokenize(self, session_id: str, entity: str, value: str) -> str:
        reverse = self._reverse.setdefault(session_id, {})
        key = (entity, value)
        token = reverse.get(key)
        if token is None:
            token = f"[PII-{canonical_entity_name(entity)}-{secrets.token_hex(4)}]"
            reverse[key] = token
            self._by_session.setdefault(session_id, {})[token] = value
        return token

    def rehydrate(self, session_id: str, text: str) -> tuple[str, int]:
        """Swaps every known vault token in `text` back to its real value."""
        tokens = self._by_session.get(session_id)
        if not tokens:
            return text, 0
        count = 0
        for token, value in tokens.items():
            occurrences = text.count(token)
            if occurrences:
                text = text.replace(token, value)
                count += occurrences
        return text, count

    def tokens_for(self, session_id: str) -> dict[str, str]:
        return dict(self._by_session.get(session_id, {}))

    def cleanup_session(self, session_id: str) -> None:
        self._by_session.pop(session_id, None)
        self._reverse.pop(session_id, None)


class PIIVaultHub:
    """team_id -> PIIVault. No global instance; tenant isolation is structural."""

    def __init__(self) -> None:
        self._vaults: dict[str, PIIVault] = {}

    def get(self, team_id: str) -> PIIVault:
        if team_id not in self._vaults:
            self._vaults[team_id] = PIIVault()
        return self._vaults[team_id]


@dataclass
class SanitizeResult:
    text: str
    evidence: list[str] = field(default_factory=list)
    blocked_entities: set[str] = field(default_factory=set)


def blocked_entities(matches: list[PIIMatch], pii_entities_config: dict[str, Any]) -> set[str]:
    """Entities configured `action: block` present in this text — checked
    cheaply, before any vault token is minted, so a denied request never
    pollutes the vault with values nobody will use."""
    return {m.entity for m in matches if resolve_action(m.entity, pii_entities_config) == "block"}


def apply_pii_actions(
    text: str,
    matches: list[PIIMatch],
    pii_entities_config: dict[str, Any],
    *,
    team_id: str,
    session_id: str,
    vault_hub: PIIVaultHub,
    force_redact: bool = False,
) -> SanitizeResult:
    """Rewrites `text` per each match's configured action. A TRANSFORM
    verdict passes force_redact=True, which redacts every entity regardless
    of its configured action (a rule explicitly asked for sanitization, the
    stricter outcome). Rewrites are applied right-to-left so earlier
    offsets stay valid. `block`-configured entities are reported, not
    rewritten here — the caller denies the request before content matters.
    """
    vault = vault_hub.get(team_id)
    rewrites: list[tuple[int, int, str]] = []
    tokenized = 0
    redacted = 0
    blocked: set[str] = set()

    for m in matches:
        action = "redact" if force_redact else resolve_action(m.entity, pii_entities_config)
        if action == "allow":
            continue
        if action == "block":
            blocked.add(m.entity)
            continue
        if action == "redact":
            replacement = placeholder_for(m.entity)
            redacted += 1
        else:  # tokenize
            replacement = vault.tokenize(session_id, m.entity, m.value)
            tokenized += 1
        rewrites.append((m.start, m.end, replacement))

    rewrites.sort(key=lambda r: r[0], reverse=True)
    new_text = text
    for start, end, replacement in rewrites:
        new_text = new_text[:start] + replacement + new_text[end:]

    evidence: list[str] = []
    if tokenized:
        evidence.append(f"pii_tokenized:{tokenized}")
    if redacted:
        evidence.append(f"pii_redacted:{redacted}")

    return SanitizeResult(text=new_text, evidence=evidence, blocked_entities=blocked)


def rehydrate_text(
    text: str,
    *,
    team_id: str,
    session_id: str,
    vault_hub: PIIVaultHub,
    enabled: bool,
) -> tuple[str, list[str]]:
    """Egress rehydration, gated on the team's `pii_rehydrate` setting: on,
    restore real values before the reply reaches the app; off, the app keeps
    the mask and the real value never leaves the gateway."""
    vault = vault_hub.get(team_id)
    if not enabled:
        tokens = vault.tokens_for(session_id)
        kept_masked = sum(text.count(token) for token in tokens)
        return text, ([f"pii_kept_masked:{kept_masked}"] if kept_masked else [])

    new_text, count = vault.rehydrate(session_id, text)
    return new_text, ([f"pii_rehydrated:{count}"] if count else [])
