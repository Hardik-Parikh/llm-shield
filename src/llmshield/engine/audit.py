"""Hash-chained audit ledger. NO http imports."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import datetime
from typing import Any

from llmshield.engine.types import AuditEvent

GENESIS_HASH = "0" * 64


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def canonical(event: AuditEvent) -> str:
    """Deterministic, sorted-key serialization of an event for hashing."""
    payload = asdict(event)
    payload["action"] = event.action.value
    payload["evidence"] = sorted(event.evidence)
    return json.dumps(payload, sort_keys=True, default=_json_default)


class AuditLedger:
    """Append-only, hash-chained, in-memory audit ledger. One per process (per team via a hub)."""

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []
        self._hashes: list[str] = [GENESIS_HASH]

    def append(self, event: AuditEvent) -> str:
        prev_hash = self._hashes[-1]
        digest = hashlib.sha256((prev_hash + canonical(event)).encode("utf-8")).hexdigest()
        self._events.append(event)
        self._hashes.append(digest)
        return digest

    @property
    def events(self) -> list[AuditEvent]:
        return list(self._events)

    def verify_chain(self) -> tuple[bool, str | None, int | None]:
        """Re-derive every link. Returns (valid, failing_event_id, failing_index)."""
        if len(self._hashes) != len(self._events) + 1:
            return False, None, len(self._events)

        prev_hash = GENESIS_HASH
        for i, event in enumerate(self._events):
            expected = hashlib.sha256((prev_hash + canonical(event)).encode("utf-8")).hexdigest()
            recorded = self._hashes[i + 1]
            if expected != recorded:
                return False, event.event_id, i
            prev_hash = recorded
        return True, None, None

    def tamper(self, index: int, **overrides: Any) -> None:
        """Test-only helper: mutate an event in place without recomputing its hash."""
        event = self._events[index]
        for key, value in overrides.items():
            setattr(event, key, value)


class AuditHub:
    """team_id -> AuditLedger. No global instance; tenant isolation is structural."""

    def __init__(self) -> None:
        self._ledgers: dict[str, AuditLedger] = {}

    def get(self, team_id: str) -> AuditLedger:
        if team_id not in self._ledgers:
            self._ledgers[team_id] = AuditLedger()
        return self._ledgers[team_id]
