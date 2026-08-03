"""HITL primitives (07-ENFORCEMENT-TRUST.md §4). The hold parks the actual
HTTP request on an asyncio.Event keyed by approval id — not a placeholder
response. Single-process design: a decision arriving at another instance
falls through to timeout, which is fail-safe.

No control-plane import here on purpose: `HITLCoordinator.store` is duck-typed
(create_approval/get_approval/decide_approval) so the engine stays free of a
dependency on `control/`; the proxy wires the real JSONStore in.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Protocol


def hold_fingerprint(tool_calls: list[dict]) -> str:
    """SHA-256 (first 16 hex) of canonical [[name, args], ...], excluding
    provider-minted call ids — those are random per call and would split
    every group (07 §4.4). Grouping itself is wired up in M12."""
    canonical = [[tc.get("name"), tc.get("arguments")] for tc in tool_calls]
    payload = json.dumps(canonical, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


class ApprovalStore(Protocol):
    def create_approval(
        self, team_id: str, session_id: str, tool_calls: list[dict], evidence: list[str],
        rule_id: str | None, risk: float, reason: str | None, timeout_seconds: int, fingerprint: str,
    ) -> dict: ...

    def get_approval(self, team_id: str, approval_id: str) -> dict | None: ...

    def decide_approval(
        self, team_id: str, approval_id: str, status: str,
        tool_calls: list[dict] | None = None, decided_by: str | None = None, note: str | None = None,
    ) -> dict: ...


@dataclass
class HoldOutcome:
    status: str  # approved | denied | timeout
    tool_calls: list[dict]
    edited: bool
    decided_by: str | None = None


class HITLWaiters:
    """Per-team waiter map: approval_id -> asyncio.Event."""

    def __init__(self) -> None:
        self._events: dict[str, asyncio.Event] = {}

    def event_for(self, approval_id: str) -> asyncio.Event:
        event = self._events.get(approval_id)
        if event is None:
            event = asyncio.Event()
            self._events[approval_id] = event
        return event

    def wake(self, approval_id: str) -> None:
        event = self._events.get(approval_id)
        if event is not None:
            event.set()

    def forget(self, approval_id: str) -> None:
        self._events.pop(approval_id, None)


class HITLWaiterHub:
    """team_id -> HITLWaiters. No global instance; tenant isolation is structural."""

    def __init__(self) -> None:
        self._hubs: dict[str, HITLWaiters] = {}

    def get(self, team_id: str) -> HITLWaiters:
        if team_id not in self._hubs:
            self._hubs[team_id] = HITLWaiters()
        return self._hubs[team_id]


@dataclass
class HITLCoordinator:
    store: Any  # ApprovalStore (duck-typed; see module docstring)
    waiter_hub: HITLWaiterHub
    timeout_seconds: float = 120


async def wait_for_decision(
    store: ApprovalStore, waiters: HITLWaiters, team_id: str, approval_id: str, timeout_seconds: float,
) -> HoldOutcome:
    event = waiters.event_for(approval_id)
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(event.wait(), timeout=timeout_seconds)
    waiters.forget(approval_id)

    row = store.get_approval(team_id, approval_id)
    if row is None:
        return HoldOutcome(status="timeout", tool_calls=[], edited=False)

    if row["status"] == "pending":
        row = store.decide_approval(team_id, approval_id, "timeout")

    return HoldOutcome(
        status=row["status"],
        tool_calls=row["tool_calls"],
        edited=row["edited"],
        decided_by=row.get("decided_by"),
    )
