"""Core engine types. NO http/fastapi/httpx/starlette/requests imports in this module."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class VerdictAction(str, Enum):
    ALLOW = "allow"
    TRANSFORM = "transform"
    HOLD = "hold"
    DENY = "deny"


# deny > hold > transform > allow. Shared by anywhere multiple verdicts must
# be combined by "the strongest action wins" (evaluator combining its
# sub-evaluators, pipeline combining a batch of tool calls).
VERDICT_ACTION_STRENGTH: dict[VerdictAction, int] = {
    VerdictAction.DENY: 4,
    VerdictAction.HOLD: 3,
    VerdictAction.TRANSFORM: 2,
    VerdictAction.ALLOW: 0,
}


class MessageRole(str, Enum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict = field(default_factory=dict)


@dataclass
class Message:
    role: MessageRole
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None


@dataclass
class Verdict:
    action: VerdictAction
    content: str | dict | None = None
    risk: float = 0.0
    evidence: list[str] = field(default_factory=list)
    rule_id: str | None = None
    stage: str = ""
    latency_ms: float = 0.0
    would_have: VerdictAction | None = None
    relaxed_by: str | None = None

    def __post_init__(self) -> None:
        self.risk = max(0.0, min(1.0, self.risk))

    @property
    def is_allowed(self) -> bool:
        return self.action in (VerdictAction.ALLOW, VerdictAction.TRANSFORM)

    @property
    def intended_action(self) -> VerdictAction:
        return self.would_have or self.action

    @property
    def is_warning(self) -> bool:
        return self.would_have is not None and self.would_have != self.action

    @property
    def is_blocked(self) -> bool:
        return self.action == VerdictAction.DENY

    @property
    def is_held(self) -> bool:
        return self.action == VerdictAction.HOLD


@dataclass
class EvaluationSession:
    session_id: str
    team_id: str
    trust_score: float = 50.0
    violation_count: int = 0
    request_count: int = 0
    workflow_id: str = ""
    user_role: str = ""
    user_id: str = ""
    tool_calls_this_session: list[ToolCall] = field(default_factory=list)
    tags: set[str] = field(default_factory=set)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    # Touched on every decision; telemetry orders sessions by it so the console
    # shows the ones actually moving, not the ones that happen to exist.
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        self.trust_score = max(0.0, min(100.0, self.trust_score))


@dataclass
class StageResult:
    stage: str
    verdict: Verdict
    detections: dict = field(default_factory=dict)
    content: Any = None


@dataclass
class AuditEvent:
    session_id: str
    team_id: str
    stage: str
    action: VerdictAction
    risk: float
    rule_id: str | None
    payload_hash: str
    evidence: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    workflow_id: str = ""
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    # Deliberately UTC-naive per 03-DATA-MODEL.md §3.1 (the console appends "Z" on read).
    timestamp: datetime = field(default_factory=lambda: datetime.utcnow())  # noqa: DTZ003


def severity_from_risk(risk: float) -> str:
    if risk >= 0.9:
        return "critical"
    if risk >= 0.75:
        return "high"
    if risk >= 0.5:
        return "medium"
    return "low"


SEVERITY_TO_RISK = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 0.95}


@dataclass
class PolicyConfig:
    """Engine-wide flattened view the resolved policy maps onto (grows through M3)."""

    mode: str = "enforce"
    pipelines_enabled: dict[str, bool] = field(
        default_factory=lambda: {
            "ingress": True,
            "tool_gate": True,
            "egress": True,
            "a2a": True,
        }
    )
    pii_entities: dict[str, str] = field(default_factory=dict)
    rehydrate_on_egress: bool = True
    injection_tiers: dict[str, bool] = field(default_factory=dict)
    tool_classes: dict[str, dict] = field(default_factory=dict)
    sequence_rules: list[Any] = field(default_factory=list)
    trust_bands: dict[str, float] = field(
        default_factory=lambda: {"autonomous": 80, "guarded": 40, "supervised": 15}
    )
    escalate_violation_rate: float = 0.20
    lockdown_violation_rate: float = 0.40
    block_threshold: float = 0.78
    rules: list[Any] = field(default_factory=list)
    sequences: list[Any] = field(default_factory=list)
    tool_registry: dict[str, str] = field(default_factory=dict)
    compliance_index: dict[str, list[str]] = field(default_factory=dict)
    provenance: dict[str, str] = field(default_factory=dict)
