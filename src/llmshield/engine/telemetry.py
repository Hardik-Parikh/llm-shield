"""The telemetry surface (07-ENFORCEMENT-TRUST.md §3.1, 04-API-SPEC.md §B3).

A read-only projection over the breaker and the session hub. It computes
nothing the engine does not already track — every number here is the number
enforcement actually used, so the console can never disagree with the gateway
about what happened. NO http imports.
"""

from __future__ import annotations

import time

from llmshield.engine.trust import MIN_SAMPLE, CircuitBreaker, band_for, is_violation
from llmshield.engine.types import EvaluationSession, Verdict

MAX_SESSIONS = 20
MAX_RECENT = 60


def message_from_evidence(evidence: list[str]) -> str:
    """The rule's own human-facing `message:<text>` line (03-DATA-MODEL.md §4).
    The single reader of that convention — the live feed and the proxy's
    degraded response both come through here."""
    for entry in evidence:
        if entry.startswith("message:"):
            return entry.removeprefix("message:")
    return ""


def decision_event(session: EvaluationSession, verdict: Verdict) -> dict:
    """One row of the live feed. `is_violation` is the intended action, not
    the enforced one, so monitor's feed reports what enforce would have
    blocked rather than a wall of clean allows."""
    return {
        "ts_ms": int(time.time() * 1000),
        "session_id": session.session_id,
        "stage": verdict.stage,
        "action": verdict.action.value,
        "risk": round(verdict.risk, 4),
        "rule_id": verdict.rule_id or "",
        "is_violation": is_violation(verdict),
        "message": message_from_evidence(verdict.evidence),
        "workflow_id": session.workflow_id,
        "would_have": verdict.would_have.value if verdict.would_have else "",
        "relaxed_by": verdict.relaxed_by or "",
    }


def session_snapshot(session: EvaluationSession, bands: dict[str, float] | None = None) -> dict:
    return {
        "session_id": session.session_id,
        "trust": round(session.trust_score, 2),
        "posture": band_for(session.trust_score, bands),
        "violations": session.violation_count,
        "requests": session.request_count,
        "updated_ms": int(session.updated_at.timestamp() * 1000),
    }


def telemetry_payload(
    team_id: str,
    *,
    breaker: CircuitBreaker,
    sessions: list[EvaluationSession],
    bands: dict[str, float] | None = None,
) -> dict:
    """`counts` are the team's lifetime totals; `sample` is what is currently
    inside the sliding window. They are deliberately different numbers — the
    rate is only ever computed from the window, and a team that has recovered
    should not keep reading as though it had not."""
    freshest = sorted(sessions, key=lambda s: s.updated_at, reverse=True)[:MAX_SESSIONS]
    return {
        "team_id": team_id,
        "breaker": {
            "state": breaker.state(),
            "violation_rate": round(breaker.violation_rate(), 4),
            "window_seconds": breaker.config.window_seconds,
            "sample": breaker.sample,
            "min_sample": MIN_SAMPLE,
            "escalate_at": breaker.config.escalate_at,
            "lockdown_at": breaker.config.lockdown_at,
        },
        "counts": {"total": breaker.total, "violations": breaker.violations},
        "sessions": [session_snapshot(s, bands) for s in freshest],
        "recent": breaker.feed(MAX_RECENT),
    }
