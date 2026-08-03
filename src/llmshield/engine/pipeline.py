"""GuardedPipeline: one instance per request. NO http/fastapi/httpx imports here.

M1 carried only pass-through stages; M2 wired Tier-1 detection in behind an
ad hoc threshold. M3 replaces that threshold with the real PolicyEngine —
enforcement now comes entirely from the compiled YAML ruleset. `_apply_mode`
and `_post` were built in M1 and are never bypassed (09-BUILD-PLAN.md §2).
M5 adds HITL: a HOLD parks the request until a human resolves it.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import AsyncIterator
from typing import Any

from llmshield.engine.audit import AuditHub
from llmshield.engine.detection import bridge
from llmshield.engine.hitl import HITLCoordinator, hold_fingerprint, wait_for_decision
from llmshield.engine.policy.compiler import CompiledRuleSet
from llmshield.engine.policy.evaluator import PolicyEngine
from llmshield.engine.types import (
    VERDICT_ACTION_STRENGTH,
    AuditEvent,
    EvaluationSession,
    StageResult,
    ToolCall,
    Verdict,
    VerdictAction,
)


def _hash_payload(payload: Any) -> str:
    return hashlib.sha256(repr(payload).encode("utf-8")).hexdigest()


def _posture(trust_score: float) -> str:
    """Placeholder banding until the full trust engine lands in M7."""
    if trust_score >= 80:
        return "autonomous"
    if trust_score >= 40:
        return "guarded"
    if trust_score >= 15:
        return "supervised"
    return "quarantined"


def _base_context(session: EvaluationSession, mode: str) -> dict:
    return {
        "session": {
            "trust_score": session.trust_score,
            "posture": _posture(session.trust_score),
            "tags": sorted(session.tags),
            "violation_count": session.violation_count,
            "request_count": session.request_count,
            "user_role": session.user_role,
            "user_id": session.user_id,
        },
        "team": {"id": session.team_id},
        "mode": mode,
    }


class GuardedPipeline:
    def __init__(
        self,
        team_id: str,
        ruleset: CompiledRuleSet,
        audit_hub: AuditHub,
        hitl: HITLCoordinator | None = None,
    ) -> None:
        self.team_id = team_id
        self.ruleset = ruleset
        self.engine = PolicyEngine(ruleset)
        self.audit_hub = audit_hub
        self.hitl = hitl

    @property
    def mode(self) -> str:
        return self.ruleset.mode

    # ---- the two invariant-carrying functions ----------------------------

    def _apply_mode(
        self,
        session: EvaluationSession,
        verdict: Verdict,
        tool: ToolCall | None = None,
    ) -> Verdict:
        """The single place a policy verdict becomes the action the team takes.

        Every stage routes through this, including ones that decide a block
        without the rule engine (pii:block, budget, breaker, A2A structural) —
        those land in later milestones but must still funnel through here.
        """
        if self.mode == "monitor" and verdict.action != VerdictAction.ALLOW:
            return Verdict(
                action=VerdictAction.ALLOW,
                content=verdict.content,
                risk=verdict.risk,
                evidence=list(verdict.evidence),
                rule_id=verdict.rule_id,
                stage=verdict.stage,
                latency_ms=verdict.latency_ms,
                would_have=verdict.action,
                relaxed_by=verdict.relaxed_by,
            )
        return verdict

    def _post(
        self,
        session: EvaluationSession,
        verdict: Verdict,
        *,
        payload: Any = None,
        metadata: dict | None = None,
    ) -> Verdict:
        """The single decision tail: session bookkeeping + hash-chained audit event.

        Because there is exactly one tail, "every decision is recorded" is
        structurally true. A pending HOLD moves nothing (07 §4.1) — the
        resolution is what counts, and that lands with HITL in M5.
        """
        session.request_count += 1
        if not verdict.is_held and verdict.intended_action != VerdictAction.ALLOW:
            session.violation_count += 1

        event_metadata: dict = {"mode": self.mode, **(metadata or {})}
        if verdict.would_have is not None:
            event_metadata["would_have"] = verdict.would_have.value
        if verdict.relaxed_by is not None:
            event_metadata["relaxed_by"] = verdict.relaxed_by

        event = AuditEvent(
            session_id=session.session_id,
            team_id=self.team_id,
            stage=verdict.stage,
            action=verdict.action,
            risk=verdict.risk,
            rule_id=verdict.rule_id,
            payload_hash=_hash_payload(payload) if payload is not None else "",
            evidence=list(verdict.evidence),
            metadata=event_metadata,
            workflow_id=session.workflow_id,
        )
        self.audit_hub.get(self.team_id).append(event)
        return verdict

    # ---- stages ------------------------------------------------------

    def screen_ingress(self, session: EvaluationSession, messages: list[dict]) -> StageResult:
        start = time.monotonic()
        newest = messages[-1] if messages else {}
        text = newest.get("content") or ""
        if not isinstance(text, str):
            text = str(text)
        is_tool_result = newest.get("role") == "tool"

        detection = bridge.run_ingress(text, is_tool_result=is_tool_result)

        context = _base_context(session, self.mode)
        context["message"] = {
            "content": text,
            "role": newest.get("role", ""),
            "token_count": max(1, len(text) // 4),
        }
        context["detections"] = detection.detections

        verdict = self.engine.evaluate("ingress", context)
        verdict.evidence = detection.evidence + verdict.evidence
        verdict.latency_ms = (time.monotonic() - start) * 1000

        verdict = self._apply_mode(session, verdict)
        verdict = self._post(session, verdict, payload=messages, metadata={"detections": detection.detections})
        return StageResult(stage="ingress", verdict=verdict, detections=detection.detections, content=messages)

    def screen_tool_calls(self, session: EvaluationSession, tool_calls: list[ToolCall]) -> StageResult:
        """Strictest verdict across the batch wins (07-ENFORCEMENT-TRUST.md §9).
        Every attempted call is appended to history regardless of the verdict
        it received, so a later request's sequence matching stays correct
        even for a call that was denied this time."""
        start = time.monotonic()
        history_entries = [{"name": tc.name, "arguments": tc.arguments} for tc in session.tool_calls_this_session]

        per_call: list[Verdict] = []
        for tc in tool_calls:
            args_text = json.dumps(tc.arguments, sort_keys=True, default=str)
            detection = bridge.run_ingress(args_text)

            context = _base_context(session, self.mode)
            context["tool"] = {"name": tc.name, "arguments": tc.arguments}
            context["history_entries"] = history_entries
            context["detections"] = detection.detections

            call_verdict = self.engine.evaluate("tool_gate", context)
            call_verdict.evidence = detection.evidence + call_verdict.evidence
            per_call.append(call_verdict)

        session.tool_calls_this_session.extend(tool_calls)

        winner = max(per_call, key=lambda v: (VERDICT_ACTION_STRENGTH[v.action], v.risk))
        verdict = Verdict(
            action=winner.action,
            risk=max(v.risk for v in per_call),
            evidence=list(winner.evidence),
            rule_id=winner.rule_id,
            stage="tool_gate",
            latency_ms=(time.monotonic() - start) * 1000,
        )

        verdict = self._apply_mode(session, verdict)
        verdict = self._post(session, verdict, payload=[tc.name for tc in tool_calls])
        return StageResult(stage="tool_gate", verdict=verdict, detections={}, content=tool_calls)

    def screen_egress(self, session: EvaluationSession, text: str) -> StageResult:
        start = time.monotonic()
        detection = bridge.run_egress(text)

        context = _base_context(session, self.mode)
        context["response"] = {"text": text}
        context["chunk"] = {"text": text}
        context["detections"] = detection.detections

        verdict = self.engine.evaluate("egress", context)
        verdict.evidence = detection.evidence + verdict.evidence
        verdict.latency_ms = (time.monotonic() - start) * 1000

        verdict = self._apply_mode(session, verdict)
        verdict = self._post(session, verdict, payload=text, metadata={"detections": detection.detections})
        return StageResult(stage="egress", verdict=verdict, detections=detection.detections, content=text)

    async def stream_egress(self, session: EvaluationSession, text: str) -> AsyncIterator[str]:
        """M1-M3: single pass-through chunk. The holdback verifier arrives in M6."""
        result = self.screen_egress(session, text)
        yield result.content

    def record_hold_resolution(
        self,
        session: EvaluationSession,
        verdict: Verdict,
        status: str,
        tool_calls: list[dict],
        edited: bool,
        decided_by: str | None,
        approval_id: str,
    ) -> Verdict:
        """The reviewer's answer, recorded as its own decision
        (07-ENFORCEMENT-TRUST.md §4.1): a HOLD is pending and moves nothing —
        this resolution is what counts, exactly once, whichever way it goes."""
        if status == "approved":
            resolution = Verdict(
                action=VerdictAction.ALLOW,
                content=tool_calls if edited else None,
                risk=verdict.risk,
                evidence=[*verdict.evidence, "hitl:approved"],
                rule_id=verdict.rule_id,
                stage="tool_gate",
            )
        else:  # denied or timeout
            resolution = Verdict(
                action=VerdictAction.DENY,
                risk=verdict.risk,
                evidence=[*verdict.evidence, f"hitl:{status}"],
                rule_id=verdict.rule_id,
                stage="tool_gate",
            )

        resolution = self._apply_mode(session, resolution)
        resolution = self._post(
            session,
            resolution,
            payload=tool_calls,
            metadata={"approval_id": approval_id, "decided_by": decided_by, "status": status},
        )
        return resolution

    async def resolve_hold(
        self, session: EvaluationSession, verdict: Verdict, tool_calls: list[ToolCall]
    ) -> StageResult:
        """PARKS the actual request on an asyncio.Event until a human decides
        or the per-team timeout fires (07 §4.2) — not a placeholder response.
        A pipeline with no HITLCoordinator degrades immediately (e.g. a bare
        pipeline in a unit test), matching pre-M5 behaviour."""
        if self.hitl is None:
            return StageResult(stage="tool_gate", verdict=verdict, detections={}, content=None)

        calls_payload = [{"id": tc.id, "name": tc.name, "arguments": tc.arguments} for tc in tool_calls]
        fingerprint = hold_fingerprint(calls_payload)
        row = self.hitl.store.create_approval(
            team_id=self.team_id,
            session_id=session.session_id,
            tool_calls=calls_payload,
            evidence=list(verdict.evidence),
            rule_id=verdict.rule_id,
            risk=verdict.risk,
            reason=verdict.evidence[0] if verdict.evidence else None,
            timeout_seconds=self.hitl.timeout_seconds,
            fingerprint=fingerprint,
        )
        approval_id = row["approval_id"]
        waiters = self.hitl.waiter_hub.get(self.team_id)
        outcome = await wait_for_decision(
            self.hitl.store, waiters, self.team_id, approval_id, self.hitl.timeout_seconds
        )

        resolution = self.record_hold_resolution(
            session, verdict, outcome.status, outcome.tool_calls, outcome.edited, outcome.decided_by, approval_id,
        )
        return StageResult(
            stage="tool_gate", verdict=resolution, detections={"approval_id": approval_id}, content=resolution.content
        )
