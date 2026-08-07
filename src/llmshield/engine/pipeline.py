"""GuardedPipeline: one instance per request. NO http/fastapi/httpx imports here.

M1 carried only pass-through stages; M2 wired Tier-1 detection in behind an
ad hoc threshold. M3 replaces that threshold with the real PolicyEngine —
enforcement now comes entirely from the compiled YAML ruleset. `_apply_mode`
and `_post` were built in M1 and are never bypassed (09-BUILD-PLAN.md §2).
M5 adds HITL: a HOLD parks the request until a human resolves it. M6 adds
the PII vault and the real streaming holdback verifier. M7 completes both
functions: `_apply_mode` now carries all three enforcement modes plus the
breaker's global coupling, and `_post` moves session trust and feeds the
breaker window.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from llmshield.engine.audit import AuditHub
from llmshield.engine.detection import bridge, tier1
from llmshield.engine.detection import egress as egress_detection
from llmshield.engine.hitl import HITLCoordinator, hold_fingerprint, wait_for_decision
from llmshield.engine.policy.compiler import CompiledRuleSet
from llmshield.engine.policy.evaluator import PolicyEngine
from llmshield.engine.telemetry import decision_event
from llmshield.engine.trust import (
    BreakerConfig,
    CircuitBreaker,
    TrustConfig,
    apply_outcome,
    band_for,
    is_pending_hold,
    is_violation,
    stricter_band,
)
from llmshield.engine.types import (
    VERDICT_ACTION_STRENGTH,
    AuditEvent,
    EvaluationSession,
    StageResult,
    ToolCall,
    Verdict,
    VerdictAction,
)
from llmshield.engine.vault import PIIVaultHub, apply_pii_actions, blocked_entities, rehydrate_text

STREAM_HOLDBACK_CHARS = 64


def _hash_payload(payload: Any) -> str:
    return hashlib.sha256(repr(payload).encode("utf-8")).hexdigest()


def _observe_only(verdict: Verdict) -> Verdict:
    """monitor: detect everything, block nothing (07 §1.1).

    Downgrades ANY non-allow verdict, records the intent on `would_have` and
    prepends a `would_have:` evidence line. `action=allow` + `would_have=deny`
    is the WARN state, and it is a first-class field rather than a string
    parsed back out of evidence because the console renders it and analytics
    counts it.
    """
    if verdict.action == VerdictAction.ALLOW:
        return verdict
    return Verdict(
        action=VerdictAction.ALLOW,
        content=verdict.content,
        risk=verdict.risk,
        evidence=[f"would_have:{verdict.action.value}", *verdict.evidence],
        rule_id=verdict.rule_id,
        stage=verdict.stage,
        latency_ms=verdict.latency_ms,
        would_have=verdict.action,
        relaxed_by=verdict.relaxed_by,
    )


def _base_context(session: EvaluationSession, mode: str, trust: TrustConfig) -> dict:
    return {
        "session": {
            "trust_score": session.trust_score,
            "posture": band_for(session.trust_score, trust.bands),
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
        vault_hub: PIIVaultHub | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.team_id = team_id
        self.ruleset = ruleset
        self.engine = PolicyEngine(ruleset)
        self.audit_hub = audit_hub
        self.hitl = hitl
        self.vault_hub = vault_hub
        self.breaker = breaker
        self.trust = TrustConfig.from_resolved(ruleset.resolved)
        if breaker is not None:
            # Thresholds live in the team's policy, which hot-reloads — so the
            # breaker is re-configured per request rather than at its birth.
            breaker.configure(BreakerConfig.from_resolved(ruleset.resolved))

    @property
    def mode(self) -> str:
        return self.ruleset.mode

    @property
    def _pii_entities_config(self) -> dict:
        return self.ruleset.resolved.get("settings", {}).get("pii", {}).get("entities", {})

    @property
    def _pii_rehydrate_enabled(self) -> bool:
        return self.ruleset.resolved.get("settings", {}).get("pii", {}).get("rehydrate_on_egress", True)

    # ---- the two invariant-carrying functions ----------------------------

    @property
    def breaker_state(self) -> str:
        return self.breaker.state() if self.breaker is not None else "closed"

    def _apply_mode(
        self,
        session: EvaluationSession,
        verdict: Verdict,
        tool: ToolCall | None = None,
    ) -> Verdict:
        """The single place a policy verdict becomes the action the team takes.

        Every stage routes through this, including ones that decide a block
        without the rule engine (pii:block, the breaker lockdown, and later
        budget and A2A structural attenuation) — that is the whole reason
        monitor mode can be trusted to block nothing.
        """
        if self.mode == "monitor":
            return _observe_only(verdict)

        state = self.breaker_state
        if verdict.action == VerdictAction.HOLD and state == "escalated":
            # Global coupling (07 §1.3): escalation tightens the whole team at
            # once, in every mode that enforces, without anyone editing policy.
            verdict.evidence = ["breaker_escalated:hold→deny", *verdict.evidence]
            verdict.action = VerdictAction.DENY

        if self.mode == "adaptive":
            verdict = self._adaptive_reposture(session, verdict, state)
        return verdict

    def _adaptive_reposture(
        self, session: EvaluationSession, verdict: Verdict, breaker_state: str
    ) -> Verdict:
        """adaptive: enforce, plus real-time re-posturing on the session's band
        (07 §1.3). quarantined denies anything flagged · supervised denies a
        HOLD (too untrusted to spend a reviewer on) · guarded is exactly
        enforce · autonomous may additionally spend tool trust, which arrives
        with the tool-trust store.

        Note what is missing: nothing here loosens a verdict. A DENY returns
        untouched — that is the first floor trust can never buy — and the
        second (a hold above `RELAX_RISK_CEILING`) belongs to the relaxation
        path in `trust.may_relax`, not here.
        """
        if verdict.action in (VerdictAction.ALLOW, VerdictAction.DENY):
            return verdict

        band = band_for(session.trust_score, self.trust.bands)
        if breaker_state == "escalated":
            band = stricter_band(band)

        denies_holds_only = band == "supervised" and verdict.action == VerdictAction.HOLD
        if band == "quarantined" or denies_holds_only:
            verdict.evidence = [
                f"adaptive_escalation:{verdict.action.value}→deny",
                f"session_band:{band} trust:{session.trust_score:.0f}",
                *verdict.evidence,
            ]
            verdict.action = VerdictAction.DENY
        return verdict

    def _post(
        self,
        session: EvaluationSession,
        verdict: Verdict,
        *,
        payload: Any = None,
        metadata: dict | None = None,
        screened: bool = True,
    ) -> Verdict:
        """The single decision tail: session trust, the breaker window, and a
        hash-chained audit event.

        Because there is exactly one tail, "every decision is recorded" is
        structurally true. A pending HOLD moves nothing (07 §4.1) — it is a
        question, and its resolution is what counts, exactly once.

        `screened=False` marks a decision that is not evidence about this
        caller or this team's failure rate: it is audited and shown in the
        feed, but moves no trust and never enters the breaker window. The
        lockdown denial is the one such decision today.
        """
        if screened:
            apply_outcome(session, verdict, self.trust)
        else:
            session.request_count += 1
            session.updated_at = datetime.now(UTC)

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

        if self.breaker is not None:
            self.breaker.record(
                violation=is_violation(verdict),
                event=decision_event(session, verdict),
                counted=screened and not is_pending_hold(verdict),
            )
        return verdict

    # ---- stages ------------------------------------------------------

    def check_lockdown(self, session: EvaluationSession, prompt: str) -> StageResult | None:
        """Deny-all for the team, checked BEFORE ingress (07 §3). Returns None
        when the request should proceed to be screened normally.

        The denial is deliberately **feed-only**: it never re-enters the
        breaker window, because a lockdown that fed itself could never clear
        and a lull would never recover. It is still written to the durable
        ledger, stamped with the workflow id and the prompt, because it is a
        real decision and every trace must show the prompt that produced it.

        In monitor mode `_apply_mode` downgrades it to a `would_have` and this
        returns None — the request goes on to be screened normally, which is
        also what makes the breaker reachable at all in monitor.
        """
        if self.breaker is None or self.breaker.state() != "lockdown":
            return None

        rate = self.breaker.violation_rate()
        window = int(self.breaker.config.window_seconds)
        verdict = Verdict(
            action=VerdictAction.DENY,
            risk=1.0,
            evidence=[
                f"breaker:lockdown violation_rate:{rate:.0%} window:{window}s",
                (
                    f"message:the team circuit breaker is in lockdown after {rate:.0%} of the "
                    f"last {self.breaker.sample} screened requests were blocked; "
                    f"traffic resumes automatically as the {window}s window clears"
                ),
            ],
            rule_id="breaker-lockdown",
            stage="ingress",
        )
        verdict = self._apply_mode(session, verdict)
        verdict = self._post(
            session, verdict, payload=prompt, metadata={"breaker": "lockdown"}, screened=False
        )
        if not verdict.is_blocked:
            return None
        return StageResult(stage="ingress", verdict=verdict, detections={}, content=None)

    def screen_ingress(self, session: EvaluationSession, messages: list[dict]) -> StageResult:
        """Forwards the SANITIZED message, never the raw one (02-ARCHITECTURE.md
        §11 / 06-AI-DETECTION.md §6): PII is tokenized/redacted per the
        policy's entities before anything reaches the upstream provider. An
        entity configured `block` denies the whole request pre-upstream,
        and never mints a vault token for content nobody will see. Both the
        sanitize step and the vault itself are skipped in monitor mode and
        on a hard deny — there's nothing to protect if nothing is forwarded
        and nothing to observe differently if enforcement is off."""
        start = time.monotonic()
        newest = messages[-1] if messages else {}
        text = newest.get("content") or ""
        if not isinstance(text, str):
            text = str(text)
        is_tool_result = newest.get("role") == "tool"

        detection = bridge.run_ingress(text, is_tool_result=is_tool_result)

        context = _base_context(session, self.mode, self.trust)
        context["message"] = {
            "content": text,
            "role": newest.get("role", ""),
            "token_count": max(1, len(text) // 4),
        }
        context["detections"] = detection.detections

        rule_verdict = self.engine.evaluate("ingress", context)

        pii_verdict = Verdict(action=VerdictAction.ALLOW, stage="ingress")
        blocked = blocked_entities(detection.matches, self._pii_entities_config)
        if blocked:
            pii_verdict = Verdict(
                action=VerdictAction.DENY,
                risk=0.9,
                evidence=[f"pii_blocked:{','.join(sorted(blocked))}"],
                stage="ingress",
            )

        winner = max([rule_verdict, pii_verdict], key=lambda v: (VERDICT_ACTION_STRENGTH[v.action], v.risk))
        verdict = Verdict(
            action=winner.action,
            risk=max(rule_verdict.risk, pii_verdict.risk),
            evidence=detection.evidence + rule_verdict.evidence + pii_verdict.evidence,
            rule_id=winner.rule_id,
            stage="ingress",
            latency_ms=(time.monotonic() - start) * 1000,
        )
        verdict = self._apply_mode(session, verdict)

        content = messages
        if self.mode != "monitor" and not verdict.is_blocked and self.vault_hub is not None:
            sanitized = apply_pii_actions(
                text, detection.matches, self._pii_entities_config,
                team_id=self.team_id, session_id=session.session_id, vault_hub=self.vault_hub,
            )
            if sanitized.evidence:
                verdict.evidence = verdict.evidence + sanitized.evidence
            if sanitized.text != text:
                content = [*messages[:-1], {**newest, "content": sanitized.text}]

        verdict = self._post(session, verdict, payload=messages, metadata={"detections": detection.detections})
        return StageResult(stage="ingress", verdict=verdict, detections=detection.detections, content=content)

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

            context = _base_context(session, self.mode, self.trust)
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
        """Tier-1 runs on the text as the model actually produced it — which
        still carries any vault tokens minted on ingress, so this only ever
        catches genuinely NEW, untokenized PII/secrets the model generated
        or echoed (06-AI-DETECTION.md §6). A TRANSFORM verdict force-redacts
        every entity found (a rule explicitly asked for sanitization, the
        stricter outcome); vault tokens are then rehydrated back to their
        real values, gated on the policy's `pii_rehydrate` setting. Both
        steps are skipped in monitor mode and on a hard deny."""
        start = time.monotonic()
        detection = bridge.run_egress(text)

        context = _base_context(session, self.mode, self.trust)
        context["response"] = {"text": text}
        context["chunk"] = {"text": text}
        context["detections"] = detection.detections
        context["claims"] = {"tool_confirmations": egress_detection.detect_tool_confirmations(text)}

        verdict = self.engine.evaluate("egress", context)
        verdict.evidence = detection.evidence + verdict.evidence
        verdict.latency_ms = (time.monotonic() - start) * 1000

        verdict = self._apply_mode(session, verdict)

        content = text
        if self.mode != "monitor" and not verdict.is_blocked and self.vault_hub is not None:
            if verdict.action == VerdictAction.TRANSFORM:
                redacted = apply_pii_actions(
                    content, detection.matches, self._pii_entities_config,
                    team_id=self.team_id, session_id=session.session_id, vault_hub=self.vault_hub,
                    force_redact=True,
                )
                content = redacted.text
                verdict.evidence = verdict.evidence + redacted.evidence

            content, rehydrate_evidence = rehydrate_text(
                content, team_id=self.team_id, session_id=session.session_id,
                vault_hub=self.vault_hub, enabled=self._pii_rehydrate_enabled,
            )
            verdict.evidence = verdict.evidence + rehydrate_evidence

        verdict = self._post(session, verdict, payload=text, metadata={"detections": detection.detections})
        return StageResult(stage="egress", verdict=verdict, detections=detection.detections, content=content)

    async def stream_egress(self, session: EvaluationSession, chunks: AsyncIterator[str]) -> AsyncIterator[str]:
        """Streaming-safe egress verifier (06-AI-DETECTION.md §7). The scan
        window is always `released_tail + buffer`, so a pattern straddling a
        chunk boundary is seen whole; the holdback (64 chars) exceeds any
        secret/PII-token shape; emission cuts on whitespace so a token is
        never split across a release. A leak is caught BEFORE any of the
        offending span is released. Monitor mode observes without cutting.
        Exactly one egress decision is recorded, like the non-streaming
        path — the engine stays transport-free and yields plain strings;
        the proxy wraps them as SSE."""
        start = time.monotonic()
        buffer = ""
        emitted = 0
        cut_reason: str | None = None
        blocking = self.mode != "monitor"

        def leak_in(scan_text: str) -> str | None:
            if tier1.detect_secrets(scan_text):
                return "a secret was detected"
            leaks = egress_detection.detect_egress_leaks(scan_text)
            if leaks.sql_dump:
                return "a database error dump was detected"
            if egress_detection.system_prompt_similarity(scan_text, "") >= 0.85:
                return "a system prompt leak was detected"
            return None

        def release(piece: str) -> str:
            if self.vault_hub is not None and self._pii_rehydrate_enabled:
                piece, _ = self.vault_hub.get(self.team_id).rehydrate(session.session_id, piece)
            return piece

        async for delta in chunks:
            buffer += delta
            if cut_reason is None:
                cut_reason = leak_in(buffer)
                if cut_reason is not None and blocking:
                    break
            safe_upto = max(0, len(buffer) - STREAM_HOLDBACK_CHARS)
            split_at = buffer.rfind(" ", emitted, safe_upto)
            if split_at >= emitted:
                yield release(buffer[emitted:split_at + 1])
                emitted = split_at + 1

        if cut_reason is None:
            cut_reason = leak_in(buffer)  # final scan of the held-back tail

        if cut_reason is not None and blocking:
            yield f"\n[LLMShield] Response withheld: {cut_reason}."
        else:
            remainder = buffer[emitted:]
            if remainder:
                yield release(remainder)

        verdict = Verdict(
            action=VerdictAction.DENY if cut_reason else VerdictAction.ALLOW,
            risk=0.9 if cut_reason else 0.0,
            evidence=[f"message:{cut_reason}"] if cut_reason else [],
            stage="egress",
            latency_ms=(time.monotonic() - start) * 1000,
        )
        verdict = self._apply_mode(session, verdict)
        self._post(session, verdict, payload=buffer, metadata={})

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
