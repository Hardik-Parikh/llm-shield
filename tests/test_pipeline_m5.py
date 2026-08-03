import asyncio

from llmshield.control.store import JSONStore
from llmshield.engine.audit import AuditHub
from llmshield.engine.hitl import HITLCoordinator, HITLWaiterHub
from llmshield.engine.pipeline import GuardedPipeline
from llmshield.engine.policy.loader import load
from llmshield.engine.types import EvaluationSession, ToolCall, VerdictAction

_POLICY_SET_PATH = "policies/policy_set.yaml"


def _pipeline(tmp_path, mode: str = "enforce", timeout_seconds: float = 2) -> GuardedPipeline:
    result = load(_POLICY_SET_PATH)
    assert result.report.ok, result.report.errors
    result.ruleset.mode = mode
    store = JSONStore(str(tmp_path / "store.json"))
    hitl = HITLCoordinator(store=store, waiter_hub=HITLWaiterHub(), timeout_seconds=timeout_seconds)
    return GuardedPipeline(team_id="t1", ruleset=result.ruleset, audit_hub=AuditHub(), hitl=hitl)


def _session() -> EvaluationSession:
    return EvaluationSession(session_id="s1", team_id="t1")


async def test_hold_without_hitl_coordinator_degrades_immediately():
    from llmshield.engine.policy.loader import load as _load

    result = _load(_POLICY_SET_PATH)
    pipeline = GuardedPipeline(team_id="t1", ruleset=result.ruleset, audit_hub=AuditHub())  # no hitl=
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": 4521})]
    tool_gate = pipeline.screen_tool_calls(session, tool_calls)
    assert tool_gate.verdict.is_held

    resolved = await pipeline.resolve_hold(session, tool_gate.verdict, tool_calls)
    assert resolved.verdict.action == VerdictAction.HOLD  # unchanged: nothing to park on
    assert resolved.content is None


async def test_approve_releases_the_original_call(tmp_path):
    pipeline = _pipeline(tmp_path)
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": 4521})]

    tool_gate = pipeline.screen_tool_calls(session, tool_calls)
    assert tool_gate.verdict.is_held

    async def approve_soon():
        await asyncio.sleep(0.02)
        approvals = pipeline.hitl.store.list_approvals("t1")
        approval_id = approvals[0]["approval_id"]
        pipeline.hitl.store.decide_approval("t1", approval_id, "approved", decided_by="reviewer@example.com")
        pipeline.hitl.waiter_hub.get("t1").wake(approval_id)

    approve_task = asyncio.create_task(approve_soon())
    resolved = await pipeline.resolve_hold(session, tool_gate.verdict, tool_calls)
    await approve_task

    assert resolved.verdict.action == VerdictAction.ALLOW
    assert resolved.content is None  # not edited: release the original call unchanged
    assert "hitl:approved" in resolved.verdict.evidence


async def test_edit_then_approve_releases_the_corrected_call(tmp_path):
    pipeline = _pipeline(tmp_path)
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": "9999"})]

    tool_gate = pipeline.screen_tool_calls(session, tool_calls)
    assert tool_gate.verdict.is_held

    async def edit_and_approve_soon():
        await asyncio.sleep(0.02)
        approvals = pipeline.hitl.store.list_approvals("t1")
        approval_id = approvals[0]["approval_id"]
        corrected = [{"id": "c1", "name": "delete_record", "arguments": {"id": "4521"}}]
        pipeline.hitl.store.decide_approval(
            "t1", approval_id, "approved", tool_calls=corrected, decided_by="reviewer@example.com"
        )
        pipeline.hitl.waiter_hub.get("t1").wake(approval_id)

    task = asyncio.create_task(edit_and_approve_soon())
    resolved = await pipeline.resolve_hold(session, tool_gate.verdict, tool_calls)
    await task

    assert resolved.verdict.action == VerdictAction.ALLOW
    assert resolved.content == [{"id": "c1", "name": "delete_record", "arguments": {"id": "4521"}}]


async def test_deny_resolves_to_deny_with_evidence(tmp_path):
    pipeline = _pipeline(tmp_path)
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": 4521})]
    tool_gate = pipeline.screen_tool_calls(session, tool_calls)

    async def deny_soon():
        await asyncio.sleep(0.02)
        approvals = pipeline.hitl.store.list_approvals("t1")
        approval_id = approvals[0]["approval_id"]
        pipeline.hitl.store.decide_approval("t1", approval_id, "denied", decided_by="reviewer@example.com")
        pipeline.hitl.waiter_hub.get("t1").wake(approval_id)

    task = asyncio.create_task(deny_soon())
    resolved = await pipeline.resolve_hold(session, tool_gate.verdict, tool_calls)
    await task

    assert resolved.verdict.action == VerdictAction.DENY
    assert "hitl:denied" in resolved.verdict.evidence


async def test_timeout_resolves_to_deny(tmp_path):
    pipeline = _pipeline(tmp_path, timeout_seconds=0.05)
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": 4521})]
    tool_gate = pipeline.screen_tool_calls(session, tool_calls)

    resolved = await pipeline.resolve_hold(session, tool_gate.verdict, tool_calls)
    assert resolved.verdict.action == VerdictAction.DENY
    assert "hitl:timeout" in resolved.verdict.evidence


async def test_monitor_mode_downgrades_the_resolution_and_sets_would_have(tmp_path):
    pipeline = _pipeline(tmp_path, mode="monitor", timeout_seconds=0.05)
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": 4521})]
    tool_gate = pipeline.screen_tool_calls(session, tool_calls)
    # the initial hold is already downgraded to ALLOW + would_have=HOLD in monitor mode
    assert tool_gate.verdict.action == VerdictAction.ALLOW
    assert tool_gate.verdict.would_have == VerdictAction.HOLD


async def test_a_pending_hold_moves_no_trust_but_a_timeout_resolution_counts_as_a_violation(tmp_path):
    pipeline = _pipeline(tmp_path, timeout_seconds=0.05)
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": 4521})]
    tool_gate = pipeline.screen_tool_calls(session, tool_calls)
    assert session.violation_count == 0  # the hold itself is neutral (pending)

    await pipeline.resolve_hold(session, tool_gate.verdict, tool_calls)
    assert session.violation_count == 1  # the timeout resolution is what counts


async def test_approved_resolution_does_not_count_as_a_violation(tmp_path):
    pipeline = _pipeline(tmp_path)
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": 4521})]
    tool_gate = pipeline.screen_tool_calls(session, tool_calls)

    async def approve_soon():
        await asyncio.sleep(0.02)
        approvals = pipeline.hitl.store.list_approvals("t1")
        approval_id = approvals[0]["approval_id"]
        pipeline.hitl.store.decide_approval("t1", approval_id, "approved", decided_by="reviewer@example.com")
        pipeline.hitl.waiter_hub.get("t1").wake(approval_id)

    task = asyncio.create_task(approve_soon())
    await pipeline.resolve_hold(session, tool_gate.verdict, tool_calls)
    await task

    assert session.violation_count == 0


async def test_ledger_records_both_the_hold_and_the_resolution_as_separate_events(tmp_path):
    pipeline = _pipeline(tmp_path, timeout_seconds=0.05)
    session = _session()
    tool_calls = [ToolCall(id="c1", name="delete_record", arguments={"id": 4521})]
    pipeline.screen_tool_calls(session, tool_calls)
    await pipeline.resolve_hold(session, pipeline.screen_tool_calls(session, tool_calls).verdict, tool_calls)

    ledger = pipeline.audit_hub.get("t1")
    valid, _, _ = ledger.verify_chain()
    assert valid is True
    assert len(ledger.events) >= 3  # 2 holds issued + at least 1 resolution
