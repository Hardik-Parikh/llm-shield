import asyncio

from llmshield.engine.hitl import HITLWaiterHub, HITLWaiters, hold_fingerprint, wait_for_decision


class FakeApprovalStore:
    """Minimal in-memory stand-in satisfying the ApprovalStore protocol."""

    def __init__(self) -> None:
        self.rows: dict[str, dict] = {}
        self._next = 0

    def create_approval(self, team_id, session_id, tool_calls, evidence, rule_id, risk, reason,
                         timeout_seconds, fingerprint=""):
        self._next += 1
        approval_id = f"apr-{self._next}"
        row = {
            "team_id": team_id, "approval_id": approval_id, "session_id": session_id,
            "status": "pending", "tool_calls": tool_calls, "original_tool_calls": None,
            "edited": False, "evidence": evidence, "rule_id": rule_id, "risk": risk,
            "reason": reason, "fingerprint": fingerprint, "decided_by": None,
        }
        self.rows[approval_id] = row
        return dict(row)

    def get_approval(self, team_id, approval_id):
        row = self.rows.get(approval_id)
        return dict(row) if row else None

    def decide_approval(self, team_id, approval_id, status, tool_calls=None, decided_by=None, note=None):
        row = self.rows[approval_id]
        if row["status"] != "pending":
            return dict(row)
        if tool_calls is not None and tool_calls != row["tool_calls"]:
            row["original_tool_calls"] = row["tool_calls"]
            row["edited"] = True
            row["tool_calls"] = tool_calls
        row["status"] = status
        row["decided_by"] = decided_by
        return dict(row)


# ---- fingerprint --------------------------------------------------------------


def test_fingerprint_is_stable_for_identical_calls():
    calls = [{"id": "call_abc", "name": "delete_record", "arguments": {"id": 4521}}]
    calls_different_provider_id = [{"id": "call_xyz", "name": "delete_record", "arguments": {"id": 4521}}]
    assert hold_fingerprint(calls) == hold_fingerprint(calls_different_provider_id)


def test_fingerprint_differs_for_different_arguments():
    a = [{"id": "call_1", "name": "delete_record", "arguments": {"id": 4521}}]
    b = [{"id": "call_2", "name": "delete_record", "arguments": {"id": 9999}}]
    assert hold_fingerprint(a) != hold_fingerprint(b)


def test_fingerprint_is_16_hex_chars():
    fp = hold_fingerprint([{"id": "c1", "name": "x", "arguments": {}}])
    assert len(fp) == 16
    int(fp, 16)  # raises if not hex


# ---- waiters --------------------------------------------------------------------


def test_waiter_hub_isolates_teams():
    hub = HITLWaiterHub()
    assert hub.get("team-a") is hub.get("team-a")
    assert hub.get("team-a") is not hub.get("team-b")


def test_wake_before_wait_still_wakes():
    waiters = HITLWaiters()
    waiters.wake("apr-1")  # no waiter registered yet — harmless no-op
    event = waiters.event_for("apr-1")
    assert not event.is_set()


def test_forget_removes_the_event():
    waiters = HITLWaiters()
    waiters.event_for("apr-1")
    waiters.forget("apr-1")
    fresh = waiters.event_for("apr-1")
    assert not fresh.is_set()


# ---- wait_for_decision ------------------------------------------------------------


async def test_wait_for_decision_resolves_on_approve():
    store = FakeApprovalStore()
    waiters = HITLWaiters()
    row = store.create_approval(
        "t1", "s1", [{"id": "c1", "name": "x", "arguments": {}}], [], None, 0.5, None, 5,
    )
    approval_id = row["approval_id"]

    async def decide_soon():
        await asyncio.sleep(0.02)
        store.decide_approval("t1", approval_id, "approved", decided_by="alice")
        waiters.wake(approval_id)

    task = asyncio.create_task(decide_soon())
    outcome = await wait_for_decision(store, waiters, "t1", approval_id, timeout_seconds=2)
    await task

    assert outcome.status == "approved"
    assert outcome.decided_by == "alice"
    assert outcome.edited is False


async def test_wait_for_decision_times_out_and_marks_timeout():
    store = FakeApprovalStore()
    waiters = HITLWaiters()
    row = store.create_approval(
        "t1", "s1", [{"id": "c1", "name": "x", "arguments": {}}], [], None, 0.5, None, 5,
    )
    outcome = await wait_for_decision(store, waiters, "t1", row["approval_id"], timeout_seconds=0.05)
    assert outcome.status == "timeout"
    assert store.get_approval("t1", row["approval_id"])["status"] == "timeout"


async def test_wait_for_decision_reflects_an_edit():
    store = FakeApprovalStore()
    waiters = HITLWaiters()
    row = store.create_approval(
        "t1", "s1", [{"id": "c1", "name": "delete_record", "arguments": {"id": "9999"}}],
        [], None, 0.9, None, 5,
    )
    approval_id = row["approval_id"]
    edited_calls = [{"id": "c1", "name": "delete_record", "arguments": {"id": "4521"}}]

    async def decide_soon():
        await asyncio.sleep(0.02)
        store.decide_approval("t1", approval_id, "approved", tool_calls=edited_calls, decided_by="alice")
        waiters.wake(approval_id)

    task = asyncio.create_task(decide_soon())
    outcome = await wait_for_decision(store, waiters, "t1", approval_id, timeout_seconds=2)
    await task

    assert outcome.status == "approved"
    assert outcome.edited is True
    assert outcome.tool_calls == edited_calls


async def test_two_waiters_are_independent():
    store = FakeApprovalStore()
    waiters = HITLWaiters()
    row1 = store.create_approval("t1", "s1", [{"id": "c1", "name": "a", "arguments": {}}], [], None, 0.5, None, 5)
    row2 = store.create_approval("t1", "s1", [{"id": "c2", "name": "b", "arguments": {}}], [], None, 0.5, None, 5)

    store.decide_approval("t1", row1["approval_id"], "denied")
    waiters.wake(row1["approval_id"])

    outcome1 = await wait_for_decision(store, waiters, "t1", row1["approval_id"], timeout_seconds=2)
    outcome2 = await wait_for_decision(store, waiters, "t1", row2["approval_id"], timeout_seconds=0.05)

    assert outcome1.status == "denied"
    assert outcome2.status == "timeout"
