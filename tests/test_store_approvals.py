from llmshield.control.store import JSONStore


def _store(tmp_path):
    return JSONStore(str(tmp_path / "store.json"))


def test_create_approval_defaults(tmp_path):
    store = _store(tmp_path)
    row = store.create_approval(
        team_id="t1", session_id="s1",
        tool_calls=[{"id": "c1", "name": "delete_record", "arguments": {"id": 4521}}],
        evidence=["tool:delete_record class:destructive class-action:hold"],
        rule_id="class:destructive", risk=0.9, reason="destructive class",
        timeout_seconds=120, fingerprint="abc123",
    )
    assert row["approval_id"].startswith("apr-")
    assert row["status"] == "pending"
    assert row["edited"] is False
    assert row["original_tool_calls"] is None
    assert row["group_count"] == 1
    assert row["decided_at"] is None


def test_get_approval_round_trips(tmp_path):
    store = _store(tmp_path)
    row = store.create_approval(
        team_id="t1", session_id="s1", tool_calls=[{"id": "c1", "name": "x", "arguments": {}}],
        evidence=[], rule_id=None, risk=0.5, reason=None, timeout_seconds=120,
    )
    fetched = store.get_approval("t1", row["approval_id"])
    assert fetched == row


def test_get_unknown_approval_returns_none(tmp_path):
    store = _store(tmp_path)
    assert store.get_approval("t1", "apr-doesnotexist") is None


def test_list_approvals_defaults_to_pending(tmp_path):
    store = _store(tmp_path)
    row1 = store.create_approval(
        team_id="t1", session_id="s1", tool_calls=[{"id": "c1", "name": "a", "arguments": {}}],
        evidence=[], rule_id=None, risk=0.5, reason=None, timeout_seconds=120,
    )
    row2 = store.create_approval(
        team_id="t1", session_id="s1", tool_calls=[{"id": "c2", "name": "b", "arguments": {}}],
        evidence=[], rule_id=None, risk=0.5, reason=None, timeout_seconds=120,
    )
    store.decide_approval("t1", row2["approval_id"], "denied")

    pending = store.list_approvals("t1")
    assert [r["approval_id"] for r in pending] == [row1["approval_id"]]

    resolved = store.list_approvals("t1", status="resolved")
    assert [r["approval_id"] for r in resolved] == [row2["approval_id"]]

    everything = store.list_approvals("t1", status="all")
    assert len(everything) == 2

    exact = store.list_approvals("t1", status="denied")
    assert [r["approval_id"] for r in exact] == [row2["approval_id"]]


def test_decide_approval_approve(tmp_path):
    store = _store(tmp_path)
    row = store.create_approval(
        team_id="t1", session_id="s1", tool_calls=[{"id": "c1", "name": "send_email", "arguments": {}}],
        evidence=[], rule_id=None, risk=0.5, reason=None, timeout_seconds=120,
    )
    decided = store.decide_approval("t1", row["approval_id"], "approved", decided_by="reviewer@example.com")
    assert decided["status"] == "approved"
    assert decided["decided_by"] == "reviewer@example.com"
    assert decided["decided_at"] is not None
    assert decided["edited"] is False
    assert decided["original_tool_calls"] is None


def test_decide_approval_with_edit_preserves_original(tmp_path):
    store = _store(tmp_path)
    original_calls = [{"id": "c1", "name": "delete_record", "arguments": {"id": "9999"}}]
    row = store.create_approval(
        team_id="t1", session_id="s1", tool_calls=original_calls,
        evidence=[], rule_id=None, risk=0.9, reason=None, timeout_seconds=120,
    )
    edited_calls = [{"id": "c1", "name": "delete_record", "arguments": {"id": "4521"}}]
    decided = store.decide_approval(
        "t1", row["approval_id"], "approved", tool_calls=edited_calls, decided_by="reviewer@example.com",
    )
    assert decided["edited"] is True
    assert decided["original_tool_calls"] == original_calls
    assert decided["tool_calls"] == edited_calls


def test_decide_approval_is_idempotent(tmp_path):
    store = _store(tmp_path)
    row = store.create_approval(
        team_id="t1", session_id="s1", tool_calls=[{"id": "c1", "name": "x", "arguments": {}}],
        evidence=[], rule_id=None, risk=0.5, reason=None, timeout_seconds=120,
    )
    first = store.decide_approval("t1", row["approval_id"], "approved", decided_by="alice")
    second = store.decide_approval("t1", row["approval_id"], "denied", decided_by="bob")
    assert second == first
    assert second["status"] == "approved"
    assert second["decided_by"] == "alice"


def test_decide_unknown_approval_raises(tmp_path):
    store = _store(tmp_path)
    try:
        store.decide_approval("t1", "apr-ghost", "approved")
        raised = False
    except KeyError:
        raised = True
    assert raised


def test_approvals_round_trip_across_store_instances(tmp_path):
    path = str(tmp_path / "store.json")
    store1 = JSONStore(path)
    row = store1.create_approval(
        team_id="t1", session_id="s1", tool_calls=[{"id": "c1", "name": "x", "arguments": {}}],
        evidence=["e1"], rule_id="class:destructive", risk=0.9, reason="r", timeout_seconds=120,
        fingerprint="fp1",
    )
    store2 = JSONStore(path)
    fetched = store2.get_approval("t1", row["approval_id"])
    assert fetched == row


def test_delete_team_cascades_approvals(tmp_path):
    store = _store(tmp_path)
    team, _ = store.register_team(name="Doomed", provider="mock", upstream_base_url="http://mock.local")
    store.create_approval(
        team_id=team.team_id, session_id="s1", tool_calls=[{"id": "c1", "name": "x", "arguments": {}}],
        evidence=[], rule_id=None, risk=0.5, reason=None, timeout_seconds=120,
    )
    store.delete_team(team.team_id)
    assert store.list_approvals(team.team_id, status="all") == []
