from llmshield.engine.audit import GENESIS_HASH, AuditLedger
from llmshield.engine.types import AuditEvent, VerdictAction


def _make_event(session_id: str = "s1", stage: str = "ingress") -> AuditEvent:
    return AuditEvent(
        session_id=session_id,
        team_id="team-1",
        stage=stage,
        action=VerdictAction.ALLOW,
        risk=0.0,
        rule_id=None,
        payload_hash="abc123",
        evidence=["flag:B", "flag:A"],
        metadata={"mode": "enforce"},
        workflow_id="wf-1",
    )


def test_empty_chain_verifies():
    ledger = AuditLedger()
    valid, failing_id, failing_index = ledger.verify_chain()
    assert valid is True
    assert failing_id is None
    assert failing_index is None


def test_chain_verifies_after_appends():
    ledger = AuditLedger()
    for i in range(5):
        ledger.append(_make_event(session_id=f"s{i}"))
    valid, failing_id, failing_index = ledger.verify_chain()
    assert valid is True
    assert failing_id is None
    assert failing_index is None


def test_tamper_breaks_chain_at_right_index():
    ledger = AuditLedger()
    for i in range(5):
        ledger.append(_make_event(session_id=f"s{i}"))

    tampered_event = ledger.events[2]
    ledger.tamper(2, risk=0.99)

    valid, failing_id, failing_index = ledger.verify_chain()
    assert valid is False
    assert failing_index == 2
    assert failing_id == tampered_event.event_id


def test_length_mismatch_is_itself_a_failure():
    ledger = AuditLedger()
    ledger.append(_make_event())
    # Simulate a corrupted hash list (e.g. a hash appended without its event).
    ledger._hashes.append("deadbeef")

    valid, _, failing_index = ledger.verify_chain()
    assert valid is False
    assert failing_index == len(ledger.events)


def test_hashes_are_parallel_not_on_event():
    ledger = AuditLedger()
    event = _make_event()
    ledger.append(event)
    assert not hasattr(event, "hash")
    assert ledger._hashes[0] == GENESIS_HASH


def test_canonical_form_sorts_evidence():
    from llmshield.engine.audit import canonical

    e1 = _make_event()
    e1.evidence = ["flag:Z", "flag:A"]
    e2 = _make_event()
    e2.evidence = ["flag:A", "flag:Z"]
    e2.event_id = e1.event_id
    e2.timestamp = e1.timestamp
    assert canonical(e1) == canonical(e2)
