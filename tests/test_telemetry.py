from llmshield.engine.telemetry import (
    MAX_RECENT,
    MAX_SESSIONS,
    decision_event,
    message_from_evidence,
    session_snapshot,
    telemetry_payload,
)
from llmshield.engine.trust import CircuitBreaker, SessionHub
from llmshield.engine.types import EvaluationSession, Verdict, VerdictAction


def _session(session_id: str = "s1", trust: float = 50.0) -> EvaluationSession:
    return EvaluationSession(session_id=session_id, team_id="t1", trust_score=trust)


def test_message_from_evidence_reads_the_rules_own_line():
    assert message_from_evidence(["rule:x action:deny", "message:nope"]) == "nope"
    assert message_from_evidence(["rule:x action:deny"]) == ""


def test_a_decision_event_reports_the_intended_action_as_the_violation():
    session = _session()
    session.workflow_id = "wf-abc"
    verdict = Verdict(
        action=VerdictAction.ALLOW,
        risk=0.95,
        evidence=["would_have:deny", "message:injection"],
        rule_id="owasp-llm01",
        stage="ingress",
        would_have=VerdictAction.DENY,
    )
    event = decision_event(session, verdict)
    assert event["action"] == "allow"
    assert event["would_have"] == "deny"
    assert event["is_violation"] is True  # monitor's feed shows what enforce would block
    assert event["message"] == "injection"
    assert event["workflow_id"] == "wf-abc"
    assert event["rule_id"] == "owasp-llm01"


def test_a_session_snapshot_reports_the_posture_the_engine_would_use():
    snapshot = session_snapshot(_session(trust=12))
    assert snapshot["posture"] == "quarantined"
    assert snapshot["trust"] == 12
    assert snapshot["updated_ms"] > 0


def test_the_payload_carries_the_thresholds_actually_in_force():
    breaker = CircuitBreaker()
    for _ in range(4):
        breaker.record(violation=True, event={"n": 1})
    payload = telemetry_payload("t1", breaker=breaker, sessions=[_session()])

    assert payload["team_id"] == "t1"
    assert payload["breaker"]["state"] == "lockdown"
    assert payload["breaker"]["violation_rate"] == 1.0
    assert payload["breaker"]["escalate_at"] == 0.20
    assert payload["breaker"]["lockdown_at"] == 0.40
    assert payload["breaker"]["window_seconds"] == 120.0
    assert payload["breaker"]["sample"] == 4
    assert payload["counts"] == {"total": 4, "violations": 4}
    assert len(payload["recent"]) == 4


def test_counts_are_lifetime_totals_while_sample_is_only_the_window():
    breaker = CircuitBreaker()
    breaker.config.window_seconds = 0  # everything ages out immediately
    for _ in range(6):
        breaker.record(violation=True)
    payload = telemetry_payload("t1", breaker=breaker, sessions=[])
    assert payload["counts"]["total"] == 6
    assert payload["breaker"]["sample"] == 0
    assert payload["breaker"]["violation_rate"] == 0.0
    assert payload["breaker"]["state"] == "closed"  # a recovered team reads recovered


def test_sessions_are_the_freshest_first_and_bounded():
    hub = SessionHub()
    for i in range(MAX_SESSIONS + 5):
        hub.get("t1", f"s{i}")
    payload = telemetry_payload("t1", breaker=CircuitBreaker(), sessions=hub.sessions("t1"))
    assert len(payload["sessions"]) == MAX_SESSIONS
    assert payload["sessions"][0]["session_id"] == f"s{MAX_SESSIONS + 4}"


def test_the_recent_feed_is_bounded():
    breaker = CircuitBreaker()
    for i in range(MAX_RECENT + 20):
        breaker.record(violation=False, event={"n": i})
    payload = telemetry_payload("t1", breaker=breaker, sessions=[])
    assert len(payload["recent"]) == MAX_RECENT


def test_the_payload_uses_the_teams_own_band_floors():
    payload = telemetry_payload(
        "t1", breaker=CircuitBreaker(), sessions=[_session(trust=85)], bands={"autonomous": 95}
    )
    assert payload["sessions"][0]["posture"] == "guarded"
