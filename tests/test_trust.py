import time

from llmshield.engine.trust import (
    DEFAULT_BANDS,
    MIN_SAMPLE,
    BreakerConfig,
    CircuitBreaker,
    SessionHub,
    TrustConfig,
    apply_outcome,
    band_for,
    is_pending_hold,
    is_violation,
    may_relax,
    stricter_band,
)
from llmshield.engine.types import EvaluationSession, Verdict, VerdictAction


def _session(trust: float = 50.0) -> EvaluationSession:
    return EvaluationSession(session_id="s1", team_id="t1", trust_score=trust)


def _verdict(action: VerdictAction, risk: float = 0.5, **kwargs) -> Verdict:
    return Verdict(action=action, risk=risk, **kwargs)


# ---- bands --------------------------------------------------------------------


def test_bands_are_read_off_the_configured_floors():
    assert band_for(100) == "autonomous"
    assert band_for(80) == "autonomous"
    assert band_for(79.9) == "guarded"
    assert band_for(40) == "guarded"
    assert band_for(39.9) == "supervised"
    assert band_for(15) == "supervised"
    assert band_for(14.9) == "quarantined"
    assert band_for(0) == "quarantined"


def test_a_policy_can_move_a_band_floor():
    strict = {**DEFAULT_BANDS, "autonomous": 95.0}
    assert band_for(90, strict) == "guarded"
    assert band_for(90) == "autonomous"


def test_stricter_band_walks_one_step_and_stops_at_quarantined():
    assert stricter_band("autonomous") == "guarded"
    assert stricter_band("guarded") == "supervised"
    assert stricter_band("supervised") == "quarantined"
    assert stricter_band("quarantined") == "quarantined"


# ---- what moves the score (07 §2.1) -------------------------------------------


def test_a_violation_costs_trust_in_proportion_to_severity():
    config = TrustConfig()
    for risk, expected_cost in [(0.3, 5), (0.6, 15), (0.8, 30), (0.95, 50)]:
        session = _session()
        apply_outcome(session, _verdict(VerdictAction.DENY, risk=risk), config)
        assert session.trust_score == 50 - expected_cost
        assert session.violation_count == 1


def test_a_clean_allow_recovers_two_points_and_clamps_at_100():
    config = TrustConfig()
    session = _session(trust=99)
    apply_outcome(session, _verdict(VerdictAction.ALLOW), config)
    assert session.trust_score == 100
    apply_outcome(session, _verdict(VerdictAction.ALLOW), config)
    assert session.trust_score == 100
    assert session.request_count == 2


def test_a_penalty_clamps_at_zero():
    session = _session(trust=10)
    apply_outcome(session, _verdict(VerdictAction.DENY, risk=0.95), TrustConfig())
    assert session.trust_score == 0


def test_a_pending_hold_moves_nothing():
    session = _session()
    assert apply_outcome(session, _verdict(VerdictAction.HOLD), TrustConfig()) is None
    assert session.trust_score == 50
    assert session.violation_count == 0
    assert session.request_count == 1  # it is still a request that was screened


def test_a_trust_relaxed_allow_moves_nothing():
    # The team's reviewers already answered this by hand: it is not an attack,
    # but it is not evidence the caller is clean either. Counting it either way
    # would make the reputation defeat itself.
    session = _session()
    relaxed = _verdict(
        VerdictAction.ALLOW, would_have=VerdictAction.HOLD, relaxed_by="tool_trust"
    )
    assert apply_outcome(session, relaxed, TrustConfig()) is None
    assert session.trust_score == 50


def test_a_transform_is_neither_a_violation_nor_a_recovery():
    session = _session()
    assert apply_outcome(session, _verdict(VerdictAction.TRANSFORM), TrustConfig()) is None
    assert session.trust_score == 50
    assert session.violation_count == 0


def test_violations_are_counted_from_the_intended_action_not_the_enforced_one():
    # This is what makes monitor's numbers honest: a downgraded deny still
    # costs trust, or trust would *recover* after an injection.
    session = _session()
    downgraded = _verdict(VerdictAction.ALLOW, risk=0.95, would_have=VerdictAction.DENY)
    assert is_violation(downgraded)
    apply_outcome(session, downgraded, TrustConfig())
    assert session.trust_score == 0
    assert session.violation_count == 1


def test_a_relaxed_hold_is_not_pending():
    assert is_pending_hold(_verdict(VerdictAction.HOLD))
    assert not is_pending_hold(
        _verdict(VerdictAction.ALLOW, would_have=VerdictAction.HOLD, relaxed_by="tool_trust")
    )


def test_trust_config_falls_back_per_key():
    config = TrustConfig.from_resolved(
        {"settings": {"trust": {"recovery_per_clean_request": 7, "bands": {"guarded": 55}}}}
    )
    assert config.recovery == 7
    assert config.bands["guarded"] == 55
    assert config.bands["autonomous"] == 80  # untouched keys keep the shipped floor
    assert config.penalties == TrustConfig().penalties


def test_trust_config_survives_an_empty_resolved_policy():
    assert TrustConfig.from_resolved(None).recovery == 2.0
    assert TrustConfig.from_resolved({}).bands == DEFAULT_BANDS


# ---- the floors an auto-approval must clear (07 §5.2) -------------------------


def _relaxable(**kwargs):
    args = {"band": "autonomous", "breaker_state": "closed", "tool_class": "write"}
    args.update(kwargs)
    return may_relax(_verdict(VerdictAction.HOLD, risk=0.5), **args)


def test_a_hold_clearing_every_floor_may_be_relaxed():
    assert _relaxable()


def test_a_deny_is_never_relaxed():
    assert not may_relax(
        _verdict(VerdictAction.DENY, risk=0.1),
        band="autonomous", breaker_state="closed", tool_class="write",
    )


def test_a_high_risk_hold_is_never_relaxed():
    assert not may_relax(
        _verdict(VerdictAction.HOLD, risk=0.85),
        band="autonomous", breaker_state="closed", tool_class="write",
    )


def test_a_destructive_tool_is_never_relaxed_at_any_score():
    assert not _relaxable(tool_class="destructive")


def test_a_hold_with_no_attributable_tool_is_never_relaxed():
    assert not _relaxable(tool_class=None)


def test_a_distrusted_session_is_never_relaxed():
    for band in ("guarded", "supervised", "quarantined"):
        assert not _relaxable(band=band)


def test_an_escalated_breaker_suspends_relaxation():
    assert not _relaxable(breaker_state="escalated")
    assert not _relaxable(breaker_state="lockdown")


# ---- the circuit breaker (07 §3) ----------------------------------------------


def _feed(breaker: CircuitBreaker, violations: int, clean: int) -> None:
    for _ in range(violations):
        breaker.record(violation=True)
    for _ in range(clean):
        breaker.record(violation=False)


def test_below_the_minimum_sample_the_rate_is_not_evidence_of_anything():
    breaker = CircuitBreaker()
    _feed(breaker, violations=MIN_SAMPLE - 1, clean=0)
    assert breaker.violation_rate() == 1.0
    assert breaker.state() == "closed"  # a team's first denial cannot lock it out


def test_twenty_percent_escalates_and_forty_percent_locks_down():
    breaker = CircuitBreaker()
    _feed(breaker, violations=1, clean=4)  # 20% of 5
    assert breaker.state() == "escalated"

    breaker = CircuitBreaker()
    _feed(breaker, violations=2, clean=3)  # 40% of 5
    assert breaker.state() == "lockdown"


def test_thresholds_come_from_the_teams_policy():
    breaker = CircuitBreaker()
    breaker.configure(
        BreakerConfig.from_resolved(
            {"settings": {"thresholds": {"escalate_when_violation_rate": 0.5, "lockdown_when": 0.9}}}
        )
    )
    _feed(breaker, violations=1, clean=4)  # 20%: below the team's own floor
    assert breaker.state() == "closed"


def test_the_state_recovers_on_its_own_as_entries_age_out():
    breaker = CircuitBreaker(BreakerConfig(window_seconds=0.15))
    _feed(breaker, violations=2, clean=2)
    assert breaker.state() == "lockdown"
    time.sleep(0.2)
    assert breaker.state() == "closed"  # no reset call, nobody watching
    assert breaker.sample == 0


def test_a_feed_only_record_is_shown_but_never_enters_the_window():
    breaker = CircuitBreaker()
    _feed(breaker, violations=0, clean=4)
    for _ in range(20):
        breaker.record(violation=True, event={"stage": "ingress"}, counted=False)
    assert breaker.violation_rate() == 0.0
    assert breaker.sample == 4
    assert breaker.total == 4
    assert len(breaker.feed(60)) == 20


def test_the_feed_is_a_bounded_ring_most_recent_first():
    breaker = CircuitBreaker()
    for i in range(250):
        breaker.record(violation=False, event={"n": i})
    feed = breaker.feed(60)
    assert len(feed) == 60
    assert feed[0]["n"] == 249
    assert feed[-1]["n"] == 190


def test_reset_clears_the_window_the_feed_and_the_counters():
    breaker = CircuitBreaker()
    _feed(breaker, violations=3, clean=3)
    breaker.record(violation=False, event={"n": 1})
    breaker.reset()
    assert breaker.state() == "closed"
    assert (breaker.sample, breaker.total, breaker.violations) == (0, 0, 0)
    assert breaker.feed(60) == []


# ---- tenant isolation is structural ------------------------------------------


def test_session_trust_is_keyed_by_team_and_session():
    hub = SessionHub()
    a = hub.get("team-a", "s1")
    b = hub.get("team-b", "s1")
    a.trust_score = 10
    assert b.trust_score == 50
    assert hub.get("team-a", "s1") is a
    assert [s.session_id for s in hub.sessions("team-b")] == ["s1"]

    hub.clear("team-a")
    assert hub.sessions("team-a") == []
    assert hub.sessions("team-b") == [b]
