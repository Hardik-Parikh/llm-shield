from llmshield.engine.policy.compiler import (
    CompiledSequence,
    CompiledSequenceStep,
    compile_condition,
)
from llmshield.engine.policy.schema import ConditionNode
from llmshield.engine.policy.sequences import HistoryEntry, evaluate_sequences, matches


def _step(name=None, class_=None, tags=None, args=None) -> CompiledSequenceStep:
    return CompiledSequenceStep(
        name=name, class_=class_, tags=tags or [],
        args_predicate=compile_condition(args) if args else None,
    )


def _seq(id_, steps, action="deny", within="session", severity="critical", **kwargs) -> CompiledSequence:
    return CompiledSequence(
        id=id_, severity=severity, enabled=True, steps=steps, within=within,
        action=action, on_timeout=None, message=kwargs.get("message"),
        compliance=kwargs.get("compliance", []), risk=kwargs.get("risk", 0.95), locked=False,
    )


def _entry(name, class_, tags=None, args=None):
    return HistoryEntry(name=name, class_=class_, tags=tags or [], args=args or {})


def test_canonical_exfil_chain_matches():
    seq = _seq("exfil", [_step(class_="read", tags=["customer_data"]), _step(class_="external_egress")])
    history = [_entry("read_customer_db", "read", tags=["customer_data"])]
    current = _entry("send_email", "external_egress")
    assert matches(seq, history, current) is True


def test_last_step_must_match_current_call():
    seq = _seq("exfil", [_step(class_="read"), _step(class_="external_egress")])
    history = [_entry("read_customer_db", "read")]
    current = _entry("read_more", "read")  # not external_egress
    assert matches(seq, history, current) is False


def test_earlier_steps_may_be_gapped_but_must_be_ordered():
    seq = _seq("chain", [_step(class_="read"), _step(class_="write"), _step(class_="external_egress")])
    history = [
        _entry("unrelated_call", "unknown"),
        _entry("read_db", "read"),
        _entry("unrelated_call_2", "unknown"),
        _entry("write_db", "write"),
    ]
    current = _entry("send", "external_egress")
    assert matches(seq, history, current) is True


def test_out_of_order_history_does_not_match():
    seq = _seq("chain", [_step(class_="read"), _step(class_="write"), _step(class_="external_egress")])
    history = [_entry("write_db", "write"), _entry("read_db", "read")]  # wrong order
    current = _entry("send", "external_egress")
    assert matches(seq, history, current) is False


def test_no_prior_history_never_matches_multi_step_sequence():
    seq = _seq("chain", [_step(class_="read"), _step(class_="external_egress")])
    current = _entry("send", "external_egress")
    assert matches(seq, [], current) is False


def test_single_step_sequence_is_technically_disallowed_by_schema_but_matcher_handles_one_step():
    seq = _seq("solo", [_step(class_="destructive")])
    current = _entry("delete_record", "destructive")
    assert matches(seq, [], current) is True


def test_last_n_calls_window_limits_lookback():
    seq = _seq("chain", [_step(class_="read"), _step(class_="external_egress")], within={"last_n_calls": 2})
    history = [_entry("read_db", "read"), _entry("noise_1", "unknown"), _entry("noise_2", "unknown")]
    current = _entry("send", "external_egress")
    # last_n_calls: 2 means only the last 1 prior entry is in the window — read_db falls out of it.
    assert matches(seq, history, current) is False


def test_seconds_window_falls_back_to_whole_session_when_untimestamped():
    seq = _seq("chain", [_step(class_="read"), _step(class_="external_egress")], within={"seconds": 60})
    history = [_entry("read_db", "read")]  # seconds_ago defaults to None (untimestamped)
    current = _entry("send", "external_egress")
    assert matches(seq, history, current) is True


def test_disabled_sequence_never_matches():
    seq = _seq("chain", [_step(class_="read"), _step(class_="external_egress")])
    seq.enabled = False
    history = [_entry("read_db", "read")]
    current = _entry("send", "external_egress")
    assert matches(seq, history, current) is False


def test_args_predicate_on_a_step():
    condition = ConditionNode(field="tool.args.record_id", op="eq", value="4521")
    seq = _seq("chain", [_step(class_="destructive", args=condition)])
    matching = _entry("delete_record", "destructive", args={"record_id": "4521"})
    non_matching = _entry("delete_record", "destructive", args={"record_id": "9999"})
    assert matches(seq, [], matching) is True
    assert matches(seq, [], non_matching) is False


def test_evaluate_sequences_returns_none_when_nothing_fires():
    seq = _seq("chain", [_step(class_="read"), _step(class_="external_egress")])
    result = evaluate_sequences([seq], [], _entry("read_db", "read"))
    assert result is None


def test_evaluate_sequences_produces_readable_evidence_trail():
    seq = _seq("exfil", [_step(name="read_customer_db"), _step(name="send_email")], message="blocked")
    history = [_entry("read_customer_db", "read")]
    result = evaluate_sequences([seq], history, _entry("send_email", "external_egress"))
    assert result is not None
    assert result.rule_id == "sequence:exfil"
    assert any("sequence:exfil matched" in e and "action:deny" in e for e in result.evidence)
    assert "message:blocked" in result.evidence


def test_winner_among_fired_sequences_is_max_action_strength_then_risk():
    hold_seq = _seq("hold-seq", [_step(class_="read"), _step(class_="external_egress")], action="hold", risk=0.9)
    deny_seq = _seq("deny-seq", [_step(class_="read"), _step(class_="external_egress")], action="deny", risk=0.5)
    history = [_entry("read_db", "read")]
    result = evaluate_sequences([hold_seq, deny_seq], history, _entry("send", "external_egress"))
    assert result is not None
    assert result.rule_id == "sequence:deny-seq"
    assert result.risk == 0.9  # max across all fired, not just the winner's
