from llmshield.engine.audit import AuditHub
from llmshield.engine.pipeline import GuardedPipeline
from llmshield.engine.policy.loader import load
from llmshield.engine.types import EvaluationSession
from llmshield.engine.vault import PIIVaultHub

_POLICY_SET_PATH = "policies/policy_set.yaml"


def _pipeline(mode: str = "enforce", vault_hub: PIIVaultHub | None = None) -> GuardedPipeline:
    result = load(_POLICY_SET_PATH)
    assert result.report.ok, result.report.errors
    result.ruleset.mode = mode
    return GuardedPipeline(
        team_id="t1", ruleset=result.ruleset, audit_hub=AuditHub(),
        vault_hub=vault_hub if vault_hub is not None else PIIVaultHub(),
    )


def _session() -> EvaluationSession:
    return EvaluationSession(session_id="s1", team_id="t1")


async def _chunks(pieces):
    for piece in pieces:
        yield piece


async def _collect(pipeline, session, pieces) -> str:
    released = []
    async for piece in pipeline.stream_egress(session, _chunks(pieces)):
        released.append(piece)
    return "".join(released)


# ---- normal streaming -------------------------------------------------------------


async def test_clean_text_reconstructs_exactly_regardless_of_chunk_boundaries():
    pipeline = _pipeline()
    session = _session()
    text = (
        "The quick brown fox jumps over the lazy dog and keeps running for quite "
        "a long while to comfortably exceed the holdback buffer size in this test."
    )
    pieces = [text[i:i + 5] for i in range(0, len(text), 5)]
    full = await _collect(pipeline, session, pieces)
    assert full == text


async def test_emission_never_splits_a_word_mid_stream():
    pipeline = _pipeline()
    session = _session()
    text = " ".join(f"word{i}" for i in range(30))
    pieces = [text[i:i + 3] for i in range(0, len(text), 3)]
    released = []
    async for piece in pipeline.stream_egress(session, _chunks(pieces)):
        released.append(piece)
    assert "".join(released) == text
    # every piece released mid-loop (all but the final flushed remainder) ends on whitespace
    for piece in released[:-1]:
        assert piece == "" or piece.endswith(" ")


async def test_exactly_one_egress_decision_is_recorded():
    pipeline = _pipeline()
    session = _session()
    pieces = ["hello ", "world, this is a clean response with no leaks whatsoever in it"]
    async for _ in pipeline.stream_egress(session, _chunks(pieces)):
        pass
    ledger = pipeline.audit_hub.get("t1")
    egress_events = [e for e in ledger.events if e.stage == "egress"]
    assert len(egress_events) == 1


# ---- leak detection: cut before any of the offending span is released ---------


async def test_secret_split_across_chunks_is_cut_before_any_of_it_is_emitted():
    pipeline = _pipeline()
    session = _session()
    secret = "sk-proj-" + "a" * 24
    # split the secret itself across two deltas, arbitrary boundary
    pieces = ["Here is the secret: ", secret[:16], secret[16:]]
    full = await _collect(pipeline, session, pieces)
    assert secret not in full
    assert "sk-proj-" not in full
    assert "[LLMShield] Response withheld" in full


async def test_final_tail_scan_catches_a_leak_that_never_triggered_mid_stream():
    pipeline = _pipeline()
    session = _session()
    secret = "sk-proj-" + "b" * 24
    # the whole secret arrives in the very last, short delta
    pieces = ["Some short clean lead-in. ", secret]
    full = await _collect(pipeline, session, pieces)
    assert secret not in full
    assert "[LLMShield] Response withheld" in full


async def test_exactly_one_egress_decision_recorded_on_a_cut_stream():
    pipeline = _pipeline()
    session = _session()
    secret = "sk-proj-" + "c" * 24
    pieces = ["prefix ", secret]
    async for _ in pipeline.stream_egress(session, _chunks(pieces)):
        pass
    ledger = pipeline.audit_hub.get("t1")
    egress_events = [e for e in ledger.events if e.stage == "egress"]
    assert len(egress_events) == 1
    assert egress_events[0].action.value == "deny"


# ---- monitor mode: observe without cutting -------------------------------------


async def test_monitor_mode_observes_a_leak_without_cutting():
    pipeline = _pipeline(mode="monitor")
    session = _session()
    secret = "sk-proj-" + "d" * 24
    pieces = [
        "Here is the secret: ", secret,
        " and quite a bit more clean trailing text to flush everything out of holdback range for sure",
    ]
    full = await _collect(pipeline, session, pieces)
    assert secret in full
    assert "[LLMShield] Response withheld" not in full


async def test_monitor_mode_records_the_would_have_deny():
    pipeline = _pipeline(mode="monitor")
    session = _session()
    secret = "sk-proj-" + "e" * 24
    async for _ in pipeline.stream_egress(session, _chunks(["prefix ", secret])):
        pass
    ledger = pipeline.audit_hub.get("t1")
    egress_events = [e for e in ledger.events if e.stage == "egress"]
    assert len(egress_events) == 1
    assert egress_events[0].action.value == "allow"
    assert egress_events[0].metadata.get("would_have") == "deny"


# ---- vault rehydration inline ---------------------------------------------------


async def test_stream_egress_rehydrates_vault_tokens_inline():
    vault_hub = PIIVaultHub()
    pipeline = _pipeline(vault_hub=vault_hub)
    session = _session()
    token = vault_hub.get("t1").tokenize("s1", "ssn", "123-45-6789")
    text = f"Your SSN on file is {token} thanks for confirming this today right now for sure"
    pieces = [text[i:i + 9] for i in range(0, len(text), 9)]
    full = await _collect(pipeline, session, pieces)
    assert "123-45-6789" in full
    assert token not in full


async def test_stream_egress_keeps_mask_when_rehydrate_disabled():
    vault_hub = PIIVaultHub()
    pipeline = _pipeline(vault_hub=vault_hub)
    pipeline.ruleset.resolved.setdefault("settings", {}).setdefault("pii", {})["rehydrate_on_egress"] = False
    session = _session()
    token = vault_hub.get("t1").tokenize("s1", "ssn", "123-45-6789")
    text = f"Your SSN on file is {token} thanks for confirming this today right now for sure"
    pieces = [text[i:i + 9] for i in range(0, len(text), 9)]
    full = await _collect(pipeline, session, pieces)
    assert token in full
    assert "123-45-6789" not in full


# ---- no vault wired at all --------------------------------------------------------


async def test_stream_egress_without_a_vault_hub_still_streams():
    result = load(_POLICY_SET_PATH)
    assert result.report.ok
    pipeline = GuardedPipeline(team_id="t1", ruleset=result.ruleset, audit_hub=AuditHub())  # no vault_hub
    session = _session()
    full = await _collect(pipeline, session, ["clean ", "text ", "streams ", "fine ", "without ", "a ", "vault"])
    assert full == "clean text streams fine without a vault"
