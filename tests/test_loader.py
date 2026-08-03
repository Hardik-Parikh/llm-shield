import os
import time

from llmshield.engine.policy.loader import PolicyLoader, adapt_legacy, detect_shape, load


def test_detect_shape_policy_set():
    assert detect_shape({"policy_set": ["a.yaml"]}) == "policy_set"


def test_detect_shape_envelope():
    assert detect_shape({"schema_version": "1.0", "id": "x"}) == "envelope"
    assert detect_shape({"rules": []}) == "envelope"


def test_detect_shape_legacy():
    assert detect_shape({"mode": "enforce", "pii": {}}) == "legacy"


def test_adapt_legacy_lifts_settings_keys():
    raw = {"mode": "enforce", "pii": {"entities": {"ssn": {"action": "block"}}}}
    envelope = adapt_legacy(raw, "guardrails", is_baseline=False)
    assert envelope["kind"] == "policy"
    assert envelope["settings"]["mode"] == "enforce"
    assert envelope["settings"]["pii"]["entities"]["ssn"]["action"] == "block"


def test_adapt_legacy_baseline_filename_becomes_baseline_kind():
    envelope = adapt_legacy({"mode": "enforce"}, "baseline", is_baseline=True)
    assert envelope["kind"] == "baseline"


def test_adapt_legacy_converts_sequence_shorthand():
    raw = {
        "tools": {
            "sequences": [
                {"name": "exfil-chain", "deny": {
                    "after": {"class": "read", "tags": ["customer_data"]},
                    "then": {"class": "external_egress"},
                }}
            ]
        }
    }
    envelope = adapt_legacy(raw, "guardrails", is_baseline=False)
    assert len(envelope["sequences"]) == 1
    seq = envelope["sequences"][0]
    assert seq["id"] == "exfil-chain"
    assert seq["severity"] == "critical"
    assert seq["steps"][0]["match"]["class"] == "read"
    assert seq["steps"][1]["match"]["class"] == "external_egress"


def test_adapt_legacy_preserves_compliance_block_as_metadata_only():
    envelope = adapt_legacy({"mode": "enforce", "compliance": ["SOC2"]}, "guardrails", is_baseline=False)
    assert envelope["metadata"]["legacy_compliance"] == ["SOC2"]
    assert "rules" in envelope and envelope["rules"] == []


def test_load_real_policy_set_is_ok():
    result = load("policies/policy_set.yaml")
    assert result.report.ok, result.report.errors
    assert result.ruleset.mode == "enforce"
    assert "baseline-injection-deny" in [r.id for r in result.ruleset.rules_by_stage["ingress"]]


def test_load_missing_file_reports_error():
    result = load("policies/does_not_exist.yaml")
    assert not result.report.ok
    assert any("not found" in e for e in result.report.errors)


def test_load_malformed_yaml_reports_error_not_crash(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: not_valid_id!!! \nrules: [this is not a rule]")
    result = load(str(bad))
    assert not result.report.ok


def test_hot_reload_picks_up_a_clean_edit(tmp_path):
    path = tmp_path / "baseline.yaml"
    path.write_text("schema_version: '1.0'\nkind: baseline\nid: baseline\nsettings:\n  mode: enforce\n")
    loader = PolicyLoader(str(path))
    assert loader.get().mode == "enforce"

    time.sleep(0.01)
    path.write_text("schema_version: '1.0'\nkind: baseline\nid: baseline\nsettings:\n  mode: monitor\n")
    os.utime(path, None)
    assert loader.get().mode == "monitor"


def test_hot_reload_keeps_last_good_on_a_bad_edit(tmp_path):
    path = tmp_path / "baseline.yaml"
    path.write_text("schema_version: '1.0'\nkind: baseline\nid: baseline\nsettings:\n  mode: enforce\n")
    loader = PolicyLoader(str(path))
    assert loader.get().mode == "enforce"

    time.sleep(0.01)
    path.write_text("schema_version: '1.0'\nkind: baseline\nid: baseline\nrules: [{bad: shape}]\n")
    os.utime(path, None)
    ruleset = loader.get()
    assert ruleset.mode == "enforce"  # unchanged: the bad edit never swapped in
    assert not loader.last_report.ok


def test_no_good_config_ever_falls_back_to_safe_defaults(tmp_path):
    path = tmp_path / "broken.yaml"
    path.write_text("rules: [{bad: shape}]\n")
    loader = PolicyLoader(str(path))
    ruleset = loader.get()
    assert ruleset.rules_by_stage["ingress"] == []
    assert not loader.last_report.ok
