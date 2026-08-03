import json
import subprocess
import sys

from llmshield.engine.policy.cli import build_parser


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "llmshield.engine.policy.cli", *args],
        capture_output=True, text=True, cwd=".", check=False,
    )


def test_schema_command_emits_json_with_extension_keys():
    result = _run(["schema"])
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["x-schema-version"] == "1.0"
    assert "x-field-registry" in payload
    assert "x-operators" in payload


def test_check_command_ok_on_real_policy_set():
    result = _run(["check", "policies/policy_set.yaml"])
    assert result.returncode == 0
    assert "ok: True" in result.stdout


def test_check_command_explain_prints_provenance():
    result = _run(["check", "policies/policy_set.yaml", "--explain"])
    assert result.returncode == 0
    assert "provenance:" in result.stdout
    assert "rule:baseline-injection-deny" in result.stdout


def test_check_command_reports_errors_and_nonzero_exit(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: doc1\nrules:\n  - id: r1\n    stage: ingress\n    when: {field: bogus.field, op: eq, value: 1}\n    action: deny\n")
    result = _run(["check", str(bad)])
    assert result.returncode == 1
    assert "ERROR" in result.stdout


def test_simulate_command_prints_verdict():
    result = _run([
        "simulate", "policies/policy_set.yaml",
        "--stage", "ingress",
        "--context", json.dumps({"detections": {"injection_risk": 0.9}}),
    ])
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["action"] == "deny"
    assert payload["rule_id"] == "baseline-injection-deny"


def test_build_parser_requires_a_command():
    parser = build_parser()
    import pytest
    with pytest.raises(SystemExit):
        parser.parse_args([])
