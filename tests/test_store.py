from llmshield.control.store import JSONStore, normalize_governance


def test_register_and_get_team(tmp_path):
    store = JSONStore(str(tmp_path / "store.json"))
    team, gateway_key = store.register_team(
        name="Payments Team",
        provider="mock",
        upstream_base_url="http://mock.local",
        model_allowlist=["mock-model"],
    )

    assert team.team_id.startswith("payments-team-")
    assert gateway_key.startswith("gwk_")
    assert team.gateway_key == gateway_key

    fetched = store.get_team(team.team_id)
    assert fetched is not None
    assert fetched.team_id == team.team_id

    by_key = store.get_team_by_gateway_key(gateway_key)
    assert by_key is not None
    assert by_key.team_id == team.team_id


def test_team_redacted_projection_drops_secrets(tmp_path):
    store = JSONStore(str(tmp_path / "store.json"))
    team, gateway_key = store.register_team(
        name="Secret Co",
        provider="openai",
        upstream_base_url="https://api.openai.com/v1",
        provider_key_encrypted="fernet:supersecret",
    )
    redacted = team.redacted()
    assert "provider_key_encrypted" not in redacted
    assert "gateway_key" not in redacted
    assert redacted["gateway_key_preview"] == gateway_key[:12]


def test_json_store_round_trips_across_instances(tmp_path):
    path = str(tmp_path / "store.json")
    store1 = JSONStore(path)
    team, gateway_key = store1.register_team(
        name="Roundtrip",
        provider="mock",
        upstream_base_url="http://mock.local",
    )

    store2 = JSONStore(path)
    fetched = store2.get_team(team.team_id)
    assert fetched is not None
    assert fetched.gateway_key == gateway_key
    assert fetched.name == "Roundtrip"


def test_legacy_flat_file_is_migrated_on_read(tmp_path):
    import json

    path = tmp_path / "store.json"
    path.write_text(json.dumps({"legacy-team": {"team_id": "legacy-team", "name": "Legacy",
                                                  "gateway_key": "gwk_legacy", "provider": "mock",
                                                  "upstream_base_url": "http://mock.local"}}))
    store = JSONStore(str(path))
    fetched = store.get_team("legacy-team")
    assert fetched is not None
    assert fetched.name == "Legacy"


def test_delete_team_cascades(tmp_path):
    store = JSONStore(str(tmp_path / "store.json"))
    team, _ = store.register_team(name="Doomed", provider="mock", upstream_base_url="http://mock.local")
    assert store.delete_team(team.team_id) is True
    assert store.get_team(team.team_id) is None
    assert store.get_governance(team.team_id) == store.get_governance("nonexistent")


def test_governance_defaults_and_patch(tmp_path):
    store = JSONStore(str(tmp_path / "store.json"))
    team, _ = store.register_team(name="Gov Co", provider="mock", upstream_base_url="http://mock.local")

    gov = store.get_governance(team.team_id)
    assert gov["mode"] == "enforce"
    assert gov["enforcement_enabled"] is True

    updated = store.update_governance(team.team_id, {"mode": "monitor", "block_threshold": 0.5})
    assert updated["mode"] == "monitor"
    assert updated["block_threshold"] == 0.5
    # unrelated fields are unaffected by a PATCH
    assert updated["pii"] is True


def test_normalize_governance_drops_unknown_and_clamps():
    raw = {"mode": "bogus", "block_threshold": 5.0, "hitl_timeout_seconds": 1, "unknown_key": "x"}
    out = normalize_governance(raw)
    assert "unknown_key" not in out
    assert out["mode"] == "enforce"
    assert out["block_threshold"] == 1.0
    assert out["hitl_timeout_seconds"] == 5
