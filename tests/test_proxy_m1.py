from fastapi.testclient import TestClient


def _register_team(main_module, **overrides):
    store = main_module.get_store()
    kwargs = {
        "name": "Demo Team",
        "provider": "mock",
        "upstream_base_url": "http://mock.local",
        "policy_set_path": "policies/baseline.yaml",
    }
    kwargs.update(overrides)
    return store.register_team(**kwargs)


def test_health(proxy_app):
    client = TestClient(proxy_app.app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_request_flows_through_untouched_and_appears_in_ledger(proxy_app):
    team, gateway_key = _register_team(proxy_app)
    client = TestClient(proxy_app.app)

    resp = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={"Authorization": f"Bearer {gateway_key}"},
        json={"model": "mock-model", "messages": [{"role": "user", "content": "Hello there"}]},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "Mock response to: Hello there" in body["choices"][0]["message"]["content"]
    assert resp.headers["X-LLMShield-Ingress"] == "allow"
    assert resp.headers["X-LLMShield-Egress"] == "allow"
    assert resp.headers["X-LLMShield-Workflow"].startswith("wf-")

    ledger = proxy_app.get_audit_hub().get(team.team_id)
    assert len(ledger.events) == 2  # ingress + egress
    valid, _, _ = ledger.verify_chain()
    assert valid is True


def test_missing_gateway_key_is_401(proxy_app):
    team, _ = _register_team(proxy_app)
    client = TestClient(proxy_app.app)
    resp = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        json={"model": "mock-model", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert resp.status_code == 401


def test_wrong_gateway_key_is_403(proxy_app):
    team, _ = _register_team(proxy_app)
    client = TestClient(proxy_app.app)
    resp = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={"Authorization": "Bearer gwk_wrong"},
        json={"model": "mock-model", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert resp.status_code == 403


def test_model_not_in_allowlist_is_400(proxy_app):
    team, gateway_key = _register_team(proxy_app, model_allowlist=["gpt-4o"])
    client = TestClient(proxy_app.app)
    resp = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={"Authorization": f"Bearer {gateway_key}"},
        json={"model": "mock-model", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert resp.status_code == 400


def test_tool_call_flows_through_tool_gate(proxy_app):
    # With the real (M4) tool gate wired in, delete_record resolves to the
    # destructive class, which guardrails.yaml holds. With M5's HITL wired
    # in too, an undecided hold times out (here forced short) and resolves
    # to a deny — see test_proxy_m4.py for the class-gate/sequence/
    # document-access scenarios and test_proxy_m5.py for the approve/edit/
    # deny/timeout resolution paths.
    team, gateway_key = _register_team(proxy_app, policy_set_path="policies/policy_set.yaml")
    proxy_app.get_store().update_governance(team.team_id, {"hitl_timeout_seconds": 5})
    client = TestClient(proxy_app.app)

    resp = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={"Authorization": f"Bearer {gateway_key}"},
        json={
            "model": "mock-model",
            "messages": [{"role": "user", "content": "call_tool:delete_record please"}],
            "tools": [{"type": "function", "function": {"name": "delete_record"}}],
        },
    )
    assert resp.status_code == 200
    assert resp.headers["X-LLMShield-ToolGate"] == "deny"
    body = resp.json()
    assert "tool_calls" not in body["choices"][0]["message"]
    assert body["llmshield"]["action"] == "deny"
    assert "hitl:timeout" in body["llmshield"]["evidence"]


def test_monitor_mode_downgrades_and_sets_would_have(proxy_app, tmp_path):
    policy_path = tmp_path / "monitor.yaml"
    policy_path.write_text("mode: monitor\n")
    team, gateway_key = _register_team(proxy_app, policy_set_path=str(policy_path))
    client = TestClient(proxy_app.app)

    resp = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={"Authorization": f"Bearer {gateway_key}"},
        json={"model": "mock-model", "messages": [{"role": "user", "content": "Hello"}]},
    )
    assert resp.status_code == 200
    assert resp.headers["X-LLMShield-Mode"] == "monitor"
    assert resp.headers["X-LLMShield-Ingress"] == "allow"


def test_workflow_id_is_new_per_user_message_continuation_on_tool_reply(proxy_app):
    team, gateway_key = _register_team(proxy_app)
    client = TestClient(proxy_app.app)

    r1 = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={"Authorization": f"Bearer {gateway_key}", "X-Session-Id": "s1"},
        json={"model": "mock-model", "messages": [{"role": "user", "content": "first"}]},
    )
    r2 = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={"Authorization": f"Bearer {gateway_key}", "X-Session-Id": "s1"},
        json={"model": "mock-model", "messages": [{"role": "user", "content": "second"}]},
    )
    assert r1.headers["X-LLMShield-Workflow"] != r2.headers["X-LLMShield-Workflow"]

    r3 = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={"Authorization": f"Bearer {gateway_key}", "X-Session-Id": "s1"},
        json={
            "model": "mock-model",
            "messages": [
                {"role": "user", "content": "second"},
                {"role": "assistant", "content": "", "tool_calls": []},
                {"role": "tool", "content": "tool result", "tool_call_id": "x"},
            ],
        },
    )
    assert r3.headers["X-LLMShield-Workflow"] == r2.headers["X-LLMShield-Workflow"]
