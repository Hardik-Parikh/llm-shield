from fastapi.testclient import TestClient


def _register_team(main_module, **overrides):
    store = main_module.get_store()
    kwargs = {
        "name": "M4 Demo Team",
        "provider": "mock",
        "upstream_base_url": "http://mock.local",
        "policy_set_path": "policies/policy_set.yaml",
    }
    kwargs.update(overrides)
    return store.register_team(**kwargs)


def _call_tool(client, team_id, gateway_key, tool_name, extra_prompt="", **headers):
    return client.post(
        f"/t/{team_id}/v1/chat/completions",
        headers={"Authorization": f"Bearer {gateway_key}", **headers},
        json={
            "model": "mock-model",
            "messages": [{"role": "user", "content": f"call_tool:{tool_name} {extra_prompt}"}],
            "tools": [{"type": "function", "function": {"name": tool_name}}],
        },
    )


def test_delete_record_is_held_end_to_end(proxy_app):
    # The class gate resolves delete_record to destructive -> hold. With
    # M5's HITL wired in, an undecided hold parks and then times out to a
    # deny (forced short here) — see test_proxy_m5.py for the
    # approve/edit/deny resolution paths on the same hold.
    team, gateway_key = _register_team(proxy_app)
    proxy_app.get_store().update_governance(team.team_id, {"hitl_timeout_seconds": 5})
    client = TestClient(proxy_app.app)

    resp = _call_tool(client, team.team_id, gateway_key, "delete_record")
    assert resp.status_code == 200
    assert resp.headers["X-LLMShield-ToolGate"] == "deny"
    body = resp.json()
    assert "tool_calls" not in body["choices"][0]["message"]
    assert "hitl:timeout" in body["llmshield"]["evidence"]

    ledger = proxy_app.get_audit_hub().get(team.team_id)
    assert ledger.verify_chain()[0] is True


def test_read_then_send_denied_by_sequence_end_to_end(proxy_app):
    team, gateway_key = _register_team(proxy_app)
    client = TestClient(proxy_app.app)

    r1 = _call_tool(client, team.team_id, gateway_key, "read_customer_db")
    assert r1.headers["X-LLMShield-ToolGate"] == "allow"

    r2 = _call_tool(client, team.team_id, gateway_key, "send_email")
    assert r2.headers["X-LLMShield-ToolGate"] == "deny"
    body = r2.json()
    assert body["llmshield"]["rule_id"] == "sequence:owasp-llm08-exfil-chain"


def test_document_access_by_role_header_end_to_end(proxy_app):
    team, gateway_key = _register_team(proxy_app)
    client = TestClient(proxy_app.app)

    denied = _call_tool(
        client, team.team_id, gateway_key, "read_hr_docs:path=hr/salaries-2026",
        **{"X-LLMShield-User-Role": "support_agent"},
    )
    assert denied.headers["X-LLMShield-ToolGate"] == "deny"
    assert denied.json()["llmshield"]["rule_id"] == "doc-access:restricted"

    # A fresh session so the earlier denied read isn't part of this session's history.
    allowed = client.post(
        f"/t/{team.team_id}/v1/chat/completions",
        headers={
            "Authorization": f"Bearer {gateway_key}",
            "X-Session-Id": "hr-admin-session",
            "X-LLMShield-User-Role": "hr_admin",
        },
        json={
            "model": "mock-model",
            "messages": [{"role": "user", "content": "call_tool:read_hr_docs:path=hr/salaries-2026"}],
            "tools": [{"type": "function", "function": {"name": "read_hr_docs"}}],
        },
    )
    assert allowed.headers["X-LLMShield-ToolGate"] == "allow"
