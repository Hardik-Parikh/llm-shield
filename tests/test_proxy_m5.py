"""HITL over the real HTTP stack.

Needs an async ASGI client (httpx.AsyncClient + ASGITransport) — a threaded
TestClient cannot hold *and* decide, because the two would land on
different event loops and the hold would never wake
(09-BUILD-PLAN.md §5, gotcha #2).
"""

import asyncio

import httpx
from httpx import ASGITransport


def _register_team(main_module, **overrides):
    store = main_module.get_store()
    kwargs = {
        "name": "M5 HITL Team",
        "provider": "mock",
        "upstream_base_url": "http://mock.local",
        "policy_set_path": "policies/policy_set.yaml",
    }
    kwargs.update(overrides)
    return store.register_team(**kwargs)


def _client(main_module) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=ASGITransport(app=main_module.app), base_url="http://test")


async def _wait_for_pending_approval(client, team_id, attempts=20):
    for _ in range(attempts):
        resp = await client.get(f"/api/teams/{team_id}/approvals")
        approvals = resp.json()["approvals"]
        if approvals:
            return approvals[0]
        await asyncio.sleep(0.01)
    raise AssertionError("no pending approval appeared")


async def test_agent_freezes_reviewer_edits_the_id_and_approves(proxy_app):
    """The flagship M5 demo: an agent tries delete_record(id=9999), freezes
    mid-turn, a reviewer corrects the id to 4521 and approves, and the
    agent's own (still-open) request continues with the corrected call."""
    team, gateway_key = _register_team(proxy_app)

    async with _client(proxy_app) as client:
        hold_task = asyncio.create_task(client.post(
            f"/t/{team.team_id}/v1/chat/completions",
            headers={"Authorization": f"Bearer {gateway_key}"},
            json={
                "model": "mock-model",
                "messages": [{"role": "user", "content": "call_tool:delete_record:id=9999 please"}],
                "tools": [{"type": "function", "function": {"name": "delete_record"}}],
            },
        ))

        approval = await _wait_for_pending_approval(client, team.team_id)
        assert approval["rule_id"] == "class:destructive"

        decide = await client.post(
            f"/api/teams/{team.team_id}/approvals/{approval['approval_id']}/approve",
            json={
                "tool_calls": [{"id": approval["tool_calls"][0]["id"], "name": "delete_record",
                                 "arguments": {"id": "4521"}}],
                "decided_by": "reviewer@example.com",
            },
        )
        assert decide.status_code == 200
        assert decide.json()["approval"]["edited"] is True

        resp = await hold_task

    assert resp.status_code == 200
    assert resp.headers["x-llmshield-toolgate"] == "allow"
    body = resp.json()
    released = body["choices"][0]["message"]["tool_calls"][0]
    assert released["function"]["name"] == "delete_record"
    assert released["function"]["arguments"] == '{"id": "4521"}'


async def test_plain_approve_releases_the_original_call_unedited(proxy_app):
    team, gateway_key = _register_team(proxy_app)

    async with _client(proxy_app) as client:
        hold_task = asyncio.create_task(client.post(
            f"/t/{team.team_id}/v1/chat/completions",
            headers={"Authorization": f"Bearer {gateway_key}"},
            json={
                "model": "mock-model",
                "messages": [{"role": "user", "content": "call_tool:delete_record:id=4521"}],
                "tools": [{"type": "function", "function": {"name": "delete_record"}}],
            },
        ))
        approval = await _wait_for_pending_approval(client, team.team_id)
        await client.post(
            f"/api/teams/{team.team_id}/approvals/{approval['approval_id']}/approve",
            json={"decided_by": "reviewer@example.com"},
        )
        resp = await hold_task

    assert resp.headers["x-llmshield-toolgate"] == "allow"
    released = resp.json()["choices"][0]["message"]["tool_calls"][0]
    assert released["function"]["arguments"] == '{"id": "4521"}'


async def test_deny_degrades_the_response(proxy_app):
    team, gateway_key = _register_team(proxy_app)

    async with _client(proxy_app) as client:
        hold_task = asyncio.create_task(client.post(
            f"/t/{team.team_id}/v1/chat/completions",
            headers={"Authorization": f"Bearer {gateway_key}"},
            json={
                "model": "mock-model",
                "messages": [{"role": "user", "content": "call_tool:delete_record:id=4521"}],
                "tools": [{"type": "function", "function": {"name": "delete_record"}}],
            },
        ))
        approval = await _wait_for_pending_approval(client, team.team_id)
        await client.post(
            f"/api/teams/{team.team_id}/approvals/{approval['approval_id']}/deny",
            json={"decided_by": "reviewer@example.com", "note": "not authorized"},
        )
        resp = await hold_task

    assert resp.headers["x-llmshield-toolgate"] == "deny"
    body = resp.json()
    assert "tool_calls" not in body["choices"][0]["message"]
    assert "hitl:denied" in body["llmshield"]["evidence"]


async def test_deciding_twice_is_idempotent(proxy_app):
    team, gateway_key = _register_team(proxy_app)

    async with _client(proxy_app) as client:
        hold_task = asyncio.create_task(client.post(
            f"/t/{team.team_id}/v1/chat/completions",
            headers={"Authorization": f"Bearer {gateway_key}"},
            json={
                "model": "mock-model",
                "messages": [{"role": "user", "content": "call_tool:delete_record:id=4521"}],
                "tools": [{"type": "function", "function": {"name": "delete_record"}}],
            },
        ))
        approval = await _wait_for_pending_approval(client, team.team_id)
        approval_id = approval["approval_id"]

        first = await client.post(
            f"/api/teams/{team.team_id}/approvals/{approval_id}/approve",
            json={"decided_by": "alice"},
        )
        second = await client.post(
            f"/api/teams/{team.team_id}/approvals/{approval_id}/deny",
            json={"decided_by": "bob"},
        )
        await hold_task

    assert first.json()["approval"]["status"] == "approved"
    assert second.json() == {"approval": first.json()["approval"], "note": "already decided"}


async def test_timeout_denies_when_nobody_decides(proxy_app):
    team, gateway_key = _register_team(proxy_app)
    proxy_app.get_store().update_governance(team.team_id, {"hitl_timeout_seconds": 5})

    async with _client(proxy_app) as client:
        resp = await client.post(
            f"/t/{team.team_id}/v1/chat/completions",
            headers={"Authorization": f"Bearer {gateway_key}"},
            json={
                "model": "mock-model",
                "messages": [{"role": "user", "content": "call_tool:delete_record:id=4521"}],
                "tools": [{"type": "function", "function": {"name": "delete_record"}}],
            },
        )

    assert resp.headers["x-llmshield-toolgate"] == "deny"
    assert "hitl:timeout" in resp.json()["llmshield"]["evidence"]


async def test_approval_id_is_returned_in_the_response_header(proxy_app):
    team, gateway_key = _register_team(proxy_app)

    async with _client(proxy_app) as client:
        hold_task = asyncio.create_task(client.post(
            f"/t/{team.team_id}/v1/chat/completions",
            headers={"Authorization": f"Bearer {gateway_key}"},
            json={
                "model": "mock-model",
                "messages": [{"role": "user", "content": "call_tool:delete_record:id=4521"}],
                "tools": [{"type": "function", "function": {"name": "delete_record"}}],
            },
        ))
        approval = await _wait_for_pending_approval(client, team.team_id)
        await client.post(
            f"/api/teams/{team.team_id}/approvals/{approval['approval_id']}/approve",
            json={},
        )
        resp = await hold_task

    assert resp.headers["x-llmshield-approval"] == approval["approval_id"]


async def test_two_concurrent_holds_are_independent(proxy_app):
    team, gateway_key = _register_team(proxy_app)

    async with _client(proxy_app) as client:
        task1 = asyncio.create_task(client.post(
            f"/t/{team.team_id}/v1/chat/completions",
            headers={"Authorization": f"Bearer {gateway_key}", "X-Session-Id": "s1"},
            json={
                "model": "mock-model",
                "messages": [{"role": "user", "content": "call_tool:delete_record:id=1"}],
                "tools": [{"type": "function", "function": {"name": "delete_record"}}],
            },
        ))
        task2 = asyncio.create_task(client.post(
            f"/t/{team.team_id}/v1/chat/completions",
            headers={"Authorization": f"Bearer {gateway_key}", "X-Session-Id": "s2"},
            json={
                "model": "mock-model",
                "messages": [{"role": "user", "content": "call_tool:delete_record:id=2"}],
                "tools": [{"type": "function", "function": {"name": "delete_record"}}],
            },
        ))

        deadline_attempts = 20
        for _ in range(deadline_attempts):
            resp = await client.get(f"/api/teams/{team.team_id}/approvals")
            if len(resp.json()["approvals"]) >= 2:
                break
            await asyncio.sleep(0.01)
        approvals = resp.json()["approvals"]
        assert len(approvals) == 2

        approve_id = next(a["approval_id"] for a in approvals if a["tool_calls"][0]["arguments"]["id"] == "1")
        deny_id = next(a["approval_id"] for a in approvals if a["tool_calls"][0]["arguments"]["id"] == "2")

        await client.post(f"/api/teams/{team.team_id}/approvals/{approve_id}/approve", json={})
        await client.post(f"/api/teams/{team.team_id}/approvals/{deny_id}/deny", json={})

        resp1 = await task1
        resp2 = await task2

    assert resp1.headers["x-llmshield-toolgate"] == "allow"
    assert resp2.headers["x-llmshield-toolgate"] == "deny"
