"""Data plane (:8000). Authenticates LLM traffic by gateway key.

Real provider forwarding and dialect translation arrive in later
milestones. The proxy currently authenticates, screens, and streams
against the deterministic MockUpstream only.
"""

from __future__ import annotations

import json
import os
import secrets
from collections.abc import AsyncIterator
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel

from llmshield.control.store import JSONStore, Team
from llmshield.engine.audit import AuditHub
from llmshield.engine.hitl import HITLCoordinator, HITLWaiterHub
from llmshield.engine.pipeline import GuardedPipeline
from llmshield.engine.policy.compiler import CompiledRuleSet
from llmshield.engine.policy.loader import PolicyLoader
from llmshield.engine.types import EvaluationSession, ToolCall, Verdict
from llmshield.engine.vault import PIIVaultHub
from llmshield.proxy.upstream import MockUpstream

STREAM_CHUNK_CHARS = 7

app = FastAPI(title="LLMShield Proxy")

_cors_origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins or ["*"],
    allow_origin_regex=os.environ.get("CORS_ORIGIN_REGEX"),
    allow_credentials=bool(_cors_origins),
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-LLMShield-Ingress", "X-LLMShield-ToolGate", "X-LLMShield-Egress",
                    "X-LLMShield-Rule", "X-LLMShield-Mode", "X-LLMShield-Breaker",
                    "X-LLMShield-Approval", "X-LLMShield-Workflow", "X-LLMShield-Budget",
                    "X-LLMShield-A2A"],
)

_store = JSONStore(os.environ.get("LLMSHIELD_STORE", "./llmshield_store.json"))
_audit_hub = AuditHub()
_hitl_waiter_hub = HITLWaiterHub()
_vault_hub = PIIVaultHub()
_sessions: dict[str, EvaluationSession] = {}
_policy_loaders: dict[str, PolicyLoader] = {}
_upstream = MockUpstream()


def get_store() -> JSONStore:
    return _store


def get_audit_hub() -> AuditHub:
    return _audit_hub


def get_hitl_waiter_hub() -> HITLWaiterHub:
    return _hitl_waiter_hub


def get_vault_hub() -> PIIVaultHub:
    return _vault_hub


def _get_session(team_id: str, session_id: str) -> EvaluationSession:
    key = f"{team_id}:{session_id}"
    if key not in _sessions:
        _sessions[key] = EvaluationSession(session_id=session_id, team_id=team_id)
    return _sessions[key]


def _load_policy(team: Team) -> CompiledRuleSet:
    """Hot-reload contract: mtime watch -> parse -> compose -> validate ->
    only then swap (05-POLICY-ENGINE.md §4). A bad edit keeps serving the
    last good ruleset rather than crashing enforcement."""
    loader = _policy_loaders.get(team.team_id)
    if loader is None or loader.root_path != team.policy_set_path:
        loader = PolicyLoader(team.policy_set_path)
        _policy_loaders[team.team_id] = loader
    return loader.get()


def _mint_or_continue_workflow(session: EvaluationSession, messages: list[dict]) -> str:
    newest_role = messages[-1].get("role") if messages else None
    if newest_role == "user" or not session.workflow_id:
        return f"wf-{secrets.token_hex(4)}"
    return session.workflow_id


def _safe_json_args(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}


def _tool_calls_to_openai_shape(tool_calls: list[dict]) -> list[dict]:
    return [
        {
            "id": tc.get("id") or f"call_{secrets.token_hex(4)}",
            "type": "function",
            "function": {"name": tc["name"], "arguments": json.dumps(tc.get("arguments") or {})},
        }
        for tc in tool_calls
    ]


def _human_reason(verdict: Verdict) -> str:
    """Prefer the rule's own human-facing message:<text> line (03-DATA-MODEL.md
    §4) over the first evidence entry, which may be an internal rule/class/
    doc-access trace line now that several evaluators can all contribute."""
    for entry in verdict.evidence:
        if entry.startswith("message:"):
            return entry.removeprefix("message:")
    return verdict.evidence[0] if verdict.evidence else "policy violation"


def _degraded_body(verdict: Verdict, base: dict | None = None) -> dict:
    """A deny/unapproved-hold never crashes the agent loop (02-ARCHITECTURE.md §4.3)."""
    reason = _human_reason(verdict)
    rule_suffix = f" (rule: {verdict.rule_id})" if verdict.rule_id else ""
    message = f"[LLMShield] Request blocked ({verdict.stage}): {reason}.{rule_suffix}"
    body: dict = dict(base) if base else {"id": "llmshield-blocked", "model": "mock-model", "usage": {}}
    body["choices"] = [
        {"index": 0, "message": {"role": "assistant", "content": message}, "finish_reason": "stop"}
    ]
    body["llmshield"] = {
        "action": verdict.action.value,
        "stage": verdict.stage,
        "rule_id": verdict.rule_id,
        "risk": verdict.risk,
        "evidence": verdict.evidence,
    }
    return body


def _degraded_response(verdict: Verdict, headers: dict, base: dict | None = None) -> JSONResponse:
    return JSONResponse(content=_degraded_body(verdict, base), headers=headers, status_code=200)


# ---- SSE (04-API-SPEC.md §B1) -------------------------------------------------


def _sse(data: dict) -> str:
    return f"data: {json.dumps(data)}\n\n"


def _chat_chunk(
    completion_id: str, model: str, *,
    content: str | None = None, tool_calls: list[dict] | None = None, finish_reason: str | None = None,
) -> dict:
    delta: dict = {}
    if content is not None:
        delta["content"] = content
    if tool_calls is not None:
        delta["tool_calls"] = tool_calls
    return {
        "id": completion_id, "object": "chat.completion.chunk", "model": model,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
    }


async def _single_shot_sse(body: dict) -> AsyncIterator[str]:
    """Every non-streaming-egress outcome (denial, tool call, HITL result) is
    re-emitted as a single-shot SSE sequence, so a streaming client always
    receives a valid stream."""
    choice = body["choices"][0]
    message = choice["message"]
    yield _sse(_chat_chunk(
        body.get("id", "llmshield"), body.get("model", "mock-model"),
        content=message.get("content"), tool_calls=message.get("tool_calls"),
        finish_reason=choice.get("finish_reason", "stop"),
    ))
    yield "data: [DONE]\n\n"


async def _fake_upstream_chunks(text: str, size: int = STREAM_CHUNK_CHARS) -> AsyncIterator[str]:
    for start in range(0, len(text), size):
        yield text[start:start + size]


async def _stream_text_sse(
    pipeline: GuardedPipeline, session: EvaluationSession, completion_id: str, model: str, text: str,
) -> AsyncIterator[str]:
    async for piece in pipeline.stream_egress(session, _fake_upstream_chunks(text)):
        yield _sse(_chat_chunk(completion_id, model, content=piece))
    yield _sse(_chat_chunk(completion_id, model, content="", finish_reason="stop"))
    yield "data: [DONE]\n\n"


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "teams": len(_store.list_teams())}


@app.post("/t/{team_id}/v1/chat/completions")
async def chat_completions(
    team_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
    x_session_id: str = Header(default="default", alias="X-Session-Id"),
    x_llmshield_user_role: str = Header(default="", alias="X-LLMShield-User-Role"),
    x_llmshield_user_id: str = Header(default="", alias="X-LLMShield-User-Id"),
) -> Response:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing gateway key")
    gateway_key = authorization.removeprefix("Bearer ").strip()

    team = _store.get_team(team_id)
    if team is None:
        raise HTTPException(status_code=401, detail="Unknown team")
    if team.gateway_key != gateway_key:
        raise HTTPException(status_code=403, detail="Gateway key does not match team")

    body = await request.json()
    messages: list[dict] = body.get("messages", [])
    tools = body.get("tools")
    model = body.get("model", "mock-model")
    stream = bool(body.get("stream"))

    if team.model_allowlist and model not in team.model_allowlist:
        raise HTTPException(status_code=400, detail=f"Model '{model}' is not in the allowlist")

    session = _get_session(team_id, x_session_id)
    session.user_role = x_llmshield_user_role
    session.user_id = x_llmshield_user_id
    session.workflow_id = _mint_or_continue_workflow(session, messages)

    ruleset = _load_policy(team)
    governance = _store.get_governance(team_id)
    hitl = HITLCoordinator(
        store=_store, waiter_hub=_hitl_waiter_hub, timeout_seconds=governance["hitl_timeout_seconds"]
    )
    pipeline = GuardedPipeline(
        team_id=team_id, ruleset=ruleset, audit_hub=_audit_hub, hitl=hitl, vault_hub=_vault_hub,
    )

    headers = {"X-LLMShield-Workflow": session.workflow_id, "X-LLMShield-Mode": ruleset.mode}

    ingress = pipeline.screen_ingress(session, messages)
    headers["X-LLMShield-Ingress"] = ingress.verdict.action.value
    if ingress.verdict.is_blocked:
        degraded = _degraded_body(ingress.verdict)
        if stream:
            return StreamingResponse(_single_shot_sse(degraded), media_type="text/event-stream", headers=headers)
        return JSONResponse(content=degraded, headers=headers)

    completion = _upstream.complete(ingress.content, tools=tools, model=model)
    choice = completion["choices"][0]
    raw_tool_calls = choice["message"].get("tool_calls") or []

    if raw_tool_calls:
        tool_calls = [
            ToolCall(id=tc["id"], name=tc["function"]["name"], arguments=_safe_json_args(tc["function"].get("arguments")))
            for tc in raw_tool_calls
        ]
        tool_gate = pipeline.screen_tool_calls(session, tool_calls)
        verdict = tool_gate.verdict
        if verdict.is_held:
            # The actual HTTP request stays open here — this awaits the
            # reviewer's decision or the per-team timeout (07 §4.2).
            resolved = await pipeline.resolve_hold(session, verdict, tool_calls)
            verdict = resolved.verdict
            approval_id = resolved.detections.get("approval_id")
            if approval_id:
                headers["X-LLMShield-Approval"] = approval_id
            if resolved.content is not None:
                completion["choices"][0]["message"]["tool_calls"] = _tool_calls_to_openai_shape(resolved.content)

        headers["X-LLMShield-ToolGate"] = verdict.action.value
        response_body = (
            _degraded_body(verdict, base=completion) if (verdict.is_blocked or verdict.is_held) else completion
        )
        if stream:
            return StreamingResponse(_single_shot_sse(response_body), media_type="text/event-stream", headers=headers)
        return JSONResponse(content=response_body, headers=headers)

    text = choice["message"].get("content") or ""

    if stream:
        headers["X-LLMShield-Egress"] = "stream"
        return StreamingResponse(
            _stream_text_sse(pipeline, session, completion["id"], model, text),
            media_type="text/event-stream", headers=headers,
        )

    egress = pipeline.screen_egress(session, text)
    headers["X-LLMShield-Egress"] = egress.verdict.action.value
    if egress.verdict.is_blocked:
        return _degraded_response(egress.verdict, headers, base=completion)

    choice["message"]["content"] = egress.content
    return JSONResponse(content=completion, headers=headers)


# ---- HITL approvals API (04-API-SPEC.md §B3) --------------------------------


class ApproveRequest(BaseModel):
    tool_calls: list[dict] | None = None
    decided_by: str | None = None
    note: str | None = None


class DenyRequest(BaseModel):
    decided_by: str | None = None
    note: str | None = None


@app.get("/api/teams/{team_id}/approvals")
def list_approvals(team_id: str, status: str | None = "pending") -> dict:
    return {"approvals": _store.list_approvals(team_id, status)}


def _decide(team_id: str, approval_id: str, status: str, **kwargs: Any) -> dict:
    """Deciding is idempotent and wakes every request parked on this approval id."""
    existing = _store.get_approval(team_id, approval_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="Unknown approval")
    if existing["status"] != "pending":
        return {"approval": existing, "note": "already decided"}
    row = _store.decide_approval(team_id, approval_id, status, **kwargs)
    _hitl_waiter_hub.get(team_id).wake(approval_id)
    return {"approval": row}


@app.post("/api/teams/{team_id}/approvals/{approval_id}/approve")
def approve_approval(team_id: str, approval_id: str, body: ApproveRequest | None = None) -> dict:
    body = body or ApproveRequest()
    return _decide(
        team_id, approval_id, "approved",
        tool_calls=body.tool_calls, decided_by=body.decided_by, note=body.note,
    )


@app.post("/api/teams/{team_id}/approvals/{approval_id}/deny")
def deny_approval(team_id: str, approval_id: str, body: DenyRequest | None = None) -> dict:
    body = body or DenyRequest()
    return _decide(team_id, approval_id, "denied", decided_by=body.decided_by, note=body.note)
