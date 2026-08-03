"""Upstream callers. MockUpstream is deterministic and keyless so the pipeline
can be exercised end to end with no API key and no network (M1). Real
provider forwarding (OpenAI/Anthropic/custom) arrives with M8's control plane.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import AsyncIterator


def estimate_tokens(messages: list[dict]) -> int:
    total_chars = sum(len(str(m.get("content", ""))) for m in messages)
    return max(1, total_chars // 4)


def _reply_text(messages: list[dict]) -> str:
    last_user = next((m for m in reversed(messages) if m.get("role") == "user"), None)
    content = (last_user or {}).get("content", "")
    return f"Mock response to: {content[:200]}" if isinstance(content, str) else "Mock response."


class MockUpstream:
    """Deterministic mock chat-completions provider.

    If the newest user message contains `call_tool:<name>`, replies with a
    single tool call so the tool-gate stage can be exercised; otherwise
    echoes a short deterministic reply. An optional `:key=value` suffix
    populates a single argument, e.g. `call_tool:read_docs:path=hr/pay.csv`.
    """

    def complete(self, messages: list[dict], tools: list[dict] | None = None, model: str = "mock-model") -> dict:
        last_user = next((m for m in reversed(messages) if m.get("role") == "user"), None)
        content = (last_user or {}).get("content", "")
        prompt_tokens = estimate_tokens(messages)

        if tools and isinstance(content, str) and "call_tool:" in content:
            spec = content.split("call_tool:", 1)[1].strip().split()[0]
            tool_name, _, arg_spec = spec.partition(":")
            arguments: dict = {}
            if "=" in arg_spec:
                key, _, value = arg_spec.partition("=")
                arguments[key] = value
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": f"call_{secrets.token_hex(4)}",
                        "type": "function",
                        "function": {"name": tool_name, "arguments": json.dumps(arguments)},
                    }
                ],
            }
            finish_reason = "tool_calls"
            completion_tokens = 8
        else:
            reply = _reply_text(messages)
            message = {"role": "assistant", "content": reply}
            finish_reason = "stop"
            completion_tokens = max(1, len(reply) // 4)

        return {
            "id": f"mock-{secrets.token_hex(6)}",
            "object": "chat.completion",
            "model": model,
            "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
        }

    async def stream(self, messages: list[dict], model: str = "mock-model", chunk_size: int = 7) -> AsyncIterator[str]:
        """Yields the same deterministic reply in small, arbitrary-sized
        pieces that deliberately don't respect word boundaries — exercising
        that is the whole point of the holdback verifier
        (06-AI-DETECTION.md §7): a real upstream's chunk boundaries have no
        relationship to token/secret/PII shapes either."""
        reply = _reply_text(messages)
        for start in range(0, len(reply), chunk_size):
            yield reply[start:start + chunk_size]
