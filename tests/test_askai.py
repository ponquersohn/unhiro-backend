"""What AskAI tells the user, and the audit log, when Claude cannot answer."""

import asyncio
import json

import pytest
from claude_agent_sdk.types import ResultMessage, StreamEvent, SystemMessage

from app.api.v1 import ai
from app.integrations.anthropic import chat
from app.integrations.anthropic.connection import AnthropicConnection

GATEWAY = AnthropicConnection("secret-key", "https://gateway.test", use_gateway=True)


def retry(status):
    return SystemMessage(subtype="api_retry", data={"error_status": status})


def result(**values):
    return ResultMessage(**{"subtype": "success", "duration_ms": 1, "duration_api_ms": 1, "is_error": True,
                            "num_turns": 1, "session_id": "s", **values})


@pytest.fixture
def claude(monkeypatch):
    """Replace the Claude run with a fixed list of messages; an exception is raised."""
    read = []

    def install(*messages):
        class Client:
            def __init__(self, options): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *_): return False
            async def query(self, _prompt): pass

            async def receive_response(self):
                for message in messages:
                    if isinstance(message, Exception):
                        raise message
                    read.append(message)
                    yield message

        monkeypatch.setattr(chat, "ClaudeSDKClient", Client)
        return read

    return install


def run():
    async def collect():
        return [event async for event in chat.reply(GATEWAY, "model", {"message": "hi"}, None)]

    return asyncio.run(collect())


def test_rejected_key_stops_at_the_first_retry(claude):
    read = claude(retry(401), retry(401))
    [event] = run()
    assert "gateway rejected the API key" in event["text"] and "HTTP 401" in event["text"]
    assert event["reason"] == "key_rejected HTTP 401"
    assert len(read) == 1


@pytest.mark.parametrize("messages, reason", [
    ([result(api_error_status=404)], "not_found HTTP 404"),
    ([result(subtype="error_max_turns")], "error_max_turns"),
    ([retry(529), TimeoutError()], "service_error HTTP 529"),
    ([retry(429), result(is_error=False, result="Hello")], None),
    ([TimeoutError()], "timeout"),
    ([retry(429), StreamEvent(uuid="u", session_id="s", event={"type": "message_start"}), TimeoutError()], "timeout"),
    ([RuntimeError("secret-key")], "RuntimeError"),
])
def test_failure_reason(claude, messages, reason):
    claude(*messages)
    [event] = run()
    assert event.get("reason") == reason
    assert "secret-key" not in json.dumps(event)


@pytest.mark.parametrize("audit_works", [True, False])
def test_failure_is_audited(claude, monkeypatch, audit_works):
    claude(retry(401))
    rows = []

    def audit(*args):
        rows.append(args)
        if not audit_works:
            raise RuntimeError("database is down")

    monkeypatch.setattr(ai, "audit", audit)

    async def lines():
        response = await ai.chat(ai.ChatRequest(message="hi", page="Home"), (GATEWAY, "model", set()))
        return [json.loads(line) async for line in response.body_iterator]

    [event] = asyncio.run(lines())
    assert rows == [("AskAI answer", "failure", "ai.chat", "key_rejected HTTP 401")]
    assert event["type"] == "error" and "reason" not in event
