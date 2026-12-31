"""A request-scoped Claude run with optional read-only graph evidence."""
import asyncio
import json
import logging
import os
from collections import deque
from tempfile import TemporaryDirectory

from claude_agent_sdk import ClaudeAgentOptions, ClaudeSDKClient, create_sdk_mcp_server, tool
from claude_agent_sdk.types import ResultMessage, StreamEvent, SystemMessage
from starlette.concurrency import run_in_threadpool

from app.db.neo4j import get_neo4j
from app.integrations.anthropic.connection import AnthropicConnection
from app.integrations.anthropic.graph_identity import resolve_graph_identity
from app.integrations.anthropic.guide import INVESTIGATIONS, SYSTEM_PROMPT, saved_investigation
from app.services.graph import explore
from app.workers.task_log import log_event

logger = logging.getLogger(__name__)

ACCESS_RELATIONS = {
    "MEMBER_OF", "HAS_AZURE_ASSIGNMENT", "GRANTS_ROLE", "AT_SCOPE",
    "HAS_DIRECTORY_ROLE", "GRANTED_APP_ROLE", "GRANTED_SCOPE",
    "HAS_DELEGATED_GRANT", "GRANTS_SCOPE", "TO_RESOURCE", "HAS_ACCESS_POLICY",
}
FOLLOW_RELATIONS = {"MEMBER_OF", "HAS_AZURE_ASSIGNMENT", "HAS_DELEGATED_GRANT"}


def failure(provider: AnthropicConnection, status: int | None = None, reason: str = "request_failed") -> dict:
    """An error event: text for the user, and a fixed reason that is safe to log."""
    service = "The Anthropic gateway" if provider.use_gateway else "Anthropic"
    if status in (401, 403):
        reason = "key_rejected"
        text = f"{service} rejected the API key. It may have expired or been revoked. Replace it in Settings → Credentials."
    elif status == 404:
        reason = "not_found"
        text = f"{service} did not find the model or address. Check the model in Settings → AskAI."
    elif status == 429:
        reason = "rate_limited"
        text = f"{service} is limiting requests. Try again later."
    elif status is not None and status >= 500:
        reason = "service_error"
        text = f"{service} is failing. Try again later."
    elif reason == "timeout":
        text = f"{service} did not answer in time. Try again later."
    else:
        text = "AskAI could not complete this request. Check the connection and model in Settings → AskAI."
    if status is not None:
        text += f" (HTTP {status})"
        reason += f" HTTP {status}"
    log_event(logger, f"AskAI failed: {reason}", logging.ERROR)
    return {"type": "error", "text": text, "reason": reason}


def graph_evidence(graph: dict) -> dict:
    neo = get_neo4j()
    initial = explore.seed(neo, **graph)
    if "seed" not in initial:
        return {"error": "Select an existing, unambiguous object in Graph Explorer."}

    root = initial["card"] or initial["seed"]
    labels = {item["data"]["id"]: item["data"]["label"] for item in initial["nodes"]}
    queue = deque([(root, 0)])
    seen = {root}
    facts = []
    grouped = []

    while queue and len(facts) < 60:
        anchor, depth = queue.popleft()
        expansion = explore.expand(neo, anchor, outgoing=True)
        grouped_ids = set()
        for item in expansion["nodes"]:
            node = item["data"]
            labels[node["id"]] = node["label"]
            group = node.get("group")
            if group:
                grouped_ids.add(node["id"])
            if group and group["relation"] in ACCESS_RELATIONS and len(grouped) < 15:
                grouped.append({
                    "from": str(labels.get(group["anchor"], ""))[:180],
                    "relation": group["relation"],
                    "count": group["count"],
                })

        for item in expansion["edges"]:
            edge = item["data"]
            relation = edge["relation"]
            source, target = edge["source"], edge["target"]
            if (
                relation not in ACCESS_RELATIONS
                or source not in labels
                or target not in labels
                or target in grouped_ids
            ):
                continue
            facts.append({
                "from": str(labels[source])[:180],
                "relation": relation,
                "to": str(labels[target])[:180],
                "depth": depth,
            })
            if len(facts) >= 60:
                break
            if depth < 2 and relation in FOLLOW_RELATIONS and target not in seen and len(seen) < 6:
                seen.add(target)
                queue.append((target, depth + 1))

    return {
        "subject": str(labels.get(root, "Selected object"))[:180],
        "relationships": facts,
        "grouped_relationships": grouped,
        "coverage": "Bounded sample of collected graph relationships. Grouped records are summarized.",
    }


async def reply(
    provider: AnthropicConnection, model: str, prompt: dict, graph: dict | None, *, can_open_workbench: bool = False,
    can_add_identity: bool = False,
):
    evidence = None
    show_graph = False
    workbench = None
    graph_identities: list[str] = []
    last_status: int | None = None

    @tool("read_access", "Read bounded access evidence for the object selected in Graph Explorer.", {})
    async def read_access(_args):
        nonlocal evidence
        if evidence is None:
            evidence = await run_in_threadpool(graph_evidence, graph)
        return {"content": [{"type": "text", "text": json.dumps(evidence)}]}

    @tool("show_access", "Open the Access lens for the object whose graph evidence was read.", {})
    async def show_access(_args):
        nonlocal show_graph
        show_graph = evidence is not None and "relationships" in evidence
        text = "Access view requested." if show_graph else "Read access evidence first."
        return {"content": [{"type": "text", "text": text}]}

    @tool(
        "open_workbench",
        "Prepare a link to an approved read-only investigation in Workbench. Open it only when requested.",
        {
            "type": "object",
            "properties": {
                "investigation": {"type": "string", "enum": list(INVESTIGATIONS)},
                "open": {"type": "boolean", "description": "True only when the user asks to open or use Workbench."},
            },
            "required": ["investigation", "open"],
            "additionalProperties": False,
        },
    )
    async def open_workbench(args):
        nonlocal workbench
        saved = await run_in_threadpool(saved_investigation, args.get("investigation"))
        workbench = {**saved, "open": args.get("open") is True} if saved else None
        text = (
            f"Workbench query ready: {workbench['name']}. Tell the user to click Run."
            if workbench else "That saved query is unavailable."
        )
        return {"content": [{"type": "text", "text": text}]}

    @tool(
        "add_graph_identity",
        "Add an existing Unhiro identity to Graph Explorer by exact display name, sign-in name, or Unhiro identity ID.",
        {"name_or_id": str},
    )
    async def add_graph_identity(args):
        if len(graph_identities) >= 4:
            result = {"error": "A single request can add up to four identities."}
        else:
            result = await run_in_threadpool(resolve_graph_identity, args.get("name_or_id", ""))
            identity_id = result.get("id")
            if identity_id and identity_id not in graph_identities:
                graph_identities.append(identity_id)
        text = result.get("error", "Identity resolved. The browser will offer to add it to Graph Explorer.")
        return {"content": [{"type": "text", "text": text}]}

    tools = [read_access, show_access] if graph else []
    if can_add_identity:
        tools.append(add_graph_identity)
    if can_open_workbench:
        tools.append(open_workbench)
    servers = {"unhiro": create_sdk_mcp_server("unhiro", tools=tools)} if tools else {}
    allowed = [f"mcp__unhiro__{item.name}" for item in tools]

    try:
        with TemporaryDirectory(prefix="unhiro-askai-") as directory:
            # The SDK merges its environment with ours. Clear inherited service credentials.
            env = dict.fromkeys(os.environ, "")
            env.update({
                "PATH": os.defpath,
                "HOME": directory,
                "CLAUDE_CONFIG_DIR": directory,
                **provider.agent_environment(),
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "DISABLE_TELEMETRY": "1",
                "DISABLE_ERROR_REPORTING": "1",
            })
            options = ClaudeAgentOptions(
                model=model,
                system_prompt=SYSTEM_PROMPT,
                cwd=directory,
                env=env,
                setting_sources=[],
                tools=[],
                allowed_tools=allowed,
                mcp_servers=servers,
                include_partial_messages=True,
                max_turns=4,
                max_budget_usd=0.25,
                strict_mcp_config=True,
                stderr=lambda _line: None,
                extra_args={"no-session-persistence": None},
            )
            async with asyncio.timeout(90), ClaudeSDKClient(options=options) as client:
                await client.query(json.dumps(prompt))
                streamed = False
                async for message in client.receive_response():
                    if isinstance(message, SystemMessage) and message.subtype == "api_retry":
                        last_status = message.data.get("error_status")
                        # The CLI retries a rejected key for minutes; it will not start working.
                        if last_status in (401, 403):
                            yield failure(provider, last_status)
                            return
                    elif isinstance(message, StreamEvent):
                        last_status = None  # a retry worked; a later failure has another cause
                        event = message.event
                        delta = event.get("delta", {})
                        if event.get("type") == "content_block_delta" and delta.get("type") == "text_delta":
                            streamed = True
                            yield {"type": "text", "text": delta["text"]}
                    elif isinstance(message, ResultMessage):
                        if message.is_error or message.subtype != "success":
                            yield failure(provider, message.api_error_status, message.subtype if message.subtype != "success" else "request_failed")
                        else:
                            if not streamed and message.result:
                                yield {"type": "text", "text": message.result}
                            if evidence is not None and "relationships" in evidence:
                                yield {"type": "graph", "show": show_graph}
                            if graph_identities:
                                yield {"type": "graph_identities", "ids": graph_identities}
                            if workbench:
                                yield {"type": "workbench", **workbench}
    except Exception as exc:
        reason = "timeout" if isinstance(exc, TimeoutError) else type(exc).__name__
        yield failure(provider, last_status, reason)
