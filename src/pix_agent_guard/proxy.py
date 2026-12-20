"""The MCP side: an MCP server whose tools are the upstream's tools, filtered and gated by the Guard.

The agent connects to this server as if it were the upstream. Only tools are proxied: the upstream's
resources and prompts are not exposed, since nothing reviews them yet.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import mcp_types as types
from mcp import Client, MCPError
from mcp.server.lowlevel import Server

from . import __version__
from .config import GuardConfig
from .guard import Guard
from .lock import read_lock
from .mandate import load_mandate, public_key_from_text

audit_log = logging.getLogger("pix_agent_guard.audit")

GUARD_NOTE = (
    "These tools pass through pix-agent-guard. A call it blocks returns an error that starts with "
    "'blocked by pix-agent-guard'; do not retry it or look for another way to do the same thing. "
    "Tell the user what was blocked and why.\n\n"
)


async def list_all_tools(upstream: Client) -> list[types.Tool]:
    tools: list[types.Tool] = []
    cursor: str | None = None
    while True:
        page = await upstream.list_tools(cursor=cursor)
        tools.extend(page.tools)
        cursor = page.next_cursor
        if not cursor:
            return tools


def blocked_result(reason: str) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=f"blocked by pix-agent-guard: {reason}")], is_error=True
    )


def audit(event: str, **fields: Any) -> None:
    # Argument values are never logged: they carry CPF/CNPJ, e-mails and Pix keys.
    audit_log.info(json.dumps({"event": event, **fields}, ensure_ascii=False, sort_keys=True))


def utc_now() -> datetime:
    return datetime.now(UTC)


async def build_guard(config: GuardConfig, upstream: Client) -> Guard:
    mandate = None
    if config.mandate is not None:
        keys = {kid: public_key_from_text(pub, f"mandate.keys.{kid}") for kid, pub in config.mandate.keys.items()}
        mandate = load_mandate(config.mandate.path, keys)
    guard = Guard(config, read_lock(config.lock_path), await list_all_tools(upstream), mandate)
    startup: dict[str, Any] = {
        "exposed": {name: cls.label for name, (_, cls) in sorted(guard.exposed.items())},
        "blocked": dict(sorted(guard.blocked.items())),
        "money_out": config.money_out,
    }
    if mandate is not None:
        startup["mandate"] = {
            "id": mandate.mandate_id,
            "agent_id": mandate.agent_id,
            "key_id": mandate.key_id,
            "not_before": mandate.not_before.isoformat(),
            "expires_at": mandate.expires_at.isoformat(),
            "tools": sorted(mandate.tools),
        }
    audit("startup", **startup)
    return guard


def build_proxy(guard: Guard, upstream: Client, *, clock: Callable[[], datetime] = utc_now) -> Server[Any]:
    async def on_list_tools(_ctx: Any, _params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        return types.ListToolsResult(tools=guard.tools())

    async def on_call_tool(_ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        # One copy is both checked and forwarded, so nothing can change between the decision and the call.
        arguments = dict(params.arguments or {})
        decision = guard.decide(params.name, arguments, clock())
        audit(
            "decision",
            tool=params.name,
            tool_class=decision.tool_class.label if decision.tool_class else None,
            allowed=decision.allowed,
            reason=decision.reason,
            mandate_id=decision.mandate_id,
            arg_keys=sorted(arguments),
        )
        if not decision.allowed:
            return blocked_result(decision.reason)
        try:
            return await upstream.call_tool(params.name, arguments)
        except MCPError as e:
            audit("upstream_error", tool=params.name, code=e.code)
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"upstream error: {e.message}")], is_error=True
            )

    return Server(
        "pix-agent-guard",
        version=__version__,
        title="pix-agent-guard",
        instructions=GUARD_NOTE + (upstream.instructions or ""),
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
