"""The MCP side: an MCP server whose tools are the upstream's tools, filtered and gated by the Guard.

The agent connects to this server as if it were the upstream. Only tools are proxied: the upstream's
resources and prompts are not exposed, since nothing reviews them yet.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import mcp_types as types
from mcp import Client, MCPError
from mcp.server.lowlevel import Server

from . import __version__
from .config import GuardConfig
from .guard import Guard
from .lock import read_lock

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


async def build_guard(config: GuardConfig, upstream: Client) -> Guard:
    guard = Guard(config, read_lock(config.lock_path), await list_all_tools(upstream))
    audit(
        "startup",
        exposed={name: cls.label for name, (_, cls) in sorted(guard.exposed.items())},
        blocked=dict(sorted(guard.blocked.items())),
    )
    return guard


def build_proxy(guard: Guard, upstream: Client) -> Server[Any]:
    async def on_list_tools(_ctx: Any, _params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        return types.ListToolsResult(tools=guard.tools())

    async def on_call_tool(_ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        decision = guard.decide(params.name)
        arg_keys = sorted((params.arguments or {}).keys())
        audit(
            "decision",
            tool=params.name,
            tool_class=decision.tool_class.label if decision.tool_class else None,
            allowed=decision.allowed,
            reason=decision.reason,
            arg_keys=arg_keys,
        )
        if not decision.allowed:
            return blocked_result(decision.reason)
        try:
            return await upstream.call_tool(params.name, params.arguments or {})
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
