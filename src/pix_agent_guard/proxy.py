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
from .ledger import Ledger
from .lock import read_lock
from .mandate import load_mandate, public_key_from_text

audit_log = logging.getLogger("pix_agent_guard.audit")

GUARD_NOTE = (
    "These tools pass through pix-agent-guard. A call it blocks returns an error that starts with "
    "'blocked by pix-agent-guard'; do not retry it or look for another way to do the same thing. "
    "Tell the user what was blocked and why. A call that starts with 'held by pix-agent-guard' is "
    "waiting for a person's approval: tell the user, and repeat exactly the same call only after they "
    "say it was approved.\n\n"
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


def blocked_result(reason: str, *, held: bool = False) -> types.CallToolResult:
    prefix = "held by pix-agent-guard for approval" if held else "blocked by pix-agent-guard"
    return types.CallToolResult(content=[types.TextContent(type="text", text=f"{prefix}: {reason}")], is_error=True)


def audit(event: str, **fields: Any) -> None:
    # Argument values are never logged: they carry CPF/CNPJ, e-mails and Pix keys.
    audit_log.info(json.dumps({"event": event, **fields}, ensure_ascii=False, sort_keys=True))


def utc_now() -> datetime:
    return datetime.now(UTC)


async def build_guard(config: GuardConfig, upstream: Client, ledger: Ledger | None = None) -> Guard:
    mandate = None
    if config.mandate is not None:
        keys = {kid: public_key_from_text(pub, f"mandate.keys.{kid}") for kid, pub in config.mandate.keys.items()}
        mandate = load_mandate(config.mandate.path, keys)
    guard = Guard(config, read_lock(config.lock_path), await list_all_tools(upstream), mandate, ledger)
    startup: dict[str, Any] = {
        "exposed": {name: cls.label for name, (_, cls) in sorted(guard.exposed.items())},
        "blocked": dict(sorted(guard.blocked.items())),
        "money_out": config.money_out,
        "ledger": guard.ledger.kind,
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
        try:
            decision = await guard.decide(params.name, arguments, clock())
        except Exception as e:
            # Most likely the ledger database is down. Without it the budget cannot be checked, so the
            # call is refused (fail closed), and the error's type is logged, never its message, which
            # may carry a connection string.
            audit("ledger_error", tool=params.name, error=type(e).__name__)
            return blocked_result("the spend ledger is unavailable, so no money-moving call can be checked")
        try:
            audit(
                "decision",
                tool=params.name,
                tool_class=decision.tool_class.label if decision.tool_class else None,
                allowed=decision.allowed,
                held=decision.held,
                reason=decision.reason,
                mandate_id=decision.mandate_id,
                entry_id=decision.entry_id,
                approval_id=decision.approval_id,
                arg_keys=sorted(arguments),
            )
        except Exception as e:
            # Nothing goes through unrecorded. The call was never forwarded, so its entry is released.
            if decision.entry_id is not None:
                await guard.ledger.resolve(decision.entry_id, "released")
            logging.getLogger(__name__).error("audit log not writable: %s", type(e).__name__)
            return blocked_result("the audit log cannot be written, so no call goes through")
        if not decision.allowed:
            return blocked_result(decision.reason, held=decision.held)
        try:
            result = await upstream.call_tool(params.name, arguments)
        except MCPError as e:
            await settle(decision.entry_id, "unknown")
            audit("upstream_error", tool=params.name, code=e.code, entry_id=decision.entry_id)
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"upstream error: {e.message}")], is_error=True
            )
        except BaseException:
            # Cancelled or the connection broke: the call may or may not have reached the payment API.
            await settle(decision.entry_id, "unknown")
            raise
        # A tool error may still have moved money (a timeout after the refund was created), so it
        # stays counted until `reconcile` proves otherwise.
        await settle(decision.entry_id, "unknown" if result.is_error else "committed")
        return result

    async def settle(entry_id: int | None, state: Any) -> None:
        if entry_id is None:
            return
        await guard.ledger.settle(entry_id, state)
        audit("settled", entry_id=entry_id, state=state)

    return Server(
        "pix-agent-guard",
        version=__version__,
        title="pix-agent-guard",
        instructions=GUARD_NOTE + (upstream.instructions or ""),
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
