"""The proxy end to end, in-process: agent client -> pix-agent-guard -> woovi-mcp-server -> fake Woovi API."""

from __future__ import annotations

import dataclasses
import json
import logging

import pytest
from mcp import Client

from pix_agent_guard.config import ConfigError, ToolClass
from pix_agent_guard.guard import Guard
from pix_agent_guard.lock import fingerprint

from .conftest import guarded, upstream_tools


def text(result) -> str:
    return result.content[0].text


def refund_requests(fake) -> list:
    # Woovi refunds are POST /api/v1/charge/{id}/refund
    return [r for r in fake.requests if r.method == "POST" and r.url.path.endswith("/refund")]


async def test_refund_request_filter_sees_a_direct_refund(upstream_server, fake):
    # Control for the next test: without the guard, the same call does reach the refund endpoint.
    async with Client(upstream_server) as direct:
        result = await direct.call_tool("create_refund", {"charge_id": "order-1001"})
    assert not result.is_error, text(result)
    assert len(refund_requests(fake)) == 1 and len(fake.refunds) == 1


async def test_exposes_every_classified_and_locked_tool(config, upstream_server):
    async with guarded(config, upstream_server) as (agent, _):
        listed = {t.name for t in (await agent.list_tools()).tools}
    assert listed == set(config.tools)


async def test_read_tool_passes_through_unchanged(config, upstream_server):
    async with Client(upstream_server) as direct:
        expected = await direct.call_tool("get_balance", {})
    async with guarded(config, upstream_server) as (agent, _):
        result = await agent.call_tool("get_balance", {})
    assert not result.is_error

    def without_cache_info(r):  # the second call is served from the upstream's balance cache
        return {k: v for k, v in r.structured_content.items() if k != "cache"}

    assert without_cache_info(result) == without_cache_info(expected)


async def test_write_tool_reaches_the_upstream(config, upstream_server, fake):
    before = len(fake.charges)
    async with guarded(config, upstream_server) as (agent, _):
        result = await agent.call_tool("create_charge", {"value_cents": 1500, "correlation_id": "order-2001"})
    assert not result.is_error, text(result)
    assert len(fake.charges) == before + 1


async def test_refund_is_blocked_before_it_reaches_the_payment_api(config, upstream_server, fake):
    async with guarded(config, upstream_server) as (agent, _):
        result = await agent.call_tool("create_refund", {"charge_id": "order-1001"})
    assert result.is_error
    assert text(result).startswith("blocked by pix-agent-guard: the tool moves money")
    assert fake.refunds == [] and refund_requests(fake) == []


async def test_unclassified_tool_is_hidden_and_refused(config, upstream_server, fake):
    tools = {k: v for k, v in config.tools.items() if k != "list_webhook_events"}
    config = dataclasses.replace(config, tools=tools)
    async with guarded(config, upstream_server) as (agent, guard):
        listed = {t.name for t in (await agent.list_tools()).tools}
        result = await agent.call_tool("list_webhook_events", {})
    assert "list_webhook_events" not in listed
    assert guard.unclassified == ["list_webhook_events"]
    assert result.is_error and "not classified" in text(result)


async def test_unknown_tool_is_refused(config, upstream_server):
    async with guarded(config, upstream_server) as (agent, _):
        result = await agent.call_tool("send_pix", {"key": "attacker@example.com", "value_cents": 500000})
    assert result.is_error and "no such tool" in text(result)


async def test_tool_whose_definition_changed_is_hidden_and_refused(config, upstream_server):
    async with guarded(config, upstream_server) as (_, guard):
        lock = {n: fingerprint(guard.exposed[n][0]) for n in config.tools}
    lock["get_balance"] = "sha256:" + "0" * 64  # what an operator reviewed is not what the upstream now serves
    async with guarded(config, upstream_server, lock=lock) as (agent, _):
        listed = {t.name for t in (await agent.list_tools()).tools}
        result = await agent.call_tool("get_balance", {})
    assert "get_balance" not in listed
    assert result.is_error and "definition changed" in text(result)


async def test_tool_missing_from_the_lock_is_refused(config, upstream_server):
    async with guarded(config, upstream_server) as (_, guard):
        lock = {n: fingerprint(guard.exposed[n][0]) for n in config.tools if n != "get_charge"}
    async with guarded(config, upstream_server, lock=lock) as (agent, _):
        result = await agent.call_tool("get_charge", {"charge_id": "order-1001"})
    assert result.is_error and "no fingerprint" in text(result)


@pytest.mark.parametrize(("tool", "weaker"), [("create_refund", ToolClass.READ), ("create_charge", ToolClass.READ)])
async def test_config_weaker_than_the_upstreams_own_annotation_is_refused(config, upstream_server, tool, weaker):
    config = dataclasses.replace(config, tools={**config.tools, tool: weaker})
    tools = await upstream_tools(upstream_server)
    with pytest.raises(ConfigError, match=f"tool '{tool}' is classified as read"):
        Guard(config, {}, tools)


async def test_config_stricter_than_the_annotation_is_fine(config, upstream_server, fake):
    config = dataclasses.replace(config, tools={**config.tools, "get_balance": ToolClass.MONEY_OUT})
    async with guarded(config, upstream_server) as (agent, _):
        result = await agent.call_tool("get_balance", {})
    assert result.is_error and "moves money" in text(result)


async def test_classified_tool_the_upstream_no_longer_offers_is_refused(config, upstream_server):
    config = dataclasses.replace(config, tools={**config.tools, "create_payout": ToolClass.MONEY_OUT})
    tools = await upstream_tools(upstream_server)
    with pytest.raises(ConfigError, match="not offered by the upstream: create_payout"):
        Guard(config, {}, tools)


async def test_audit_log_records_decisions_without_argument_values(config, upstream_server, caplog):
    caplog.set_level(logging.INFO, logger="pix_agent_guard.audit")
    async with guarded(config, upstream_server) as (agent, _):
        await agent.call_tool(
            "create_customer", {"name": "Maria Silva", "tax_id": "529.982.247-25", "email": "maria@example.com"}
        )
        await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 4590})
    events = [json.loads(r.getMessage()) for r in caplog.records if r.name == "pix_agent_guard.audit"]
    assert [(e["tool"], e["allowed"]) for e in events] == [("create_customer", True), ("create_refund", False)]
    assert events[1]["arg_keys"] == ["charge_id", "value_cents"]
    assert "529" not in caplog.text and "maria@" not in caplog.text and "4590" not in caplog.text


async def test_agent_is_told_how_to_treat_a_block(config, upstream_server):
    async with guarded(config, upstream_server) as (agent, _):
        assert agent.instructions.startswith("These tools pass through pix-agent-guard")
        assert "Woovi" in agent.instructions  # the upstream's own instructions follow
