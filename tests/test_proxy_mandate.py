"""Mandate mode end to end, in-process: agent -> pix-agent-guard -> woovi-mcp-server -> fake Woovi API."""

from __future__ import annotations

import dataclasses

import anyio
import pytest

from pix_agent_guard.config import ConfigError, MoneyArgs, ToolClass

from .conftest import NOON_ISH, guarded, make_mandate, upstream_tools
from .test_proxy import refund_requests, text


def at(moment):
    return lambda: moment


async def test_refund_within_the_mandate_reaches_the_payment_api(mandate_config, upstream_server, fake):
    async with guarded(mandate_config, upstream_server, mandate=make_mandate(), clock=at(NOON_ISH)) as (agent, _):
        result = await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 2000})
    assert not result.is_error, text(result)
    assert [r["value"] for r in fake.refunds] == [2000]


async def test_refunds_stop_at_the_daily_limit(mandate_config, upstream_server, fake):
    async with guarded(mandate_config, upstream_server, mandate=make_mandate(), clock=at(NOON_ISH)) as (agent, _):
        results = [
            await agent.call_tool("create_refund", {"charge_id": charge, "value_cents": cents})
            for charge, cents in [("order-1001", 2000), ("order-1002", 1200), ("order-0950", 2200)]
        ]
    assert [r.is_error for r in results] == [False, False, True]
    assert "daily limit (R$ 50,00)" in text(results[2])
    assert [r["value"] for r in fake.refunds] == [2000, 1200]  # the third never reached Woovi


async def test_parallel_refunds_never_exceed_the_daily_limit(mandate_config, upstream_server, fake):
    mandate = make_mandate(max_calls_per_day=None)  # only the R$ 50,00 daily limit applies
    results = []
    async with guarded(mandate_config, upstream_server, mandate=mandate, clock=at(NOON_ISH)) as (agent, _):

        async def one(i: int) -> None:
            results.append(await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 1000}))

        async with anyio.create_task_group() as tg:
            for i in range(20):
                tg.start_soon(one, i)
    assert sum(not r.is_error for r in results) == 5
    assert len(refund_requests(fake)) == 5 and sum(r["value"] for r in fake.refunds) == 5000


async def test_expired_mandate_still_serves_read_tools(mandate_config, upstream_server, fake):
    from datetime import UTC, datetime

    async with guarded(
        mandate_config,
        upstream_server,
        mandate=make_mandate(),
        clock=at(datetime(2028, 1, 1, 3, 0, tzinfo=UTC)),  # 00:00 in Brasília
    ) as (agent, _):
        balance = await agent.call_tool("get_balance", {})
        refund = await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 100})
    assert not balance.is_error
    assert refund.is_error and "has expired" in text(refund) and fake.refunds == []


async def guard_with(config, upstream_server, mandate):
    from pix_agent_guard.guard import Guard

    return Guard(config, {}, await upstream_tools(upstream_server), mandate)


async def test_mandate_for_another_agent_is_refused(mandate_config, upstream_server):
    other = dataclasses.replace(make_mandate(), agent_id="finance-bot")
    with pytest.raises(ConfigError, match="mandate is for agent 'finance-bot', but this guard serves 'support-bot'"):
        await guard_with(mandate_config, upstream_server, other)


async def test_mandate_mode_without_a_mandate_is_refused(mandate_config, upstream_server):
    with pytest.raises(ConfigError, match="needs a verified mandate"):
        await guard_with(mandate_config, upstream_server, None)


async def test_mandate_covering_a_tool_that_is_not_money_out_is_refused(mandate_config, upstream_server):
    mandate = make_mandate()
    mandate = dataclasses.replace(mandate, tools={**mandate.tools, "create_charge": mandate.tools["create_refund"]})
    with pytest.raises(ConfigError, match="covers 'create_charge', which is not classified as money_out"):
        await guard_with(mandate_config, upstream_server, mandate)


async def test_money_args_must_name_arguments_the_tool_takes(mandate_config, upstream_server):
    config = dataclasses.replace(
        mandate_config, money_args={"create_refund": MoneyArgs(amount="amount_cents", target="charge_id")}
    )
    with pytest.raises(ConfigError, match="names 'amount_cents', which 'create_refund' does not take"):
        await guard_with(config, upstream_server, make_mandate())


async def test_limited_targets_need_a_target_argument(mandate_config, upstream_server):
    config = dataclasses.replace(mandate_config, money_args={"create_refund": MoneyArgs(amount="value_cents")})
    with pytest.raises(ConfigError, match="limits targets of 'create_refund'"):
        await guard_with(config, upstream_server, make_mandate())
    # With targets = ["*"] no target argument is needed.
    await guard_with(config, upstream_server, make_mandate(targets=["*"]))


async def test_mandate_given_in_deny_mode_is_refused(config, upstream_server):
    with pytest.raises(ConfigError, match='policy.money_out = "deny"'):
        await guard_with(config, upstream_server, make_mandate())


async def test_money_out_tool_without_a_rule_is_refused(mandate_config, upstream_server, fake):
    # A second money_out tool the mandate does not name: classified, locked, exposed, but never allowed.
    config = dataclasses.replace(
        mandate_config,
        tools={**mandate_config.tools, "create_charge": ToolClass.MONEY_OUT},
        money_args={**mandate_config.money_args, "create_charge": MoneyArgs(amount="value_cents")},
    )
    async with guarded(config, upstream_server, mandate=make_mandate(), clock=at(NOON_ISH)) as (agent, _):
        result = await agent.call_tool("create_charge", {"value_cents": 100, "correlation_id": "x-1"})
    assert result.is_error and "does not allow create_charge" in text(result)
