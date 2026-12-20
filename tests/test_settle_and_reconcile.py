"""After the upstream answers: settling ledger entries, and reconciling the ones whose outcome is unknown."""

from __future__ import annotations

import logging
from datetime import timedelta

from pix_agent_guard.ledger import MemoryLedger
from pix_agent_guard.policy import GENERATED_KEY_PREFIX
from pix_agent_guard.reconcile import reconcile

from .conftest import NOON_ISH, guarded, make_mandate
from .test_proxy import text

LATER = NOON_ISH + timedelta(minutes=30)


def states(ledger: MemoryLedger) -> list[str]:
    return [r.entry.state for r in ledger.rows]


async def test_success_commits_and_the_generated_key_reaches_woovi(mandate_config, upstream_server, fake):
    ledger = MemoryLedger()
    async with guarded(
        mandate_config, upstream_server, mandate=make_mandate(), clock=lambda: NOON_ISH, ledger=ledger
    ) as (
        agent,
        _,
    ):
        result = await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 1000})
    assert not result.is_error, text(result)
    assert states(ledger) == ["committed"]
    key = ledger.rows[0].entry.key
    assert key.startswith(GENERATED_KEY_PREFIX) and fake.refunds[0]["correlationID"] == key


async def test_upstream_error_leaves_the_spend_counted_as_unknown(mandate_config, upstream_server, fake):
    ledger = MemoryLedger()
    fake.fail_next(400)  # Woovi refuses the refund
    async with guarded(
        mandate_config, upstream_server, mandate=make_mandate(), clock=lambda: NOON_ISH, ledger=ledger
    ) as (
        agent,
        _,
    ):
        result = await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 3000})
        # Still counted: R$ 30,00 + R$ 30,00 would pass the R$ 50,00 daily limit.
        second = await agent.call_tool("create_refund", {"charge_id": "order-1002", "value_cents": 3000})
    assert result.is_error and states(ledger) == ["unknown"]
    assert second.is_error and "daily limit" in text(second)


async def test_an_idempotency_key_cannot_be_replayed(mandate_config, upstream_server, fake):
    ledger = MemoryLedger()
    call = {"charge_id": "order-1001", "value_cents": 1000, "correlation_id": "refund-ticket-42"}
    async with guarded(
        mandate_config, upstream_server, mandate=make_mandate(), clock=lambda: NOON_ISH, ledger=ledger
    ) as (
        agent,
        _,
    ):
        first = await agent.call_tool("create_refund", call)
        replay = await agent.call_tool("create_refund", call)
    assert not first.is_error and replay.is_error and "already used" in text(replay)
    assert len(fake.refunds) == 1  # the fake API does not deduplicate refunds itself, so this matters


async def run_reconcile(mandate_config, upstream_server, ledger, now):
    async with guarded(mandate_config, upstream_server, mandate=make_mandate(), clock=lambda: now, ledger=ledger) as (
        _,
        guard,
    ):
        from mcp import Client

        async with Client(upstream_server) as upstream:
            return await reconcile(guard, upstream, now)


async def test_reconcile_releases_what_never_happened_and_commits_what_did(mandate_config, upstream_server, fake):
    ledger = MemoryLedger()
    fake.fail_next(400)
    fake.fail_next(400)
    async with guarded(
        mandate_config, upstream_server, mandate=make_mandate(), clock=lambda: NOON_ISH, ledger=ledger
    ) as (
        agent,
        _,
    ):
        await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 2000})
        await agent.call_tool("create_refund", {"charge_id": "order-1002", "value_cents": 1200})
    assert states(ledger) == ["unknown", "unknown"]
    # Pretend Woovi did create the second refund before the error reached us (a lost response).
    fake.refunds.append({"correlationID": ledger.rows[1].entry.key, "value": 1200, "refundId": "ref-x"})

    outcomes = await run_reconcile(mandate_config, upstream_server, ledger, LATER)
    assert [(o.before, o.after) for o in outcomes] == [("unknown", "released"), ("unknown", "committed")]
    assert states(ledger) == ["released", "committed"]


async def test_reconcile_leaves_recent_and_inconclusive_entries(mandate_config, upstream_server, fake):
    ledger = MemoryLedger()
    fake.fail_next(400)
    async with guarded(
        mandate_config, upstream_server, mandate=make_mandate(), clock=lambda: NOON_ISH, ledger=ledger
    ) as (
        agent,
        _,
    ):
        await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 2000})

    too_soon = await run_reconcile(mandate_config, upstream_server, ledger, NOON_ISH + timedelta(minutes=5))
    assert too_soon == [] and states(ledger) == ["unknown"]

    fake.fail_next(400)  # the lookup itself fails with something that is not "not found"
    inconclusive = await run_reconcile(mandate_config, upstream_server, ledger, LATER)
    assert [o.why for o in inconclusive] == ["lookup inconclusive"] and states(ledger) == ["unknown"]


class BrokenLedger(MemoryLedger):
    async def reserve(self, req, check):
        raise ConnectionError("postgresql://guard:secret@db/guard is down")


async def test_ledger_down_refuses_money_out_and_keeps_reads(mandate_config, upstream_server, fake, caplog):
    caplog.set_level(logging.INFO, logger="pix_agent_guard.audit")
    async with guarded(
        mandate_config, upstream_server, mandate=make_mandate(), clock=lambda: NOON_ISH, ledger=BrokenLedger()
    ) as (agent, _):
        refund = await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 1000})
        balance = await agent.call_tool("get_balance", {})
    assert refund.is_error and "spend ledger is unavailable" in text(refund)
    assert not balance.is_error and fake.refunds == []
    assert "ConnectionError" in caplog.text and "secret" not in caplog.text
