"""The ledger contract, run against the in-memory ledger and, when a database is available, Postgres."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta

import anyio
import pytest

from pix_agent_guard.ledger import MemoryLedger, PostgresLedger
from pix_agent_guard.policy import SpendRequest, Usage, Verdict, check_budget

from .conftest import DATABASE_URL, make_mandate, needs_postgres

RULE = make_mandate(max_calls_per_day=None, max_per_month_cents=8000).tools["create_refund"]
DAY = date(2026, 12, 21)
AT = datetime(2026, 12, 21, 13, 0, tzinfo=UTC)


def request(agent: str, amount: int = 1000, key: str | None = None, day: date = DAY, at: datetime = AT):
    return SpendRequest(
        agent_id=agent,
        mandate_id="m-test",
        tool="create_refund",
        amount=amount,
        key=key or f"k-{uuid.uuid4().hex}",
        target_hash=None,
        local_day=day,
        local_month=day.replace(day=1),
        at=at,
        rule=RULE,
    )


def budget(req: SpendRequest):
    return lambda usage: check_budget(req.rule, req.amount, usage)


async def reserve(ledger, req: SpendRequest):
    return await ledger.reserve(req, budget(req))


@pytest.fixture(params=["memory", pytest.param("postgres", marks=needs_postgres)])
async def ledger(request):
    if request.param == "memory":
        yield MemoryLedger()
    else:
        pg = await PostgresLedger.connect(DATABASE_URL)
        yield pg
        await pg.aclose()


@pytest.fixture
def agent() -> str:
    return f"agent-{uuid.uuid4().hex[:12]}"


async def test_reserve_counts_until_the_daily_limit(ledger, agent):
    results = [(await reserve(ledger, request(agent, 2000))).verdict.allowed for _ in range(3)]
    assert results == [True, True, False]  # 2000 + 2000 + 2000 > 5000
    assert await ledger.usage(agent, "create_refund", DAY, DAY.replace(day=1)) == Usage(4000, 2, 4000)


async def test_a_key_is_used_once(ledger, agent):
    first = await reserve(ledger, request(agent, key="r-1"))
    again = await reserve(ledger, request(agent, key="r-1"))
    assert first.verdict.allowed and not again.verdict.allowed and "already used" in again.verdict.reason
    # The same key for another agent is a different entry.
    assert (await reserve(ledger, request(f"{agent}-b", key="r-1"))).verdict.allowed


async def test_refused_reservations_leave_no_entry(ledger, agent):
    assert not (await reserve(ledger, request(agent, 6000))).verdict.allowed
    assert await ledger.usage(agent, "create_refund", DAY, DAY.replace(day=1)) == Usage()


async def test_states_and_what_counts(ledger, agent):
    ids = [(await reserve(ledger, request(agent, 1000))).entry_id for _ in range(4)]
    await ledger.settle(ids[0], "committed")
    await ledger.settle(ids[1], "unknown")
    await ledger.settle(ids[2], "unknown")
    # ids[3] stays reserved, as if the guard died during the call.
    assert await ledger.resolve(ids[2], "released")
    assert not await ledger.resolve(ids[0], "released")  # a committed entry is final
    await ledger.settle(ids[0], "unknown")  # settle only moves a reserved entry
    usage = await ledger.usage(agent, "create_refund", DAY, DAY.replace(day=1))
    assert usage == Usage(3000, 3, 3000)  # committed + unknown + reserved; released gives budget back
    pending = await ledger.pending(agent, AT + timedelta(seconds=1))
    assert sorted((e.entry_id, e.state) for e in pending) == [(ids[1], "unknown"), (ids[3], "reserved")]
    assert await ledger.pending(agent, AT) == []  # created_before is strict


async def test_month_spans_days(ledger, agent):
    for day in (date(2026, 12, 21), date(2026, 12, 22)):
        assert (await reserve(ledger, request(agent, 4000, day=day))).verdict.allowed
    refused = await reserve(ledger, request(agent, 1000, day=date(2026, 12, 23)))
    assert not refused.verdict.allowed and "monthly limit" in refused.verdict.reason


@needs_postgres
async def test_parallel_reservations_from_two_ledgers_never_overspend(agent):
    # Two pools are two guard processes as far as Postgres can tell.
    a, b = await PostgresLedger.connect(DATABASE_URL), await PostgresLedger.connect(DATABASE_URL)
    verdicts: list[Verdict] = []
    try:

        async def one(ledger) -> None:
            verdicts.append((await reserve(ledger, request(agent, 1000))).verdict)

        async with anyio.create_task_group() as tg:
            for i in range(50):
                tg.start_soon(one, a if i % 2 else b)
    finally:
        await a.aclose()
        await b.aclose()
    assert sum(v.allowed for v in verdicts) == 5  # R$ 50,00 / R$ 10,00
    check = await PostgresLedger.connect(DATABASE_URL)
    try:
        assert await check.usage(agent, "create_refund", DAY, DAY.replace(day=1)) == Usage(5000, 5, 5000)
    finally:
        await check.aclose()


@needs_postgres
async def test_spending_survives_a_restart(agent):
    first = await PostgresLedger.connect(DATABASE_URL)
    assert (await reserve(first, request(agent, 4000))).verdict.allowed
    await first.aclose()
    second = await PostgresLedger.connect(DATABASE_URL)
    try:
        assert not (await reserve(second, request(agent, 2000))).verdict.allowed
    finally:
        await second.aclose()


@needs_postgres
async def test_guards_starting_together_create_the_schema_once():
    ledgers = []

    async def start() -> None:
        ledgers.append(await PostgresLedger.connect(DATABASE_URL))

    async with anyio.create_task_group() as tg:
        for _ in range(4):
            tg.start_soon(start)
    for ledger in ledgers:
        await ledger.aclose()
    assert len(ledgers) == 4
