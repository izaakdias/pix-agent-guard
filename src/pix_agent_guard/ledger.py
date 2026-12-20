"""The spend ledger: every money_out call the guard lets through, and what became of it.

An entry moves through these states:

    reserved  → committed   the upstream returned a result
              → unknown     the upstream returned an error, or the call failed: money may have moved
    reserved / unknown → committed or released, by `reconcile`, after looking the key up upstream

Every state but `released` counts against the budget. Counting too much is safe; counting too little
is not, so only a lookup that proves the call did nothing gives budget back.

The budget check and the new entry are one atomic step: in memory because no `await` separates them,
in Postgres because they run in one transaction holding a lock for this agent and tool.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol

from .config import ConfigError, GuardConfig
from .policy import SpendRequest, Usage, Verdict

State = Literal["reserved", "committed", "unknown", "released"]
COUNTED: tuple[State, ...] = ("reserved", "committed", "unknown")


@dataclass(frozen=True)
class Reservation:
    verdict: Verdict
    entry_id: int | None = None


@dataclass(frozen=True)
class Entry:
    entry_id: int
    tool: str
    key: str
    amount: int
    state: State
    created_at: datetime


class Ledger(Protocol):
    kind: str

    async def reserve(self, req: SpendRequest, check: Callable[[Usage], Verdict]) -> Reservation: ...
    async def settle(self, entry_id: int, state: Literal["committed", "unknown"]) -> None: ...
    async def resolve(self, entry_id: int, state: Literal["committed", "released"]) -> bool: ...
    async def pending(self, agent_id: str, created_before: datetime) -> list[Entry]: ...
    async def usage(self, agent_id: str, tool: str, local_day: Any, local_month: Any) -> Usage: ...
    async def aclose(self) -> None: ...


def key_used(key: str) -> Verdict:
    return Verdict(
        False, f"idempotency key {key!r} was already used; check that call's outcome instead of repeating it"
    )


# ------------------------------------------------------------------------------------------ memory


@dataclass
class _Row:
    entry: Entry
    agent_id: str
    local_day: Any
    local_month: Any


@dataclass
class MemoryLedger:
    """For a single guard process, and for tests. Forgets everything when the process ends."""

    kind: str = "memory"
    rows: list[_Row] = field(default_factory=list)

    def reserve_now(self, req: SpendRequest, check: Callable[[Usage], Verdict]) -> Reservation:
        # Synchronous on purpose: no task switch can happen between the check and the append.
        if any(r.agent_id == req.agent_id and r.entry.tool == req.tool and r.entry.key == req.key for r in self.rows):
            return Reservation(key_used(req.key))
        verdict = check(self._usage(req.agent_id, req.tool, req.local_day, req.local_month))
        if not verdict.allowed:
            return Reservation(verdict)
        entry = Entry(len(self.rows) + 1, req.tool, req.key, req.amount, "reserved", req.at)
        self.rows.append(_Row(entry, req.agent_id, req.local_day, req.local_month))
        return Reservation(verdict, entry.entry_id)

    async def reserve(self, req: SpendRequest, check: Callable[[Usage], Verdict]) -> Reservation:
        return self.reserve_now(req, check)

    def _usage(self, agent_id: str, tool: str, local_day: Any, local_month: Any) -> Usage:
        rows = [r for r in self.rows if r.agent_id == agent_id and r.entry.tool == tool and r.entry.state in COUNTED]
        day = [r for r in rows if r.local_day == local_day]
        return Usage(
            day_cents=sum(r.entry.amount for r in day),
            day_calls=len(day),
            month_cents=sum(r.entry.amount for r in rows if r.local_month == local_month),
        )

    async def usage(self, agent_id: str, tool: str, local_day: Any, local_month: Any) -> Usage:
        return self._usage(agent_id, tool, local_day, local_month)

    def _set(self, entry_id: int, state: State, allowed_from: tuple[State, ...]) -> bool:
        row = self.rows[entry_id - 1]
        if row.entry.state not in allowed_from:
            return False
        row.entry = Entry(**{**row.entry.__dict__, "state": state})
        return True

    async def settle(self, entry_id: int, state: Literal["committed", "unknown"]) -> None:
        self._set(entry_id, state, ("reserved",))

    async def resolve(self, entry_id: int, state: Literal["committed", "released"]) -> bool:
        return self._set(entry_id, state, ("reserved", "unknown"))

    async def pending(self, agent_id: str, created_before: datetime) -> list[Entry]:
        return [
            r.entry
            for r in self.rows
            if r.agent_id == agent_id
            and r.entry.state in ("reserved", "unknown")
            and r.entry.created_at < created_before
        ]

    async def aclose(self) -> None:
        return None


# ---------------------------------------------------------------------------------------- postgres

SCHEMA = """
CREATE TABLE IF NOT EXISTS pix_guard_spend (
    id            bigserial PRIMARY KEY,
    agent_id      text        NOT NULL,
    tool          text        NOT NULL,
    mandate_id    text        NOT NULL,
    idem_key      text        NOT NULL,
    amount_cents  bigint      NOT NULL CHECK (amount_cents > 0),
    target_hash   text,
    local_day     date        NOT NULL,
    local_month   date        NOT NULL,
    state         text        NOT NULL CHECK (state IN ('reserved', 'committed', 'unknown', 'released')),
    created_at    timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (agent_id, tool, idem_key)
);
CREATE INDEX IF NOT EXISTS pix_guard_spend_month ON pix_guard_spend (agent_id, tool, local_month);
CREATE INDEX IF NOT EXISTS pix_guard_spend_open ON pix_guard_spend (agent_id, state)
    WHERE state IN ('reserved', 'unknown');
"""

# Any fixed number: two guards starting at once must not both run CREATE TABLE IF NOT EXISTS, which
# can fail with a duplicate-type error when it races.
_SCHEMA_LOCK = 7_310_052_026

_USAGE = """
SELECT coalesce(sum(amount_cents) FILTER (WHERE local_day = %(day)s), 0),
       count(*)                   FILTER (WHERE local_day = %(day)s),
       coalesce(sum(amount_cents), 0)
  FROM pix_guard_spend
 WHERE agent_id = %(agent)s AND tool = %(tool)s AND local_month = %(month)s
   AND state IN ('reserved', 'committed', 'unknown')
"""


class PostgresLedger:
    kind = "postgres"

    def __init__(self, pool: Any) -> None:
        self.pool = pool

    @classmethod
    async def connect(cls, url: str, *, max_size: int = 10) -> PostgresLedger:
        from psycopg_pool import AsyncConnectionPool

        # A pool, not one shared connection: two tasks opening a transaction on the same connection
        # would silently nest into savepoints, and the lock would not separate them.
        pool = AsyncConnectionPool(url, min_size=1, max_size=max_size, open=False, kwargs={"autocommit": True})
        await pool.open(wait=True, timeout=15)
        ledger = cls(pool)
        async with pool.connection() as conn, conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock(%s)", (_SCHEMA_LOCK,))
            await conn.execute(SCHEMA)
        return ledger

    async def reserve(self, req: SpendRequest, check: Callable[[Usage], Verdict]) -> Reservation:
        async with self.pool.connection() as conn, conn.transaction():
            # Serialize money_out calls of one agent and tool, in every guard process. Row locks
            # (SELECT ... FOR UPDATE) would not do: before the first call of the day there is no row to
            # lock. The two-key form takes one hash per value, so no separator can make two different
            # (agent, tool) pairs collide by construction; a hash collision only makes them wait.
            await conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))", (req.agent_id, req.tool))
            cur = await conn.execute(
                "SELECT 1 FROM pix_guard_spend WHERE agent_id = %s AND tool = %s AND idem_key = %s",
                (req.agent_id, req.tool, req.key),
            )
            if await cur.fetchone():
                return Reservation(key_used(req.key))
            cur = await conn.execute(
                _USAGE, {"agent": req.agent_id, "tool": req.tool, "day": req.local_day, "month": req.local_month}
            )
            day_cents, day_calls, month_cents = await cur.fetchone()
            verdict = check(Usage(int(day_cents), int(day_calls), int(month_cents)))
            if not verdict.allowed:
                return Reservation(verdict)
            cur = await conn.execute(
                """INSERT INTO pix_guard_spend (agent_id, tool, mandate_id, idem_key, amount_cents, target_hash,
                                                local_day, local_month, state, created_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'reserved', %s) RETURNING id""",
                (
                    req.agent_id,
                    req.tool,
                    req.mandate_id,
                    req.key,
                    req.amount,
                    req.target_hash,
                    req.local_day,
                    req.local_month,
                    req.at,
                ),
            )
            (entry_id,) = await cur.fetchone()
            return Reservation(verdict, entry_id)

    async def usage(self, agent_id: str, tool: str, local_day: Any, local_month: Any) -> Usage:
        async with self.pool.connection() as conn:
            cur = await conn.execute(_USAGE, {"agent": agent_id, "tool": tool, "day": local_day, "month": local_month})
            day_cents, day_calls, month_cents = await cur.fetchone()
            return Usage(int(day_cents), int(day_calls), int(month_cents))

    async def _set(self, entry_id: int, state: State, allowed_from: tuple[State, ...]) -> bool:
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                "UPDATE pix_guard_spend SET state = %s, updated_at = now() WHERE id = %s AND state = ANY(%s)",
                (state, entry_id, list(allowed_from)),
            )
            return cur.rowcount == 1

    async def settle(self, entry_id: int, state: Literal["committed", "unknown"]) -> None:
        await self._set(entry_id, state, ("reserved",))

    async def resolve(self, entry_id: int, state: Literal["committed", "released"]) -> bool:
        return await self._set(entry_id, state, ("reserved", "unknown"))

    async def pending(self, agent_id: str, created_before: datetime) -> list[Entry]:
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                """SELECT id, tool, idem_key, amount_cents, state, created_at FROM pix_guard_spend
                    WHERE agent_id = %s AND state IN ('reserved', 'unknown') AND created_at < %s ORDER BY id""",
                (agent_id, created_before),
            )
            return [Entry(row[0], row[1], row[2], int(row[3]), row[4], row[5]) for row in await cur.fetchall()]

    async def aclose(self) -> None:
        await self.pool.close()


async def open_ledger(config: GuardConfig) -> Ledger:
    if config.ledger_url_env is None:
        return MemoryLedger()
    url = os.environ.get(config.ledger_url_env)
    if not url:
        raise ConfigError(f"[ledger] reads the database URL from ${config.ledger_url_env}, which is not set")
    try:
        return await PostgresLedger.connect(url)
    except ImportError as e:
        raise ConfigError('the Postgres ledger needs: pip install "pix-agent-guard[postgres]"') from e
    except Exception as e:  # psycopg_pool.PoolTimeout and friends: the database is not reachable
        # The URL may hold a password, so it is not repeated in the message.
        raise ConfigError(
            f"cannot connect to the ledger database from ${config.ledger_url_env}: {type(e).__name__}"
        ) from e
