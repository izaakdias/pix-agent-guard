"""Mandate enforcement for one money_out call: may it go through, given what was already spent?

`MandatePolicy.authorize` checks and records in one synchronous step. The proxy runs on one asyncio
event loop, and there is no `await` between the check and the record, so two calls cannot both see
the same remaining budget. That holds for one process only; the Postgres ledger (milestone 3) gives
the same guarantee across processes and restarts.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from fnmatch import fnmatchcase
from typing import Any

from .config import MoneyArgs
from .mandate import Mandate


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reason: str


class SpendTracker:
    """What this guard process has let through, per tool, local day and local month.

    It counts every call the guard forwarded, not only those the upstream confirmed: a refund that
    timed out may still have happened. Counting too much is safe; counting too little is not.
    In memory, so it starts from zero when the guard restarts (fixed by the ledger in milestone 3).
    """

    def __init__(self) -> None:
        self.day_cents: dict[tuple[str, date], int] = defaultdict(int)
        self.day_calls: dict[tuple[str, date], int] = defaultdict(int)
        self.month_cents: dict[tuple[str, int, int], int] = defaultdict(int)

    def record(self, tool: str, local: datetime, amount: int) -> None:
        self.day_cents[tool, local.date()] += amount
        self.day_calls[tool, local.date()] += 1
        self.month_cents[tool, local.year, local.month] += amount


class MandatePolicy:
    def __init__(
        self, mandate: Mandate, money_args: Mapping[str, MoneyArgs], revoked: frozenset[str] | None = None
    ) -> None:
        self.mandate = mandate
        self.money_args = money_args
        self.revoked = revoked or frozenset()
        self.spent = SpendTracker()

    def authorize(self, tool: str, arguments: Mapping[str, Any], now: datetime) -> Verdict:
        verdict = self.evaluate(tool, arguments, now)
        if verdict.allowed:
            local = now.astimezone(self.mandate.timezone)
            self.spent.record(tool, local, arguments[self.money_args[tool].amount])
        return verdict

    def evaluate(self, tool: str, arguments: Mapping[str, Any], now: datetime) -> Verdict:
        """Pure check, no recording. The order puts the cheapest, least revealing reasons first."""
        m = self.mandate
        if m.mandate_id in self.revoked:
            return Verdict(False, f"mandate {m.mandate_id} was revoked")
        if now < m.not_before:
            return Verdict(False, f"mandate {m.mandate_id} is not valid yet")
        if now >= m.expires_at:
            return Verdict(False, f"mandate {m.mandate_id} has expired")
        rule = m.tools.get(tool)
        if rule is None:
            return Verdict(False, f"mandate {m.mandate_id} does not allow {tool}")

        args = self.money_args[tool]
        amount = arguments.get(args.amount)
        # Exactly an int: no strings, floats or booleans that a lenient upstream might coerce into a
        # different number than the one checked here. Omitting the amount is refused too, because some
        # tools (create_refund among them) then default to the whole charge, an amount the guard never saw.
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
            return Verdict(False, f"pass `{args.amount}` explicitly, as a positive integer number of centavos")
        if amount > rule.max_per_call_cents:
            return Verdict(False, f"the amount is above this agent's limit per call ({_brl(rule.max_per_call_cents)})")

        if not rule.any_target:
            target = arguments.get(args.target) if args.target else None
            if not isinstance(target, str) or not any(fnmatchcase(target, p) for p in rule.targets):
                return Verdict(False, f"`{args.target}` is not one this agent may act on")

        local = now.astimezone(m.timezone)
        day = (tool, local.date())
        if rule.max_calls_per_day is not None and self.spent.day_calls[day] + 1 > rule.max_calls_per_day:
            return Verdict(False, f"this agent already made {rule.max_calls_per_day} such calls today")
        if self.spent.day_cents[day] + amount > rule.max_per_day_cents:
            return Verdict(False, f"this would go over the agent's daily limit ({_brl(rule.max_per_day_cents)})")
        if (
            rule.max_per_month_cents is not None
            and self.spent.month_cents[tool, local.year, local.month] + amount > rule.max_per_month_cents
        ):
            return Verdict(False, f"this would go over the agent's monthly limit ({_brl(rule.max_per_month_cents)})")
        return Verdict(True, f"within mandate {m.mandate_id}")


def _brl(cents: int) -> str:
    reais, centavos = divmod(cents, 100)
    return f"R$ {reais:,}".replace(",", ".") + f",{centavos:02d}"
