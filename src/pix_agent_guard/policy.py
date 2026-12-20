"""Mandate enforcement for one money_out call, in two parts.

`MandatePolicy.precheck` looks only at the call and the mandate: validity, amount, target, and the
idempotency key. It needs no state. `check_budget` compares the amount with what was already spent;
the ledger runs it while it holds the lock for this agent and tool, so the check and the record are
one step (see ledger.py).
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from datetime import date, datetime
from fnmatch import fnmatchcase
from typing import Any

from .config import MoneyArgs
from .mandate import Mandate, ToolRule

GENERATED_KEY_PREFIX = "pag-"  # keys the guard generates; easy to find in the upstream's records
MAX_KEY_LENGTH = 64


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reason: str


@dataclass(frozen=True)
class Usage:
    """What was already counted against an agent's budget for one tool."""

    day_cents: int = 0
    day_calls: int = 0
    month_cents: int = 0


@dataclass(frozen=True)
class SpendRequest:
    agent_id: str
    mandate_id: str
    tool: str
    amount: int
    key: str  # idempotency key: one key, one forwarded call
    target_hash: str | None  # a hash, not the target: for some tools the target is a Pix key (personal data)
    local_day: date
    local_month: date  # first day of the month, in the mandate's timezone
    at: datetime
    rule: ToolRule
    needs_approval: bool = False


class MandatePolicy:
    def __init__(
        self, mandate: Mandate, money_args: Mapping[str, MoneyArgs], revoked: frozenset[str] | None = None
    ) -> None:
        self.mandate = mandate
        self.money_args = money_args
        self.revoked = revoked or frozenset()

    def precheck(self, tool: str, arguments: MutableMapping[str, Any], now: datetime) -> Verdict | SpendRequest:
        """Check what needs no state. May add an idempotency key to `arguments`, which are then the
        arguments that must be forwarded."""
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
            return Verdict(False, f"the amount is above this agent's limit per call ({brl(rule.max_per_call_cents)})")

        target = arguments.get(args.target) if args.target else None
        if not rule.any_target and (
            not isinstance(target, str) or not any(fnmatchcase(target, p) for p in rule.targets)
        ):
            return Verdict(False, f"`{args.target}` is not one this agent may act on")

        if args.idempotency_key:
            key = arguments.get(args.idempotency_key)
            if key is None:
                key = arguments[args.idempotency_key] = f"{GENERATED_KEY_PREFIX}{uuid.uuid4().hex}"
            elif not isinstance(key, str) or not key or len(key) > MAX_KEY_LENGTH:
                return Verdict(False, f"`{args.idempotency_key}` must be a string of 1 to {MAX_KEY_LENGTH} characters")
        else:
            key = f"guard-{uuid.uuid4().hex}"  # the upstream never sees it; it only names the ledger entry

        local = now.astimezone(m.timezone)
        return SpendRequest(
            agent_id=m.agent_id,
            mandate_id=m.mandate_id,
            tool=tool,
            amount=amount,
            key=key,
            target_hash=hashlib.sha256(target.encode()).hexdigest() if isinstance(target, str) else None,
            local_day=local.date(),
            local_month=local.date().replace(day=1),
            at=now,
            rule=rule,
            needs_approval=rule.approval_above_cents is not None and amount > rule.approval_above_cents,
        )


def check_budget(rule: ToolRule, amount: int, usage: Usage) -> Verdict:
    if rule.max_calls_per_day is not None and usage.day_calls + 1 > rule.max_calls_per_day:
        return Verdict(False, f"this agent already made {rule.max_calls_per_day} such calls today")
    if usage.day_cents + amount > rule.max_per_day_cents:
        return Verdict(False, f"this would go over the agent's daily limit ({brl(rule.max_per_day_cents)})")
    if rule.max_per_month_cents is not None and usage.month_cents + amount > rule.max_per_month_cents:
        return Verdict(False, f"this would go over the agent's monthly limit ({brl(rule.max_per_month_cents)})")
    return Verdict(True, "within the mandate")


def brl(cents: int) -> str:
    reais, centavos = divmod(cents, 100)
    return f"R$ {reais:,}".replace(",", ".") + f",{centavos:02d}"
