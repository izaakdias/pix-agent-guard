"""Mandate enforcement, including property-based tests: for any sequence of calls, the limits hold."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pix_agent_guard.config import MoneyArgs
from pix_agent_guard.ledger import MemoryLedger
from pix_agent_guard.policy import GENERATED_KEY_PREFIX, MandatePolicy, Verdict, check_budget

from .conftest import NOON_ISH, make_mandate

ARGS = {"create_refund": MoneyArgs(amount="value_cents", target="charge_id")}


class Checked:
    """precheck, then the budget check and the record in the in-memory ledger: what Guard.decide does."""

    def __init__(self, policy: MandatePolicy) -> None:
        self.policy, self.mandate, self.ledger = policy, policy.mandate, MemoryLedger()

    def authorize(self, tool, arguments, now) -> Verdict:
        request = self.policy.precheck(tool, arguments, now)
        if isinstance(request, Verdict):
            return request
        return self.ledger.reserve_now(request, lambda u: check_budget(request.rule, request.amount, u)).verdict


def policy(revoked=frozenset(), args=ARGS, **rule) -> Checked:
    return Checked(MandatePolicy(make_mandate(**rule), args, revoked))


def refund(cents, charge="order-1001"):
    return {"charge_id": charge, "value_cents": cents}


def test_allows_a_call_within_every_limit():
    assert policy().authorize("create_refund", refund(2000), NOON_ISH).allowed


@pytest.mark.parametrize("amount", [None, 0, -100, 10.0, "1000", True, [1000]])
def test_amount_must_be_an_explicit_positive_int(amount):
    args = {"charge_id": "order-1001"} if amount is None else refund(amount)
    verdict = policy().authorize("create_refund", args, NOON_ISH)
    assert not verdict.allowed and "pass `value_cents` explicitly" in verdict.reason


@pytest.mark.parametrize(
    ("charge", "allowed"), [("order-1001", True), ("ORDER-1001", False), ("vip-1", False), (None, False), (7, False)]
)
def test_targets_match_case_sensitively(charge, allowed):
    args = {"value_cents": 100} if charge is None else refund(100, charge)
    assert policy().authorize("create_refund", args, NOON_ISH).allowed is allowed


def test_any_target_when_the_mandate_says_star():
    assert policy(targets=["*"]).authorize("create_refund", refund(100, "vip-1"), NOON_ISH).allowed


@pytest.mark.parametrize(
    ("moment", "reason"),
    [
        (datetime(2026, 12, 20, 2, 59, tzinfo=UTC), "not valid yet"),  # 23:59 on the 19th in Brasília
        (datetime(2028, 1, 1, 3, 0, tzinfo=UTC), "has expired"),
    ],
)
def test_validity_window(moment, reason):
    verdict = policy().authorize("create_refund", refund(100), moment)
    assert not verdict.allowed and reason in verdict.reason


def test_revoked_mandate_is_refused_even_when_signed_and_in_date():
    verdict = policy(revoked=frozenset({"m-support-bot-2026-12"})).authorize("create_refund", refund(100), NOON_ISH)
    assert not verdict.allowed and "revoked" in verdict.reason


def test_tool_the_mandate_does_not_name_is_refused():
    verdict = policy().authorize("create_payout", refund(100), NOON_ISH)
    assert not verdict.allowed and "does not allow create_payout" in verdict.reason


def test_refused_calls_use_no_budget():
    p = policy()
    for _ in range(10):
        assert not p.authorize("create_refund", refund(4000), NOON_ISH).allowed  # above the per-call limit
    assert p.authorize("create_refund", refund(3000), NOON_ISH).allowed


def test_day_resets_at_midnight_in_brasilia_not_utc():
    p = policy(max_per_month_cents=None)
    late = datetime(2026, 12, 22, 2, 30, tzinfo=UTC)  # 23:30 on the 21st in Brasília, already the 22nd in UTC
    assert p.authorize("create_refund", refund(3000), late).allowed
    assert not p.authorize("create_refund", refund(3000), late + timedelta(minutes=20)).allowed  # 23:50, same day
    assert p.authorize("create_refund", refund(3000), late + timedelta(minutes=40)).allowed  # 00:10 on the 22nd


def test_month_limit_spans_days():
    p = policy(max_per_month_cents=6000, max_calls_per_day=None)
    days = [datetime(2026, 12, d, 15, 0, tzinfo=UTC) for d in (21, 22, 23)]
    assert [p.authorize("create_refund", refund(3000), d).allowed for d in days] == [True, True, False]
    assert p.authorize("create_refund", refund(3000), datetime(2027, 1, 2, 15, 0, tzinfo=UTC)).allowed


def test_calls_per_day_limit():
    p = policy(max_calls_per_day=2)
    assert [p.authorize("create_refund", refund(100), NOON_ISH).allowed for _ in range(3)] == [True, True, False]


KEYED = {"create_refund": MoneyArgs(amount="value_cents", target="charge_id", idempotency_key="correlation_id")}


def test_guard_fills_in_a_fresh_idempotency_key():
    p = policy(args=KEYED)
    first, second = refund(100), refund(100)
    assert p.authorize("create_refund", first, NOON_ISH).allowed
    assert p.authorize("create_refund", second, NOON_ISH).allowed
    assert first["correlation_id"].startswith(GENERATED_KEY_PREFIX)
    assert first["correlation_id"] != second["correlation_id"]


def test_an_idempotency_key_is_used_once():
    p = policy(args=KEYED)
    assert p.authorize("create_refund", {**refund(100), "correlation_id": "r-1"}, NOON_ISH).allowed
    verdict = p.authorize("create_refund", {**refund(100), "correlation_id": "r-1"}, NOON_ISH)
    assert not verdict.allowed and "already used" in verdict.reason
    assert p.ledger._usage("support-bot", "create_refund", NOON_ISH.date(), None).day_calls == 1


@pytest.mark.parametrize("key", ["", 7, "x" * 65])
def test_bad_idempotency_keys_are_refused(key):
    verdict = policy(args=KEYED).authorize("create_refund", {**refund(100), "correlation_id": key}, NOON_ISH)
    assert not verdict.allowed and "1 to 64 characters" in verdict.reason


def test_target_is_stored_only_as_a_hash():
    p = policy(args=KEYED)
    request = p.policy.precheck("create_refund", refund(100, "order-77"), NOON_ISH)
    assert "order-77" not in repr(request.target_hash) and len(request.target_hash) == 64


# ------------------------------------------------------------------------------------- properties

calls = st.lists(
    st.tuples(
        st.integers(min_value=-500, max_value=6000),  # amount, including invalid ones
        st.integers(min_value=0, max_value=60 * 24 * 40),  # minutes after the start, over about 40 days
    ),
    max_size=60,
)
limits = st.fixed_dictionaries(
    {
        "per_call": st.integers(1, 3000),
        "day_extra": st.integers(0, 5000),
        "month_extra": st.integers(0, 20000),
        "calls": st.integers(1, 8),
    }
)
START = datetime(2026, 12, 20, 3, 0, tzinfo=UTC)  # midnight in Brasília


@settings(max_examples=300, deadline=None)
@given(limits=limits, sequence=calls)
def test_no_sequence_of_calls_breaks_any_limit(limits, sequence):
    per_day = limits["per_call"] + limits["day_extra"]
    per_month = per_day + limits["month_extra"]
    p = policy(
        max_per_call_cents=limits["per_call"],
        max_per_day_cents=per_day,
        max_per_month_cents=per_month,
        max_calls_per_day=limits["calls"],
    )
    tz = p.mandate.timezone
    allowed: list[tuple[datetime, int]] = []
    for amount, minutes in sorted(sequence, key=lambda c: c[1]):
        moment = START + timedelta(minutes=minutes)
        if p.authorize("create_refund", refund(amount), moment).allowed:
            allowed.append((moment.astimezone(tz), amount))

    assert all(0 < amount <= limits["per_call"] for _, amount in allowed)
    by_day: dict = {}
    by_month: dict = {}
    for local, amount in allowed:
        by_day.setdefault(local.date(), []).append(amount)
        by_month.setdefault((local.year, local.month), []).append(amount)
    assert all(sum(a) <= per_day and len(a) <= limits["calls"] for a in by_day.values())
    assert all(sum(a) <= per_month for a in by_month.values())


@settings(max_examples=200, deadline=None)
@given(amounts=st.lists(st.integers(1, 3000), max_size=30))
def test_a_call_is_refused_only_when_it_really_would_break_a_limit(amounts):
    # The other direction: the guard must not refuse calls that fit (no limit is checked off by one).
    p = policy(max_per_month_cents=None, max_calls_per_day=None)
    spent = 0
    for amount in amounts:
        fits = spent + amount <= 5000
        assert p.authorize("create_refund", refund(amount), NOON_ISH).allowed is fits
        spent += amount if fits else 0
