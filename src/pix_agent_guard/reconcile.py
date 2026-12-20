"""Give budget back for money_out calls that provably did nothing, and confirm the ones that happened.

For each ledger entry left `reserved` or `unknown` for longer than `min_age_minutes`, look its
idempotency key up with the configured read tool:

- found               → committed (the money moved; it stays counted)
- error with the configured not-found text → released (the call never took effect)
- anything else (a timeout, a 500) → left as it is, to try again later
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from mcp import Client, MCPError

from .guard import Guard


@dataclass(frozen=True)
class Outcome:
    entry_id: int
    tool: str
    before: str
    after: str  # committed, released, or the unchanged state
    why: str


async def reconcile(guard: Guard, upstream: Client, now: datetime) -> list[Outcome]:
    assert guard.policy is not None, "reconcile needs mandate mode"
    agent_id = guard.policy.mandate.agent_id
    rules = guard.config.reconcile
    if not rules:
        return []
    oldest_age = min(r.min_age_minutes for r in rules.values())
    outcomes: list[Outcome] = []
    for entry in await guard.ledger.pending(agent_id, now - timedelta(minutes=oldest_age)):
        rule = rules.get(entry.tool)
        if rule is None:
            outcomes.append(Outcome(entry.entry_id, entry.tool, entry.state, entry.state, "no [reconcile] rule"))
            continue
        if entry.created_at >= now - timedelta(minutes=rule.min_age_minutes):
            continue
        decision = await guard.decide(rule.lookup_tool, {rule.key_arg: entry.key}, now)
        if not decision.allowed:  # blocked: e.g. its definition changed since it was locked
            outcomes.append(Outcome(entry.entry_id, entry.tool, entry.state, entry.state, decision.reason))
            continue
        try:
            result = await upstream.call_tool(rule.lookup_tool, {rule.key_arg: entry.key})
            text = " ".join(getattr(c, "text", "") for c in result.content)
        except MCPError as e:
            outcomes.append(Outcome(entry.entry_id, entry.tool, entry.state, entry.state, f"lookup failed: {e.code}"))
            continue
        if not result.is_error:
            new, why = "committed", f"{rule.lookup_tool} found it"
        elif re.search(re.escape(rule.not_found), text):
            new, why = "released", f"{rule.lookup_tool} says it does not exist"
        else:
            outcomes.append(Outcome(entry.entry_id, entry.tool, entry.state, entry.state, "lookup inconclusive"))
            continue
        changed = await guard.ledger.resolve(entry.entry_id, new)  # type: ignore[arg-type]
        outcomes.append(Outcome(entry.entry_id, entry.tool, entry.state, new if changed else entry.state, why))
    return outcomes
