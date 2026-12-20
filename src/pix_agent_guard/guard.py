"""The decision core: given the config, the lock and what the upstream lists, which tools are exposed,
and may this call go through?

This module does no I/O, so every rule can be tested without a server.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Mapping, MutableMapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import mcp_types as types

from .approvals import args_hash, verify_approval
from .config import ConfigError, GuardConfig, ToolClass
from .ledger import Ledger, MemoryLedger
from .lock import fingerprint
from .mandate import Mandate, public_key_from_text
from .policy import MandatePolicy, SpendRequest, Verdict, brl, check_budget


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    tool_class: ToolClass | None = None
    mandate_id: str | None = None
    entry_id: int | None = None  # the ledger entry to settle once the upstream answers
    approval_id: str | None = None
    held: bool = False  # waiting for a person's approval, rather than refused


def claimed_class(tool: types.Tool) -> ToolClass | None:
    """What the upstream itself says the tool is, from its annotations; None if it says nothing.

    Follows the spec's defaults: a tool that is not read-only is assumed destructive unless it says
    `destructiveHint: false`.
    """
    ann = tool.annotations
    if ann is None or (ann.read_only_hint is None and ann.destructive_hint is None):
        return None
    if ann.read_only_hint:
        return ToolClass.READ
    if ann.destructive_hint is False:
        return ToolClass.WRITE
    return ToolClass.MONEY_OUT


def _properties(tool: types.Tool) -> Mapping[str, Any]:
    return (tool.input_schema or {}).get("properties", {})


class Guard:
    """Built once from the upstream's tool listing at startup."""

    def __init__(
        self,
        config: GuardConfig,
        lock: dict[str, str],
        upstream_tools: Iterable[types.Tool],
        mandate: Mandate | None = None,
        ledger: Ledger | None = None,
    ) -> None:
        self.config = config
        self.ledger: Ledger = ledger or MemoryLedger()
        listed = {t.name: t for t in upstream_tools}

        missing = sorted(set(config.tools) - set(listed))
        if missing:
            # The config no longer describes this upstream. Starting anyway would hide the drift.
            raise ConfigError(f"classified tool(s) not offered by the upstream: {', '.join(missing)}")

        for name, cls in config.tools.items():
            claimed = claimed_class(listed[name])
            if claimed is not None and cls < claimed:
                # The upstream's own author says this tool is more dangerous than the config does.
                # Annotations can't make a tool safer, but they can tell us the config is wrong.
                raise ConfigError(
                    f"tool {name!r} is classified as {cls.label}, but the upstream marks it {claimed.label}; "
                    f"classify it as {claimed.label} or stricter"
                )

        self.exposed: dict[str, tuple[types.Tool, ToolClass]] = {}
        self.blocked: dict[str, str] = {}
        self.unclassified = sorted(set(listed) - set(config.tools))
        for name in self.unclassified:
            self.blocked[name] = "the tool is not classified in the guard's config (deny by default)"
        for name, cls in config.tools.items():
            tool = listed[name]
            pinned = lock.get(name)
            if pinned is None:
                self.blocked[name] = "the tool has no fingerprint in the lock file; review it and run `lock`"
            elif pinned != fingerprint(tool):
                self.blocked[name] = (
                    "the tool's definition changed since it was locked; review the change and run `lock` again"
                )
            else:
                self.exposed[name] = (tool, cls)

        self.approver_keys = {
            kid: public_key_from_text(pub, f"approvals.keys.{kid}")
            for kid, pub in (config.approvals.keys.items() if config.approvals else ())
        }
        self.policy: MandatePolicy | None = None
        if config.money_out == "mandate":
            if mandate is None:
                raise ConfigError('policy.money_out = "mandate" needs a verified mandate')
            self.policy = MandatePolicy(mandate, config.money_args, config.mandate.revoked if config.mandate else None)
            self._check_mandate(mandate, listed)
        elif mandate is not None:
            raise ConfigError('a mandate was given, but policy.money_out = "deny"')

    def _check_mandate(self, mandate: Mandate, listed: Mapping[str, types.Tool]) -> None:
        settings = self.config.mandate
        assert settings is not None
        if mandate.agent_id != settings.agent_id:
            # A mandate issued to another agent (maybe one with higher limits) must not be reusable here.
            raise ConfigError(
                f"the mandate is for agent {mandate.agent_id!r}, but this guard serves {settings.agent_id!r}"
            )
        for tool, rule in mandate.tools.items():
            if self.config.tools.get(tool) is not ToolClass.MONEY_OUT:
                raise ConfigError(f"the mandate covers {tool!r}, which is not classified as money_out")
            args = self.config.money_args[tool]
            if not rule.any_target and args.target is None:
                raise ConfigError(f"the mandate limits targets of {tool!r}, but [money_out_args.{tool}] names none")
            if rule.approval_above_cents is not None and self.config.approvals is None:
                # Holding a call for a person who has no way to approve it would block it forever.
                raise ConfigError(
                    f"the mandate asks for approval of {tool!r} above an amount, but there is no [approvals]"
                )
        for tool, args in self.config.money_args.items():
            # The lock pins the schema, but this catches a config that names the wrong argument.
            for arg in filter(None, (args.amount, args.target, args.idempotency_key)):
                if arg not in _properties(listed[tool]):
                    raise ConfigError(f"[money_out_args.{tool}] names {arg!r}, which {tool!r} does not take")
        for tool, rec in self.config.reconcile.items():
            if rec.key_arg not in _properties(listed[rec.lookup_tool]):
                raise ConfigError(f"[reconcile.{tool}] names {rec.key_arg!r}, which {rec.lookup_tool!r} does not take")

    def tools(self) -> list[types.Tool]:
        return [tool for tool, _ in self.exposed.values()]

    async def decide(self, name: str, arguments: MutableMapping[str, Any], now: datetime) -> Decision:
        """Decide one call. For a money_out tool that is allowed, a ledger entry is reserved as part
        of the decision (and an idempotency key may be added to `arguments`), so the caller must
        forward the call with these exact arguments and then settle the entry."""
        if name in self.blocked:
            return Decision(False, self.blocked[name])
        if name not in self.exposed:
            return Decision(False, "the upstream offers no such tool")
        _, cls = self.exposed[name]
        if cls is not ToolClass.MONEY_OUT:
            return Decision(True, f"{cls.label} tool", cls)
        if self.policy is None:
            return Decision(False, "the tool moves money and no mandate allows this agent to use it", cls)
        mandate_id = self.policy.mandate.mandate_id
        request = self.policy.precheck(name, arguments, now)
        if isinstance(request, Verdict):
            return Decision(False, request.reason, cls, mandate_id)
        if request.needs_approval:
            return await self._with_approval(name, arguments, request, cls)
        reservation = await self.ledger.reserve(
            request, lambda usage: check_budget(request.rule, request.amount, usage)
        )
        verdict = reservation.verdict
        reason = f"within mandate {mandate_id}" if verdict.allowed else verdict.reason
        return Decision(verdict.allowed, reason, cls, mandate_id, reservation.entry_id)

    async def _with_approval(
        self, name: str, arguments: MutableMapping[str, Any], request: SpendRequest, cls: ToolClass
    ) -> Decision:
        assert self.config.approvals is not None and request.rule.approval_above_cents is not None
        key_arg = self.config.money_args[name].idempotency_key
        mandate_id = request.mandate_id

        def check(usage: Any) -> Verdict:
            return check_budget(request.rule, request.amount, usage)

        found = await self.ledger.open_approval(
            request,
            args_hash(name, arguments, key_arg),
            {k: v for k, v in arguments.items() if k != key_arg},
            request.at + timedelta(minutes=self.config.approvals.ttl_minutes),
            check,
        )
        if isinstance(found, Verdict):
            return Decision(False, found.reason, cls, mandate_id)
        apr = found.approval_id
        if found.state == "pending":
            reason = (
                f"{brl(request.amount)} is above the {brl(request.rule.approval_above_cents)} this agent may move "
                f"without a person's approval. Request {apr} is waiting for an approver (it lapses at "
                f"{found.expires_at.isoformat(timespec='minutes')}). Tell the user; once they say it was "
                "approved, make exactly the same call again."
            )
            return Decision(False, reason, cls, mandate_id, approval_id=apr, held=True)
        if found.state == "denied":
            return Decision(False, f"request {apr} was denied by {found.decided_by}", cls, mandate_id, approval_id=apr)
        problem = verify_approval(found, self.approver_keys)
        if problem is not None:
            return Decision(False, problem, cls, mandate_id, approval_id=apr)
        # Forward with the key of the approved request: that is the call the approver saw and signed.
        if key_arg:
            arguments[key_arg] = found.key
        reservation = await self.ledger.consume_approval(apr, dataclasses.replace(request, key=found.key), check)
        verdict = reservation.verdict
        reason = (
            f"approved by {found.decided_by} ({apr}), within mandate {mandate_id}"
            if verdict.allowed
            else verdict.reason
        )
        return Decision(verdict.allowed, reason, cls, mandate_id, reservation.entry_id, apr)
