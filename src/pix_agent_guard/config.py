"""Guard configuration: which upstream to proxy and how each of its tools is classified.

The classification lives here, in a file the operator controls, and never comes from the upstream
server. An MCP server's tool annotations (`readOnlyHint`, `destructiveHint`) are hints written by
whoever wrote that server; the spec says clients must not rely on them for security decisions.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    """The configuration is invalid; the guard refuses to start."""


def find_startup_error(exc: BaseException) -> ConfigError | FileNotFoundError | None:
    """The ConfigError, or the missing upstream command, inside `exc`, if any. Errors raised under an
    MCP client's task group arrive wrapped in (possibly nested) exception groups."""
    if isinstance(exc, ConfigError | FileNotFoundError):
        return exc
    if isinstance(exc, BaseExceptionGroup):
        for inner in exc.exceptions:
            if found := find_startup_error(inner):
                return found
    return None


class ToolClass(IntEnum):
    """How much harm a tool can do. Ordered: a higher value is stricter."""

    READ = 1
    WRITE = 2
    MONEY_OUT = 3

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Upstream:
    """The MCP server being guarded: a command launched over stdio, or a Streamable HTTP URL."""

    command: str | None = None
    args: tuple[str, ...] = ()
    url: str | None = None
    # Names of environment variables passed through to a stdio upstream. Values are read from the
    # guard's own environment, so secrets such as an AppID never have to be written in this file.
    env_passthrough: tuple[str, ...] = ()


@dataclass(frozen=True)
class MoneyArgs:
    """Which arguments of a money_out tool carry the amount (in centavos) and what it acts on."""

    amount: str
    target: str | None = None
    # The argument the upstream treats as an idempotency key. The guard fills it in when the agent
    # leaves it out, and refuses a key that was already used.
    idempotency_key: str | None = None


@dataclass(frozen=True)
class Reconcile:
    """How to find out whether a money_out call whose outcome is unknown really happened."""

    lookup_tool: str  # a read tool that finds the operation by its idempotency key
    key_arg: str  # the lookup tool's argument for that key
    not_found: str  # text in the lookup's error that proves the operation does not exist
    min_age_minutes: int = 10  # leave recent entries alone: the call may still be in flight


@dataclass(frozen=True)
class MandateSettings:
    path: Path
    agent_id: str  # the agent this guard instance serves; a mandate for any other agent is refused
    keys: dict[str, str]  # key id -> Ed25519 public key (base64url). Public keys are not secrets.
    revoked: frozenset[str] = frozenset()


@dataclass(frozen=True)
class ApprovalSettings:
    """Who may approve calls above a mandate's approval_above_cents, and for how long a request lives."""

    keys: dict[str, str]  # approver key id -> Ed25519 public key; the private keys stay with the people
    ttl_minutes: int = 60  # a request not decided, or approved but not used, within this time lapses


@dataclass(frozen=True)
class GuardConfig:
    upstream: Upstream
    tools: dict[str, ToolClass]
    lock_path: Path
    money_out: str = "deny"
    mandate: MandateSettings | None = None
    money_args: dict[str, MoneyArgs] = field(default_factory=dict)
    ledger_url_env: str | None = None  # None: spending is counted in memory
    reconcile: dict[str, Reconcile] = field(default_factory=dict)
    approvals: ApprovalSettings | None = None
    audit_path: Path | None = None  # None: audit lines go to stderr only, without a hash chain
    source: Path | None = field(default=None, compare=False)

    def tools_of(self, cls: ToolClass) -> list[str]:
        return sorted(name for name, c in self.tools.items() if c is cls)


_TOP_KEYS = {
    "upstream",
    "tools",
    "lock",
    "policy",
    "mandate",
    "money_out_args",
    "ledger",
    "reconcile",
    "approvals",
    "audit",
}
_UPSTREAM_KEYS = {"command", "args", "url", "env_passthrough"}
_TOOLS_KEYS = {c.label for c in ToolClass}
_MONEY_OUT_MODES = {"deny", "mandate"}


def load_config(path: str | Path) -> GuardConfig:
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ConfigError(f"config file not found: {path}") from e
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: invalid TOML: {e}") from e
    return parse_config(data, base_dir=path.parent, source=path)


def parse_config(data: dict[str, Any], *, base_dir: Path = Path("."), source: Path | None = None) -> GuardConfig:
    _no_unknown_keys("top level", data, _TOP_KEYS)

    up = _table(data, "upstream", required=True)
    _no_unknown_keys("[upstream]", up, _UPSTREAM_KEYS)
    command, url = up.get("command"), up.get("url")
    if bool(command) == bool(url):
        raise ConfigError("[upstream] needs exactly one of `command` (stdio) or `url` (Streamable HTTP)")
    if url is not None and ("args" in up or "env_passthrough" in up):
        raise ConfigError("[upstream] `args` and `env_passthrough` only apply to a stdio `command`")
    upstream = Upstream(
        command=_str(command, "upstream.command") if command else None,
        args=tuple(_str_list(up.get("args", []), "upstream.args")),
        url=_str(url, "upstream.url") if url else None,
        env_passthrough=tuple(_str_list(up.get("env_passthrough", []), "upstream.env_passthrough")),
    )

    tools_table = _table(data, "tools", required=True)
    _no_unknown_keys("[tools]", tools_table, _TOOLS_KEYS)
    tools: dict[str, ToolClass] = {}
    for cls in ToolClass:
        for name in _str_list(tools_table.get(cls.label, []), f"tools.{cls.label}"):
            if name in tools:
                raise ConfigError(f"tool {name!r} is listed both as {tools[name].label} and as {cls.label}")
            tools[name] = cls
    if not tools:
        raise ConfigError("[tools] classifies no tool, so the guard would expose nothing")

    lock = _table(data, "lock", required=True)
    _no_unknown_keys("[lock]", lock, {"path"})
    lock_path = _path(lock.get("path"), "lock.path", base_dir)

    policy = _table(data, "policy", required=False)
    _no_unknown_keys("[policy]", policy, {"money_out"})
    money_out = policy.get("money_out", "deny")
    if money_out not in _MONEY_OUT_MODES:
        raise ConfigError(f"policy.money_out must be one of {sorted(_MONEY_OUT_MODES)}, got {money_out!r}")

    audit = _table(data, "audit", required=False)
    _no_unknown_keys("[audit]", audit, {"path"})
    audit_path = _path(audit.get("path"), "audit.path", base_dir) if audit else None

    mandate, money_args, ledger_url_env, reconcile, approvals = None, {}, None, {}, None
    if money_out == "deny":
        # Settings that would do nothing are refused, so nobody believes limits apply when they don't.
        for key in ("mandate", "money_out_args", "ledger", "reconcile", "approvals"):
            if key in data:
                raise ConfigError(f'[{key}] has no effect while policy.money_out = "deny"')
    else:
        mandate = _mandate_settings(_table(data, "mandate", required=True), base_dir)
        money_args = _money_args(_table(data, "money_out_args", required=True), tools)
        ledger = _table(data, "ledger", required=False)
        _no_unknown_keys("[ledger]", ledger, {"url_env"})
        if ledger:
            # The name of an environment variable, never the URL itself: it usually holds a password.
            ledger_url_env = _str(ledger.get("url_env"), "ledger.url_env")
        reconcile = _reconcile(_table(data, "reconcile", required=False), tools, money_args)
        approvals = _approvals(_table(data, "approvals", required=False))
        if approvals is not None and ledger_url_env is None:
            # The person approving runs `pix-agent-guard approve` in another process, which can only
            # reach the guard's pending requests through a shared database.
            raise ConfigError("[approvals] needs a [ledger]: requests are decided from another process")

    return GuardConfig(
        upstream=upstream,
        tools=tools,
        lock_path=lock_path,
        money_out=money_out,
        mandate=mandate,
        money_args=money_args,
        ledger_url_env=ledger_url_env,
        reconcile=reconcile,
        approvals=approvals,
        audit_path=audit_path,
        source=source,
    )


def _mandate_settings(table: dict[str, Any], base_dir: Path) -> MandateSettings:
    _no_unknown_keys("[mandate]", table, {"path", "agent_id", "keys", "revoked"})
    keys = table.get("keys")
    if not isinstance(keys, dict) or not keys:
        raise ConfigError("[mandate.keys] must map at least one key id to a public key")
    for kid, pub in keys.items():
        _str(pub, f"mandate.keys.{kid}")
    return MandateSettings(
        path=_path(table.get("path"), "mandate.path", base_dir),
        agent_id=_str(table.get("agent_id"), "mandate.agent_id"),
        keys=dict(keys),
        revoked=frozenset(_str_list(table.get("revoked", []), "mandate.revoked")),
    )


def _approvals(table: dict[str, Any]) -> ApprovalSettings | None:
    if not table:
        return None
    _no_unknown_keys("[approvals]", table, {"keys", "ttl_minutes"})
    keys = table.get("keys")
    if not isinstance(keys, dict) or not keys:
        raise ConfigError("[approvals.keys] must map at least one approver key id to a public key")
    for kid, pub in keys.items():
        _str(pub, f"approvals.keys.{kid}")
    ttl = table.get("ttl_minutes", 60)
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= 7 * 24 * 60:
        raise ConfigError("approvals.ttl_minutes must be an integer from 1 to 10080 (a week)")
    return ApprovalSettings(keys=dict(keys), ttl_minutes=ttl)


def _money_args(table: dict[str, Any], tools: dict[str, ToolClass]) -> dict[str, MoneyArgs]:
    money_out = {name for name, cls in tools.items() if cls is ToolClass.MONEY_OUT}
    out: dict[str, MoneyArgs] = {}
    for name, spec in table.items():
        if name not in money_out:
            raise ConfigError(f"[money_out_args.{name}]: {name!r} is not classified as money_out")
        if not isinstance(spec, dict):
            raise ConfigError(f"[money_out_args.{name}] must be a table")
        _no_unknown_keys(f"[money_out_args.{name}]", spec, {"amount", "target", "idempotency_key"})
        target, key = spec.get("target"), spec.get("idempotency_key")
        out[name] = MoneyArgs(
            amount=_str(spec.get("amount"), f"money_out_args.{name}.amount"),
            target=_str(target, f"money_out_args.{name}.target") if target is not None else None,
            idempotency_key=_str(key, f"money_out_args.{name}.idempotency_key") if key is not None else None,
        )
    missing = sorted(money_out - set(out))
    if missing:
        # Without knowing which argument is the amount, a limit cannot be checked.
        raise ConfigError(f"money_out tool(s) without [money_out_args]: {', '.join(missing)}")
    return out


def _table(data: dict[str, Any], key: str, *, required: bool) -> dict[str, Any]:
    value = data.get(key)
    if value is None:
        if required:
            raise ConfigError(f"missing [{key}] table")
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"[{key}] must be a table")
    return value


def _no_unknown_keys(where: str, table: dict[str, Any], allowed: set[str]) -> None:
    # A typo such as `money_outt` must not silently fall back to a default.
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"unknown key(s) in {where}: {', '.join(unknown)}")


def _reconcile(
    table: dict[str, Any], tools: dict[str, ToolClass], money_args: dict[str, MoneyArgs]
) -> dict[str, Reconcile]:
    out: dict[str, Reconcile] = {}
    for name, spec in table.items():
        where = f"[reconcile.{name}]"
        if name not in money_args:
            raise ConfigError(f"{where}: {name!r} is not a money_out tool with [money_out_args]")
        if money_args[name].idempotency_key is None:
            # Without a key the upstream also knows, there is nothing to look the call up by.
            raise ConfigError(f"{where} needs money_out_args.{name}.idempotency_key")
        if not isinstance(spec, dict):
            raise ConfigError(f"{where} must be a table")
        _no_unknown_keys(where, spec, {"lookup_tool", "key_arg", "not_found", "min_age_minutes"})
        lookup = _str(spec.get("lookup_tool"), f"reconcile.{name}.lookup_tool")
        if tools.get(lookup) is not ToolClass.READ:
            raise ConfigError(f"{where}: lookup_tool {lookup!r} must be classified as read")
        age = spec.get("min_age_minutes", 10)
        if not isinstance(age, int) or isinstance(age, bool) or age < 1:
            raise ConfigError(f"reconcile.{name}.min_age_minutes must be a positive integer")
        out[name] = Reconcile(
            lookup_tool=lookup,
            key_arg=_str(spec.get("key_arg"), f"reconcile.{name}.key_arg"),
            not_found=_str(spec.get("not_found"), f"reconcile.{name}.not_found"),
            min_age_minutes=age,
        )
    return out


def _path(value: Any, where: str, base_dir: Path) -> Path:
    path = Path(_str(value, where))
    return path if path.is_absolute() else base_dir / path


def _str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where} must be a non-empty string")
    return value


def _str_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where} must be a list of non-empty strings")
    if len(set(value)) != len(value):
        raise ConfigError(f"{where} has duplicates")
    return value
