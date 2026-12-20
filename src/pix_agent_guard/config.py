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
class GuardConfig:
    upstream: Upstream
    tools: dict[str, ToolClass]
    lock_path: Path
    money_out: str = "deny"
    source: Path | None = field(default=None, compare=False)

    def tools_of(self, cls: ToolClass) -> list[str]:
        return sorted(name for name, c in self.tools.items() if c is cls)


_TOP_KEYS = {"upstream", "tools", "lock", "policy"}
_UPSTREAM_KEYS = {"command", "args", "url", "env_passthrough"}
_TOOLS_KEYS = {c.label for c in ToolClass}
_MONEY_OUT_MODES = {"deny"}  # mandates (per-agent limits) add the "mandate" mode in milestone 2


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
    lock_path = Path(_str(lock.get("path"), "lock.path"))
    if not lock_path.is_absolute():
        lock_path = base_dir / lock_path

    policy = _table(data, "policy", required=False)
    _no_unknown_keys("[policy]", policy, {"money_out"})
    money_out = policy.get("money_out", "deny")
    if money_out not in _MONEY_OUT_MODES:
        raise ConfigError(f"policy.money_out must be one of {sorted(_MONEY_OUT_MODES)}, got {money_out!r}")

    return GuardConfig(upstream=upstream, tools=tools, lock_path=lock_path, money_out=money_out, source=source)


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
