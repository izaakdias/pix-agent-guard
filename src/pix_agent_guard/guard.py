"""The decision core: given the config, the lock and what the upstream lists, which tools are exposed,
and may this call go through?

This module does no I/O, so every rule can be tested without a server.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

import mcp_types as types

from .config import ConfigError, GuardConfig, ToolClass
from .lock import fingerprint


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    tool_class: ToolClass | None = None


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


class Guard:
    """Built once from the upstream's tool listing at startup."""

    def __init__(self, config: GuardConfig, lock: dict[str, str], upstream_tools: Iterable[types.Tool]) -> None:
        self.config = config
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

    def tools(self) -> list[types.Tool]:
        return [tool for tool, _ in self.exposed.values()]

    def decide(self, name: str) -> Decision:
        if name in self.blocked:
            return Decision(False, self.blocked[name])
        if name not in self.exposed:
            return Decision(False, "the upstream offers no such tool")
        _, cls = self.exposed[name]
        if cls is ToolClass.MONEY_OUT:
            # The only money_out mode today is "deny": no mandate system exists yet to allow it.
            return Decision(False, "the tool moves money and no mandate allows this agent to use it", cls)
        return Decision(True, f"{cls.label} tool", cls)
