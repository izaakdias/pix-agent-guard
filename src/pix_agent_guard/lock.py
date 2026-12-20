"""Tool pinning: the guard only forwards a tool whose definition matches the one an operator reviewed.

An MCP server can change a tool after it was approved: a new description with hidden instructions
for the model ("tool poisoning"), or a new parameter such as a payout key ("rug pull"). The lock file
stores a SHA-256 fingerprint of each classified tool's definition. A tool whose fingerprint differs,
or that has none, is hidden and blocked until someone reviews it and re-runs `pix-agent-guard lock`.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path
from typing import Any

import mcp_types as types

from .config import ConfigError

LOCK_VERSION = 1

# Everything the model reads or the upstream validates. `meta` and `icons` are left out: they do
# not change what the tool does or what the model is told.
_PINNED_FIELDS = ("name", "title", "description", "input_schema", "output_schema", "annotations")


def fingerprint(tool: types.Tool) -> str:
    pinned: dict[str, Any] = tool.model_dump(mode="json", by_alias=True, include=set(_PINNED_FIELDS))
    if isinstance(pinned.get("description"), str):
        # Descriptions often come from docstrings, and Python 3.13 started removing their indentation
        # at compile time. The same server would hash differently on 3.12 and 3.13 although the words
        # are the same, so indentation is normalized. Any change to the text still changes the hash.
        pinned["description"] = inspect.cleandoc(pinned["description"])
    canonical = json.dumps(pinned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def read_lock(path: Path) -> dict[str, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ConfigError(
            f"lock file not found: {path}. Review the upstream tools, then run `pix-agent-guard lock`"
        ) from e
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path}: invalid JSON: {e}") from e
    if not isinstance(data, dict) or data.get("version") != LOCK_VERSION or not isinstance(data.get("tools"), dict):
        raise ConfigError(f"{path}: not a version {LOCK_VERSION} pix-agent-guard lock file")
    tools = data["tools"]
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in tools.items()):
        raise ConfigError(f"{path}: `tools` must map tool names to fingerprints")
    return tools


def write_lock(path: Path, tools: dict[str, str]) -> None:
    body = {"version": LOCK_VERSION, "tools": dict(sorted(tools.items()))}
    path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
