"""An append-only audit file where each line carries the hash of the line before it.

    {"event": "decision", ..., "at": "...", "prev": "<hash of the previous line>", "hash": "<this line's>"}

Changing, removing or reordering any line breaks every hash after it, and `pix-agent-guard
verify-audit` names the first line that no longer fits. That makes the file tamper-evident, not
tamper-proof: whoever can rewrite the whole file can recompute the whole chain. Copying the head
hash somewhere the guard's host cannot write (a ticket, another system's log) closes that gap.

Several guard processes may share one file: each append takes an exclusive lock (flock), reads the
last hash and writes its line before releasing it, so the chain stays a single line of descent.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class AuditChainError(Exception):
    def __init__(self, line: int, why: str) -> None:
        super().__init__(f"line {line}: {why}")
        self.line = line


def entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _last_hash(f: Any) -> str:
    f.seek(0, os.SEEK_END)
    pos = f.tell()
    if pos == 0:
        return GENESIS
    data = b""
    while pos > 0:
        step = min(4096, pos)
        pos -= step
        f.seek(pos)
        data = f.read(step) + data
        lines = data.rstrip(b"\n").split(b"\n")
        if len(lines) > 1 or pos == 0:
            break
    try:
        last = json.loads(lines[-1])
        value = last["hash"]
    except (ValueError, KeyError, TypeError) as e:
        # A torn or edited last line: appending after it would hide the damage, so refuse.
        raise AuditChainError(-1, "the last line is not a complete audit entry; run verify-audit") from e
    if not isinstance(value, str) or not _HEX64.match(value):
        raise AuditChainError(-1, "the last line has no valid hash; run verify-audit")
    return value


class ChainedAuditFile(logging.Handler):
    """A logging handler for the audit logger. Unlike most handlers it lets write errors propagate,
    so the caller learns that a decision could not be recorded (and refuses the call)."""

    def __init__(self, path: Path) -> None:
        super().__init__(level=logging.INFO)
        self.path = path

    def emit(self, record: logging.LogRecord) -> None:
        entry = json.loads(record.getMessage())
        entry["at"] = datetime.fromtimestamp(record.created, UTC).isoformat()
        with open(self.path, "a+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                entry["prev"] = _last_hash(f)
                entry["hash"] = entry_hash(entry)
                f.seek(0, os.SEEK_END)
                f.write((json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n").encode())
                f.flush()
                os.fsync(f.fileno())
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)


def attach(path: Path) -> ChainedAuditFile:
    handler = ChainedAuditFile(path)
    log = logging.getLogger("pix_agent_guard.audit")
    log.setLevel(logging.INFO)
    log.addHandler(handler)
    return handler


def verify_chain(path: Path) -> tuple[int, str]:
    """(number of lines, head hash), or AuditChainError naming the first line that does not fit."""
    prev = GENESIS
    count = 0
    with open(path, "rb") as f:
        for count, raw in enumerate(f, start=1):
            if not raw.endswith(b"\n"):
                raise AuditChainError(count, "the line is incomplete (a write was cut short)")
            try:
                entry = json.loads(raw)
            except ValueError as e:
                raise AuditChainError(count, "not valid JSON") from e
            if not isinstance(entry, dict):
                raise AuditChainError(count, "not a JSON object")
            if entry.get("prev") != prev:
                raise AuditChainError(count, "does not follow the line before it (a line was removed or moved)")
            if entry.get("hash") != entry_hash(entry):
                raise AuditChainError(count, "its content does not match its hash (the line was changed)")
            prev = entry["hash"]
    return count, prev
