from __future__ import annotations

import dataclasses
import json
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest
from mcp import Client
from woovi_mcp.config import load_settings
from woovi_mcp.fake import APP_ID, FakeWoovi, seeded
from woovi_mcp.server import build_server

from pix_agent_guard.config import GuardConfig, load_config
from pix_agent_guard.guard import Guard
from pix_agent_guard.lock import fingerprint
from pix_agent_guard.mandate import Mandate, parse_mandate
from pix_agent_guard.proxy import build_proxy, list_all_tools, utc_now

EXAMPLES = Path(__file__).parent.parent / "examples"

# Postgres tests run when this points at a database they may write to (CI starts one). Each test uses
# its own agent id, so tests never see each other's entries and need no cleanup.
DATABASE_URL = os.environ.get("PIX_GUARD_TEST_DATABASE_URL")
needs_postgres = pytest.mark.skipif(not DATABASE_URL, reason="set PIX_GUARD_TEST_DATABASE_URL to run")

# A moment inside the example mandate's validity window: 2026-12-21 10:00 in Brasília.
NOON_ISH = datetime(2026, 12, 21, 13, 0, tzinfo=UTC)


def mandate_data(**rule_changes) -> dict:
    """The example mandate's content, with changes to its create_refund rule."""
    data = json.loads((EXAMPLES / "support-bot.mandate.json").read_text())
    rule = data["tools"]["create_refund"]
    for key, value in rule_changes.items():
        if value is None:
            rule.pop(key, None)
        else:
            rule[key] = value
    return data


def make_mandate(**rule_changes) -> Mandate:
    return parse_mandate(mandate_data(**rule_changes))


async def no_sleep(_: float) -> None:
    return None


@pytest.fixture
def fake(monkeypatch) -> FakeWoovi:
    monkeypatch.setattr("woovi_mcp.woovi.client.asyncio.sleep", no_sleep)
    return seeded()


@pytest.fixture
def upstream_server(fake: FakeWoovi):
    settings = load_settings({"WOOVI_APP_ID": APP_ID, "WOOVI_WEBHOOK_HMAC_SECRET": "whsec-test"})
    server, _ = build_server(settings, transport=fake.transport(), demo=True)
    return server


@pytest.fixture
def config(tmp_path: Path) -> GuardConfig:
    return dataclasses.replace(load_config(EXAMPLES / "woovi-demo.toml"), lock_path=tmp_path / "lock.json")


@pytest.fixture
def mandate_config() -> GuardConfig:
    return load_config(EXAMPLES / "woovi-mandate.toml")


async def upstream_tools(upstream_server):
    async with Client(upstream_server) as upstream:
        return await list_all_tools(upstream)


@asynccontextmanager
async def guarded(
    config: GuardConfig,
    upstream_server,
    lock: dict[str, str] | None = None,
    mandate: Mandate | None = None,
    clock: Callable[[], datetime] = utc_now,
    ledger=None,
) -> AsyncIterator[tuple[Client, Guard]]:
    """An agent-side client connected to the proxy, which is connected to the upstream; all in-process.

    `lock` defaults to the current fingerprint of every classified tool, as if `lock` had just run.
    """
    async with Client(upstream_server) as upstream:
        tools = await list_all_tools(upstream)
        if lock is None:
            lock = {t.name: fingerprint(t) for t in tools if t.name in config.tools}
        guard = Guard(config, lock, tools, mandate, ledger)
        async with Client(build_proxy(guard, upstream, clock=clock)) as agent:
            yield agent, guard
