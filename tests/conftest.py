from __future__ import annotations

import dataclasses
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp import Client
from woovi_mcp.config import load_settings
from woovi_mcp.fake import APP_ID, FakeWoovi, seeded
from woovi_mcp.server import build_server

from pix_agent_guard.config import GuardConfig, load_config
from pix_agent_guard.guard import Guard
from pix_agent_guard.lock import fingerprint
from pix_agent_guard.proxy import build_proxy, list_all_tools

EXAMPLES = Path(__file__).parent.parent / "examples"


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


async def upstream_tools(upstream_server):
    async with Client(upstream_server) as upstream:
        return await list_all_tools(upstream)


@asynccontextmanager
async def guarded(
    config: GuardConfig, upstream_server, lock: dict[str, str] | None = None
) -> AsyncIterator[tuple[Client, Guard]]:
    """An agent-side client connected to the proxy, which is connected to the upstream; all in-process.

    `lock` defaults to the current fingerprint of every classified tool, as if `lock` had just run.
    """
    async with Client(upstream_server) as upstream:
        tools = await list_all_tools(upstream)
        if lock is None:
            lock = {t.name: fingerprint(t) for t in tools if t.name in config.tools}
        guard = Guard(config, lock, tools)
        async with Client(build_proxy(guard, upstream)) as agent:
            yield agent, guard
