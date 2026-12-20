"""The real processes: an MCP client launches `pix-agent-guard serve` over stdio, which launches
`woovi-mcp --demo` over stdio. This is how Claude Desktop or Claude Code would run it."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

from .conftest import DATABASE_URL, needs_postgres

EXAMPLES = Path(__file__).parent.parent / "examples"


def run_cli(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pix_agent_guard", *args], cwd=cwd, capture_output=True, text=True, timeout=60
    )


def demo_config(tmp_path: Path, **replace: str) -> Path:
    text = (EXAMPLES / "woovi-demo.toml").read_text()
    # Launch the upstream from this interpreter's environment, wherever it is installed.
    woovi = Path(sys.executable).parent / "woovi-mcp"
    text = text.replace('command = "woovi-mcp"', f'command = "{woovi}"')
    for old, new in replace.items():
        text = text.replace(old, new)
    path = tmp_path / "guard.toml"
    path.write_text(text)
    return path


def serve_params(config: Path, env: dict[str, str] | None = None) -> StdioServerParameters:
    args = ["-m", "pix_agent_guard", "serve", "--config", str(config)]
    return StdioServerParameters(command=sys.executable, args=args, env=env)


async def test_lock_then_serve_over_stdio(tmp_path):
    config = demo_config(tmp_path)
    locked = run_cli("lock", "--config", str(config), cwd=tmp_path)
    assert locked.returncode == 0, locked.stderr
    assert "locked  money_out create_refund" in locked.stderr

    async with Client(serve_params(config)) as agent:
        names = {t.name for t in (await agent.list_tools()).tools}
        balance = await agent.call_tool("get_balance", {})
        refund = await agent.call_tool("create_refund", {"charge_id": "order-1001"})
    assert "create_refund" in names and len(names) == 15
    assert not balance.is_error
    assert refund.is_error and refund.content[0].text.startswith("blocked by pix-agent-guard")


async def test_committed_example_lock_matches_the_pinned_upstream(tmp_path):
    # If woovi-mcp-server changes a tool, this fails until someone reviews it and re-locks the example.
    config = demo_config(tmp_path)
    shutil.copy(EXAMPLES / "woovi-demo.lock.json", tmp_path / "woovi-demo.lock.json")
    async with Client(serve_params(config)) as agent:
        names = {t.name for t in (await agent.list_tools()).tools}
    assert len(names) == 15


def test_bad_config_exits_with_code_2_and_a_clear_message(tmp_path):
    config = demo_config(tmp_path, **{'money_out = ["create_refund"]': 'money_out = ["create_refund", "send_pix"]'})
    (tmp_path / "woovi-demo.lock.json").write_text('{"version": 1, "tools": {}}')
    result = run_cli("serve", "--config", str(config), cwd=tmp_path)
    assert result.returncode == 2
    assert "pix-agent-guard: classified tool(s) not offered by the upstream: send_pix" in result.stderr
    assert "Traceback" not in result.stderr


def test_missing_upstream_command_exits_with_code_2(tmp_path):
    config = demo_config(tmp_path)
    config.write_text(config.read_text().replace(str(Path(sys.executable).parent / "woovi-mcp"), "no-such-upstream"))
    (tmp_path / "woovi-demo.lock.json").write_text('{"version": 1, "tools": {}}')
    result = run_cli("serve", "--config", str(config), cwd=tmp_path)
    assert result.returncode == 2
    assert "cannot launch the upstream command 'no-such-upstream': not found" in result.stderr
    assert "Traceback" not in result.stderr


def write_mandate_setup(
    tmp_path: Path, *, agent_id: str = "support-bot", serve_as: str = "support-bot", ledger: bool = False
) -> Path:
    """keygen + sign through the CLI, with a mandate valid around the real current time."""
    from datetime import UTC, datetime, timedelta

    from .conftest import mandate_data

    out = run_cli("keygen", "--kid", "ops", "--out", str(tmp_path / "ops.key"), cwd=tmp_path)
    assert out.returncode == 0, out.stderr
    key_line = out.stdout.strip()
    now = datetime.now(UTC)
    data = {
        **mandate_data(),
        "agent_id": agent_id,
        "not_before": (now - timedelta(hours=1)).isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
    }
    (tmp_path / "bot.mandate.json").write_text(json.dumps(data))
    signed = run_cli(
        "sign", "bot.mandate.json", "--key", "ops.key", "--kid", "ops", "--out", "bot.mandate.jws", cwd=tmp_path
    )
    assert signed.returncode == 0, signed.stderr

    text = (EXAMPLES / "woovi-mandate.toml").read_text()
    text = text.replace('command = "woovi-mcp"', f'command = "{Path(sys.executable).parent / "woovi-mcp"}"')
    text = text.replace('path = "support-bot.mandate.jws"', 'path = "bot.mandate.jws"')
    text = text.replace('demo-issuer = "uDCMF5ZGBNnx6Ap7W8AbxpBeQvtdl-TXKvDPwA_mxKA"', key_line)
    text = text.replace('agent_id = "support-bot"', f'agent_id = "{serve_as}"')
    if ledger:
        text = text.replace(
            '# [ledger]\n# url_env = "PIX_GUARD_DATABASE_URL"', '[ledger]\nurl_env = "PIX_GUARD_DATABASE_URL"'
        )
        assert "\n[ledger]\n" in text
    shutil.copy(EXAMPLES / "woovi-demo.lock.json", tmp_path / "woovi-demo.lock.json")
    config = tmp_path / "guard.toml"
    config.write_text(text)
    return config


async def test_keygen_sign_and_serve_with_a_mandate_over_stdio(tmp_path):
    config = write_mandate_setup(tmp_path)
    async with Client(serve_params(config)) as agent:
        small = await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 2000})
        too_big = await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 4590})
    assert not small.is_error, small.content[0].text
    assert too_big.is_error and "limit per call (R$ 30,00)" in too_big.content[0].text


def test_tampered_mandate_stops_the_guard(tmp_path):
    config = write_mandate_setup(tmp_path)
    header, payload, sig = (tmp_path / "bot.mandate.jws").read_text().strip().split(".")
    (tmp_path / "bot.mandate.jws").write_text(f"{header}.{payload[:-4]}AAAA.{sig}")
    result = run_cli("serve", "--config", str(config), cwd=tmp_path)
    assert result.returncode == 2
    assert "bot.mandate.jws:" in result.stderr and "Traceback" not in result.stderr


def test_mandate_for_another_agent_stops_the_guard(tmp_path):
    config = write_mandate_setup(tmp_path, agent_id="finance-bot")
    result = run_cli("serve", "--config", str(config), cwd=tmp_path)
    assert result.returncode == 2
    assert "the mandate is for agent 'finance-bot', but this guard serves 'support-bot'" in result.stderr


def test_sign_refuses_an_invalid_mandate(tmp_path):
    run_cli("keygen", "--kid", "ops", "--out", "ops.key", cwd=tmp_path)
    (tmp_path / "m.json").write_text('{"version": 1, "agent_id": "a", "agent_id": "b"}')
    result = run_cli("sign", "m.json", "--key", "ops.key", "--kid", "ops", "--out", "m.jws", cwd=tmp_path)
    assert result.returncode == 2 and "duplicate key(s) in JSON: agent_id" in result.stderr
    assert not (tmp_path / "m.jws").exists()


def pg_env() -> dict[str, str]:
    return {"PIX_GUARD_DATABASE_URL": DATABASE_URL or "", "PATH": os.environ["PATH"]}


@needs_postgres
async def test_two_guard_processes_share_one_budget(tmp_path):
    agent_id = f"bot-{uuid.uuid4().hex[:10]}"
    config = write_mandate_setup(tmp_path, agent_id=agent_id, serve_as=agent_id, ledger=True)
    results = []
    async with Client(serve_params(config, pg_env())) as a, Client(serve_params(config, pg_env())) as b:

        async def one(agent) -> None:
            results.append(await agent.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 1000}))

        async with anyio.create_task_group() as tg:
            for i in range(20):
                tg.start_soon(one, a if i % 2 else b)
    assert sum(not r.is_error for r in results) == 5  # R$ 50,00 a day, R$ 10,00 each, across both processes

    # And a third guard, started after the others stopped, still remembers today's spending.
    async with Client(serve_params(config, pg_env())) as c:
        later = await c.call_tool("create_refund", {"charge_id": "order-1001", "value_cents": 100})
    assert later.is_error and ("daily limit" in later.content[0].text or "5 such calls" in later.content[0].text)


@needs_postgres
async def test_reconcile_command_releases_a_refund_woovi_never_made(tmp_path):
    from datetime import UTC, datetime, timedelta

    from pix_agent_guard.ledger import PostgresLedger
    from pix_agent_guard.policy import SpendRequest, Verdict

    from .conftest import make_mandate

    agent_id = f"bot-{uuid.uuid4().hex[:10]}"
    config = write_mandate_setup(tmp_path, agent_id=agent_id, serve_as=agent_id, ledger=True)
    an_hour_ago = datetime.now(UTC) - timedelta(hours=1)
    ledger = await PostgresLedger.connect(DATABASE_URL)
    try:
        today = an_hour_ago.astimezone(make_mandate().timezone).date()
        request = SpendRequest(
            agent_id,
            "m",
            "create_refund",
            2000,
            "pag-lost",
            None,
            today,
            today.replace(day=1),
            an_hour_ago,
            make_mandate().tools["create_refund"],
        )
        entry = await ledger.reserve(request, lambda usage: Verdict(True, ""))
        await ledger.settle(entry.entry_id, "unknown")
    finally:
        await ledger.aclose()

    result = subprocess.run(
        [sys.executable, "-m", "pix_agent_guard", "reconcile", "--config", str(config)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, **pg_env()},
    )
    assert result.returncode == 0, result.stderr
    outcome = json.loads(result.stdout.strip().splitlines()[-1])
    assert (outcome["before"], outcome["after"]) == ("unknown", "released")
    assert "reconciled 1 of 1" in result.stderr


def test_reconcile_without_a_ledger_is_refused(tmp_path):
    config = write_mandate_setup(tmp_path)
    result = run_cli("reconcile", "--config", str(config), cwd=tmp_path)
    assert result.returncode == 2 and "reconcile needs a [ledger]" in result.stderr


def test_unset_ledger_url_stops_the_guard(tmp_path):
    config = write_mandate_setup(tmp_path, ledger=True)
    env = {k: v for k, v in os.environ.items() if k != "PIX_GUARD_DATABASE_URL"}
    result = subprocess.run(
        [sys.executable, "-m", "pix_agent_guard", "serve", "--config", str(config)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert result.returncode == 2 and "$PIX_GUARD_DATABASE_URL, which is not set" in result.stderr
