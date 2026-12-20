"""The real processes: an MCP client launches `pix-agent-guard serve` over stdio, which launches
`woovi-mcp --demo` over stdio. This is how Claude Desktop or Claude Code would run it."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters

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


def serve_params(config: Path) -> StdioServerParameters:
    args = ["-m", "pix_agent_guard", "serve", "--config", str(config)]
    return StdioServerParameters(command=sys.executable, args=args)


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
