"""Command line.

pix-agent-guard lock  --config guard.toml   # pin the reviewed definition of each classified tool
pix-agent-guard serve --config guard.toml   # serve the guarded tools over stdio
"""

from __future__ import annotations

import argparse
import logging
import os
import sys

import anyio
from mcp import Client, StdioServerParameters
from mcp.server.stdio import stdio_server

from .config import ConfigError, GuardConfig, find_startup_error, load_config
from .guard import Guard
from .lock import fingerprint, write_lock
from .proxy import build_guard, build_proxy, list_all_tools


def upstream_target(config: GuardConfig) -> StdioServerParameters | str:
    up = config.upstream
    if up.url:
        return up.url
    assert up.command is not None
    missing = [name for name in up.env_passthrough if name not in os.environ]
    if missing:
        raise ConfigError(f"environment variable(s) for the upstream are not set: {', '.join(missing)}")
    # Only the named variables reach the upstream, on top of the SDK's minimal safe set (PATH, HOME...).
    env = {name: os.environ[name] for name in up.env_passthrough}
    return StdioServerParameters(command=up.command, args=list(up.args), env=env)


async def lock(config: GuardConfig) -> None:
    async with Client(upstream_target(config)) as upstream:
        listed = await list_all_tools(upstream)
    fingerprints = {t.name: fingerprint(t) for t in listed if t.name in config.tools}
    # Run the same checks `serve` runs (every classified tool exists, no classification weaker than
    # the upstream's own annotations) before writing anything.
    guard = Guard(config, fingerprints, listed)
    write_lock(config.lock_path, fingerprints)
    for name, (_, cls) in sorted(guard.exposed.items()):
        print(f"locked  {cls.label:<9} {name}  {fingerprints[name]}", file=sys.stderr)
    for name in guard.unclassified:
        print(f"skipped (not classified, will be blocked)  {name}", file=sys.stderr)
    print(f"wrote {config.lock_path}", file=sys.stderr)


async def serve(config: GuardConfig) -> None:
    async with Client(upstream_target(config)) as upstream:
        guard = await build_guard(config, upstream)
        server = build_proxy(guard, upstream)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="pix-agent-guard", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("serve", "serve the guarded tools over stdio"), ("lock", "pin classified tools")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--config", default="guard.toml", help="path to the TOML config (default: guard.toml)")
    args = parser.parse_args(argv)

    # stdout carries the MCP protocol in `serve`; every log line goes to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(name)s %(message)s")
    try:
        config = load_config(args.config)
        anyio.run(serve if args.command == "serve" else lock, config)
    except (ConfigError, FileNotFoundError, BaseExceptionGroup) as e:
        error = find_startup_error(e)
        if error is None:
            raise
        if isinstance(error, FileNotFoundError):
            error = f"cannot launch the upstream command {error.filename!r}: not found"
        print(f"pix-agent-guard: {error}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
