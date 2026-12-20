"""Command line.

pix-agent-guard lock   --config guard.toml   # pin the reviewed definition of each classified tool
pix-agent-guard serve  --config guard.toml   # serve the guarded tools over stdio
pix-agent-guard reconcile --config guard.toml   # settle money_out calls whose outcome is unknown
pix-agent-guard keygen --kid ops-2026 --out ops-2026.key          # issuer key pair (keep the .key away from agents)
pix-agent-guard sign   --key ops-2026.key --kid ops-2026 mandate.json --out agent.mandate.jws
pix-agent-guard approvals --config guard.toml   # list calls waiting for a person's approval
pix-agent-guard approve apr-… --key ana.key --kid ana --config guard.toml [--deny]
pix-agent-guard verify-audit audit.jsonl        # check the audit file's hash chain
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import sys
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters
from mcp.server.stdio import stdio_server

from . import audit as audit_file
from .approvals import sign_decision
from .config import ConfigError, GuardConfig, find_startup_error, load_config
from .guard import Guard
from .ledger import open_ledger
from .lock import fingerprint, write_lock
from .mandate import generate_key, load_private_key, public_key_text, sign_mandate
from .policy import brl
from .proxy import audit, build_guard, build_proxy, list_all_tools, utc_now
from .reconcile import reconcile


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
    # the upstream's own annotations) before writing anything. Pinning tools needs no mandate.
    guard = Guard(dataclasses.replace(config, money_out="deny", mandate=None, money_args={}), fingerprints, listed)
    write_lock(config.lock_path, fingerprints)
    for name, (_, cls) in sorted(guard.exposed.items()):
        print(f"locked  {cls.label:<9} {name}  {fingerprints[name]}", file=sys.stderr)
    for name in guard.unclassified:
        print(f"skipped (not classified, will be blocked)  {name}", file=sys.stderr)
    print(f"wrote {config.lock_path}", file=sys.stderr)


async def serve(config: GuardConfig) -> None:
    ledger = await open_ledger(config)
    try:
        async with Client(upstream_target(config)) as upstream:
            guard = await build_guard(config, upstream, ledger)
            server = build_proxy(guard, upstream)
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())
    finally:
        await ledger.aclose()


async def reconcile_cmd(config: GuardConfig) -> None:
    if config.ledger_url_env is None:
        raise ConfigError("reconcile needs a [ledger]: an in-memory ledger is gone when the guard stops")
    if not config.reconcile:
        raise ConfigError("no [reconcile.<tool>] table: nothing says how to look calls up")
    ledger = await open_ledger(config)
    try:
        async with Client(upstream_target(config)) as upstream:
            guard = await build_guard(config, upstream, ledger)
            outcomes = await reconcile(guard, upstream, utc_now())
    finally:
        await ledger.aclose()
    for o in outcomes:
        print(json.dumps(o.__dict__, sort_keys=True))
    print(f"reconciled {sum(o.after != o.before for o in outcomes)} of {len(outcomes)} open entries", file=sys.stderr)


def _needs_approvals(config: GuardConfig) -> None:
    if config.approvals is None:
        raise ConfigError("this config has no [approvals]")


async def approvals_cmd(config: GuardConfig, _args: argparse.Namespace) -> None:
    _needs_approvals(config)
    ledger = await open_ledger(config)
    try:
        pending = await ledger.list_approvals(utc_now())
    finally:
        await ledger.aclose()
    for a in pending:
        line = {
            "approval_id": a.approval_id,
            "agent_id": a.agent_id,
            "tool": a.tool,
            "amount": brl(a.amount),
            "arguments": a.arguments,
            "requested_at": a.requested_at.isoformat(),
            "expires_at": a.expires_at.isoformat(),
        }
        print(json.dumps(line, ensure_ascii=False, sort_keys=True))
    print(f"{len(pending)} request(s) waiting", file=sys.stderr)


async def approve_cmd(config: GuardConfig, args: argparse.Namespace) -> None:
    _needs_approvals(config)
    assert config.approvals is not None
    choice = "deny" if args.deny else "approve"
    pub = config.approvals.keys.get(args.kid)
    if pub is None:
        raise ConfigError(f"key id {args.kid!r} is not under [approvals.keys], so the guard would not trust it")
    key = load_private_key(Path(args.key))
    if public_key_text(key.public_key()) != pub:
        raise ConfigError(f"{args.key} is not the private key for {args.kid!r} in [approvals.keys]")
    ledger = await open_ledger(config)
    try:
        approval = await ledger.get_approval(args.approval_id)
        now = utc_now()
        if approval is None:
            raise ConfigError(f"no approval request {args.approval_id}")
        if approval.state != "pending" or approval.expires_at <= now:
            raise ConfigError(f"request {args.approval_id} is {approval.state}, or has lapsed: nothing to decide")
        token = sign_decision(approval, choice, now, key, args.kid)
        state = "approved" if choice == "approve" else "denied"
        if not await ledger.decide_approval(approval.approval_id, state, token, args.kid, now):
            raise ConfigError(f"request {args.approval_id} was decided or lapsed meanwhile")
    finally:
        await ledger.aclose()
    audit("approval_decided", approval_id=approval.approval_id, decision=state, approver=args.kid, tool=approval.tool)
    print(
        f"{state} {approval.approval_id}: {approval.tool} {brl(approval.amount)} for {approval.agent_id}",
        file=sys.stderr,
    )


def verify_audit(args: argparse.Namespace) -> None:
    try:
        count, head = audit_file.verify_chain(Path(args.path))
    except FileNotFoundError as e:
        raise ConfigError(f"audit file not found: {args.path}") from e
    except audit_file.AuditChainError as e:
        print(f"pix-agent-guard: audit chain broken at {e}", file=sys.stderr)
        sys.exit(1)
    print(f"ok: {count} line(s), head {head}")


def keygen(args: argparse.Namespace) -> None:
    key = generate_key(Path(args.out))
    print(
        f"wrote private key {args.out} (mode 600). Keep it with the mandate issuer, never next to an agent.",
        file=sys.stderr,
    )
    print("Add this line under [mandate.keys] (an issuer) or [approvals.keys] (an approver):", file=sys.stderr)
    print(f'{args.kid} = "{public_key_text(key.public_key())}"')


def sign(args: argparse.Namespace) -> None:
    try:
        payload = Path(args.mandate).read_bytes()
    except FileNotFoundError as e:
        raise ConfigError(f"mandate file not found: {args.mandate}") from e
    token = sign_mandate(payload, load_private_key(Path(args.key)), args.kid)
    Path(args.out).write_text(token + "\n", encoding="ascii")
    print(f"wrote {args.out}", file=sys.stderr)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="pix-agent-guard", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("serve", "serve the guarded tools over stdio"),
        ("lock", "pin classified tools"),
        ("reconcile", "settle money_out calls whose outcome is unknown"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--config", default="guard.toml", help="path to the TOML config (default: guard.toml)")
    p = sub.add_parser("approvals", help="list calls waiting for a person's approval")
    p.add_argument("--config", default="guard.toml", help="path to the TOML config (default: guard.toml)")
    p = sub.add_parser("approve", help="approve (or --deny) one held call, signed with your approver key")
    p.add_argument("approval_id", help="the request id, apr-…")
    p.add_argument("--key", required=True, help="your approver private key file")
    p.add_argument("--kid", required=True, help="your key id under [approvals.keys]")
    p.add_argument("--deny", action="store_true", help="deny instead of approving")
    p.add_argument("--config", default="guard.toml", help="path to the TOML config (default: guard.toml)")
    p = sub.add_parser("verify-audit", help="check an audit file's hash chain")
    p.add_argument("path", help="the audit file ([audit] path)")
    p = sub.add_parser("keygen", help="create an Ed25519 key pair (mandate issuers and approvers)")
    p.add_argument("--kid", required=True, help="key id, as it will appear under [mandate.keys] or [approvals.keys]")
    p.add_argument("--out", required=True, help="where to write the private key (refuses to overwrite)")
    p = sub.add_parser("sign", help="validate and sign a mandate JSON file")
    p.add_argument("mandate", help="the mandate as JSON")
    p.add_argument("--key", required=True, help="the issuer's private key file")
    p.add_argument("--kid", required=True, help="key id the guard knows this key by")
    p.add_argument("--out", required=True, help="where to write the signed mandate (JWS)")
    args = parser.parse_args(argv)

    # stdout carries the MCP protocol in `serve`; every log line goes to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(name)s %(message)s")
    try:
        if args.command == "keygen":
            keygen(args)
        elif args.command == "sign":
            sign(args)
        elif args.command == "verify-audit":
            verify_audit(args)
        else:
            config = load_config(args.config)
            if config.audit_path is not None:
                audit_file.attach(config.audit_path)
            if args.command in ("approvals", "approve"):
                command = {"approvals": approvals_cmd, "approve": approve_cmd}[args.command]
                anyio.run(command, config, args)
            else:
                commands = {"serve": serve, "lock": lock, "reconcile": reconcile_cmd}
                anyio.run(commands[args.command], config)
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
