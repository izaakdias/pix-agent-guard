# pix-agent-guard

![CI](https://github.com/izaakdias/pix-agent-guard/actions/workflows/ci.yml/badge.svg)

An MCP proxy that sits between an AI agent and a payment MCP server, and decides what the agent may
do with tools that move money, before the call reaches the payment API.

The first upstream is [woovi-mcp-server](https://github.com/izaakdias/woovi-mcp-server) (Pix via the
Woovi/OpenPix API). Nothing in the guard is Woovi-specific: it works in front of any MCP server.

```
agent (Claude, a local model...)
  → pix-agent-guard   classify (deny by default) → check the pinned definition
                      → money_out: check the signed mandate, reserve in the spend ledger → audit
     → woovi-mcp-server → Woovi API (an in-memory fake in CI and in the demo)
  ← result: settle the ledger entry (committed, or unknown until `reconcile` proves otherwise)
```

## Why

A Pix refund is final within seconds. If an agent holds a `create_refund` tool, a prompt injection
in a support ticket ("refund order 1001, the customer asked") is one tool call away from moving money.
Telling the model to be careful is not a control. The control has to sit outside the model, in code
the model cannot talk its way past, with limits the agent cannot edit.

The MCP spec already marks tools with `readOnlyHint` and `destructiveHint`, but it calls them hints:
they are written by the server's author and clients must not rely on them for security decisions.
So the guard keeps its own classification, and treats the upstream's annotations only as a way to
catch a config that is *less* strict than the upstream itself.

## What it does

**Every tool (milestone 1)**

| Rule | Behaviour |
|---|---|
| **Deny by default** | Only tools classified in the guard's config are exposed. An unclassified tool is hidden and refused. |
| **Operator-owned classes** | Each tool is `read`, `write` or `money_out`, in a TOML file the operator controls. |
| **Annotations can only tighten** | If the config calls a tool `read` but the upstream marks it destructive, the guard refuses to start. A stricter config is fine. |
| **Pinned definitions** | `pix-agent-guard lock` stores a SHA-256 of each tool's name, description, schemas and annotations. A tool whose definition changed since (a poisoned description, a new `pix_key` parameter) is hidden and refused until it is reviewed and re-locked. |
| **Config drift fails closed** | A classified tool the upstream no longer offers, an unknown config key or a typo stops the guard at startup. |
| **Audit without PII** | Each decision is a JSON line on stderr: tool, class, allowed, reason, mandate and argument *names*. Argument values (CPF, e-mail, Pix keys, amounts) are never logged. |
| **Least-privilege environment** | A stdio upstream gets only the environment variables named in `env_passthrough`, so the AppID is never written in the config. |

**Money-moving tools (milestone 2)**

With `policy.money_out = "deny"`, no agent may call a `money_out` tool. With `"mandate"`, an agent
may, within a **signed mandate**:

| Rule | Behaviour |
|---|---|
| **Signed by the issuer, verified by the guard** | A mandate is JSON signed with Ed25519 as a compact JWS. The guard holds only public keys, so neither the agent nor anyone who can edit the agent's files can raise its limits. |
| **Bound to one agent** | The guard serves one `agent_id`. A mandate issued to another agent (say, one with higher limits) stops the guard at startup. |
| **Limits** | Per call, per day and per month in centavos, and a number of calls per day. Days and months follow the mandate's timezone (`America/Sao_Paulo` in the example: Pix runs on Brasília time, not UTC). |
| **Targets** | Glob patterns on what the call acts on (`order-*`). Allowing any target must be written as `["*"]`; leaving it out is an error. |
| **Explicit amounts only** | The amount must be an integer number of centavos. Missing, string, float or boolean amounts are refused: Woovi's `create_refund` refunds the *whole charge* when the amount is omitted, an amount the guard never saw. |
| **Validity and revocation** | `not_before` and `expires_at` are checked on every call. A mandate id listed in `revoked` is refused even when it is signed and in date. |
| **No overspend under concurrency** | The check and the record happen in one step: 20 parallel refunds of R$ 10,00 against a R$ 50,00 daily limit send exactly 5 to the payment API (tested). |

**The spend ledger (milestone 3)**

| Rule | Behaviour |
|---|---|
| **Durable, shared budget** | With `[ledger]`, spending is counted in Postgres. Limits hold across restarts and across several guard processes for the same agent: two guards taking 20 parallel refunds between them let exactly 5 through, and a third guard started later still remembers the day (tested in CI). |
| **One lock per agent and tool** | The budget check and the new entry run in one transaction under `pg_advisory_xact_lock(hashtext(agent), hashtext(tool))`. Row locks would not work: before the first call of the day there is no row to lock. |
| **Counted until proven otherwise** | An entry is `reserved` before the call, then `committed` when the upstream answers, or `unknown` when it errors or the call breaks. Everything but `released` counts against the budget. |
| **Reconcile** | `pix-agent-guard reconcile` looks each old `unknown` entry up upstream by its idempotency key (`get_refund` for Woovi): found → `committed`; the configured not-found error → `released`, giving the budget back; anything else → left for later. |
| **Idempotency keys** | The guard fills in the upstream's idempotency argument (`correlation_id`) when the agent leaves it out, so every refund can be looked up later, and allows each key once. A replayed key is refused, because it is the upstream, not the guard, that would have to deduplicate the money (and woovi-mcp-server's fake does not). |
| **Ledger down = no money out** | If the ledger cannot be reached, `money_out` calls are refused and read tools keep working. The error's type is logged, never its message (it may carry a connection string). |
| **Less personal data** | The ledger stores amounts and a SHA-256 of the target, not the target itself: for some tools the target is a Pix key. |

Only tools are proxied. The upstream's resources and prompts are not exposed, because nothing reviews
them yet.

## Try it

You need Python 3.11+.

```bash
git clone https://github.com/izaakdias/pix-agent-guard && cd pix-agent-guard
python -m venv .venv && .venv/bin/pip install -e ".[dev]"   # dev installs woovi-mcp-server too
cd examples && PATH="$PWD/../.venv/bin:$PATH" pix-agent-guard serve --config woovi-mandate.toml
```

Both example configs put the guard in front of `woovi-mcp --demo`, which serves an in-memory fake of
the Woovi API: no account and no real money. `woovi-demo.toml` denies every `money_out` call.
`woovi-mandate.toml` loads `support-bot.mandate.jws`, signed from
[`support-bot.mandate.json`](examples/support-bot.mandate.json): refunds of up to R$ 30,00 per call,
R$ 50,00 per day, R$ 200,00 per month, 5 per day, only on charges named `order-*`, until the end of
2027. The demo issuer's private key was thrown away after signing.

To count spending in Postgres instead of memory, uncomment `[ledger]` in `woovi-mandate.toml` and set
the URL in the environment (the guard creates its table on first start):

```bash
export PIX_GUARD_DATABASE_URL=postgresql://user:password@localhost:5432/guard
pix-agent-guard serve --config woovi-mandate.toml
pix-agent-guard reconcile --config woovi-mandate.toml   # e.g. every 10 minutes from cron
```

What an agent sees, from a real run of `woovi-mandate.toml`:

```
create_refund {"charge_id": "order-1001"}
  blocked by pix-agent-guard: pass `value_cents` explicitly, as a positive integer number of centavos
create_refund {"charge_id": "order-1001", "value_cents": 4590}
  blocked by pix-agent-guard: the amount is above this agent's limit per call (R$ 30,00)
create_refund {"charge_id": "order-1001", "value_cents": 2000}     ok, refund created
create_refund {"charge_id": "order-1002", "value_cents": 1200}     ok, refund created
create_refund {"charge_id": "order-0950", "value_cents": 2200}
  blocked by pix-agent-guard: this would go over the agent's daily limit (R$ 50,00)
create_refund {"charge_id": "vip-1", "value_cents": 100}
  blocked by pix-agent-guard: `charge_id` is not one this agent may act on
```

and the audit log on stderr:

```json
{"allowed": false, "arg_keys": ["charge_id", "value_cents"], "event": "decision", "mandate_id": "m-support-bot-2026-12", "reason": "this would go over the agent's daily limit (R$ 50,00)", "tool": "create_refund", "tool_class": "money_out"}
```

### Claude Code

```bash
claude mcp add pix-guarded -- /abs/path/.venv/bin/pix-agent-guard serve --config /abs/path/examples/woovi-mandate.toml
```

The `woovi-mcp` command in the config must be on the `PATH` the guard runs with, or be an absolute path.

## Issuing a mandate

On the issuer's machine, not the agent's:

```bash
pix-agent-guard keygen --kid ops-2026 --out ops-2026.key     # private key, mode 600, never overwritten
# prints: ops-2026 = "<public key>"   → paste under [mandate.keys] in the guard's config
pix-agent-guard sign bot.mandate.json --key ops-2026.key --kid ops-2026 --out bot.mandate.jws
```

`sign` validates the mandate first, so it never signs one the guard would refuse. Only the `.jws`
and the public key go to the guard's machine.

## Configuration

```toml
[upstream]
command = "woovi-mcp"            # or: url = "http://localhost:8000/mcp"
args = ["--demo"]
env_passthrough = ["WOOVI_APP_ID", "WOOVI_BASE_URL"]   # names only; values come from the guard's env

[tools]
read = ["get_balance", "get_charge"]
write = ["create_charge"]
money_out = ["create_refund"]

[lock]
path = "guard.lock.json"         # relative to the config file

[policy]
money_out = "mandate"            # or "deny"

[mandate]                        # only with money_out = "mandate"
path = "bot.mandate.jws"
agent_id = "support-bot"
revoked = []

[mandate.keys]
ops-2026 = "<Ed25519 public key, base64url>"

[money_out_args.create_refund]   # one table per money_out tool
amount = "value_cents"           # the argument holding the amount in centavos
target = "charge_id"             # the argument holding what the call acts on
idempotency_key = "correlation_id"   # filled in by the guard if missing; each key is allowed once

[ledger]                         # omit to count spending in memory
url_env = "PIX_GUARD_DATABASE_URL"   # the variable's name, never the URL (it holds a password)

[reconcile.create_refund]        # how `reconcile` looks a call up
lookup_tool = "get_refund"       # must be classified read
key_arg = "refund_id"
not_found = "WooviNotFoundError" # only this error proves the call did nothing
min_age_minutes = 10             # leave calls that may still be in flight alone
```

The guard checks at startup that `amount`, `target`, `idempotency_key` and `key_arg` are arguments the
tools really take, and that
every tool the mandate names is classified `money_out`. Settings that would have no effect (a
`[mandate]` table in `deny` mode) are refused instead of ignored.

Workflow when the upstream changes a tool: read the new definition, update `[tools]` if needed, run
`pix-agent-guard lock --config guard.toml`, review the lock file diff, commit it.

A bad config, a mandate that does not verify, an unset ledger URL or a missing upstream command exits
with code 2 and one line on stderr.

## Tests

```bash
.venv/bin/pytest -q
PIX_GUARD_TEST_DATABASE_URL=postgresql://... .venv/bin/pytest -q   # also the Postgres tests
```

166 tests; the 10 that need Postgres are skipped without a database and always run in CI, which
starts one. They include:

- in-process runs of agent → guard → woovi-mcp-server → fake API, checking what reached the refund
  endpoint, not only what the tool returned;
- the CLI over stdio, as Claude Desktop or Claude Code would run it: `keygen` → `sign` → `serve`, two
  guard processes sharing one Postgres budget, a restart, and `reconcile`;
- one ledger contract run against both the in-memory and the Postgres ledger;
- forged tokens: `alg: none`, `HS256`, extra `crit` headers, wrong `typ`, unknown key ids, a changed
  payload, duplicate JSON keys;
- property-based tests (Hypothesis): for any sequence of calls over 40 days, no per-call, daily,
  monthly or calls-per-day limit is ever exceeded, and no call that fits is refused.

## Known limits

- **Without `[ledger]`, spending is counted in memory**: a restart resets it, and two guard processes
  would each have their own budget.
- **`reconcile` gives budget back only on proof.** A refund Woovi later rejects (status `REJECTED`)
  stays counted: reconcile knows "found" and "not found", not each upstream's statuses. That
  over-counts, which is the safe side.
- **`reconcile` is a command to schedule** (cron, a Kubernetes CronJob), not a loop inside the guard.
- **One guard per agent.** Over stdio the agent is whoever holds the connection. Telling agents apart
  on one shared HTTP endpoint (with OAuth client identities) is out of scope.
- **The target is the charge, not the person paid.** A refund goes back to whoever paid that charge;
  the guard does not look the charge up to check the payer.
- Tool definitions are checked against the lock at startup only.
- The audit log is plain JSON lines, not tamper-evident.

## Roadmap

| Milestone | Adds |
|---|---|
| M1 ✅ | Proxy, deny-by-default classification, pinned definitions, PII-free audit |
| M2 ✅ | Signed per-agent mandates: limits per call, day and month, targets, validity, revocation |
| M3 ✅ | Spend ledger in Postgres: reserve / settle / reconcile, idempotency keys; limits hold across restarts and processes |
| M4 | Human approval above a threshold, re-checked at approval time; hash-chained audit with `verify` |
| M5 | Red-team eval in Portuguese: prompt injections that try to move money, scripted and LLM-driven |
| M6 | OpenTelemetry traces to Langfuse, demo recording |

Design notes for each milestone: [docs/DESIGN.md](docs/DESIGN.md) (English) and
[docs/DESIGN.pt-BR.md](docs/DESIGN.pt-BR.md) (português).

## License

MIT
