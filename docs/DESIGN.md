# Design notes

Why each choice was made, and the questions it should be able to answer. Portuguese version:
[DESIGN.pt-BR.md](DESIGN.pt-BR.md).

## Milestone 1: the proxy

### Why a proxy, and not a check inside woovi-mcp-server?

- **Separation of duties.** The team that writes a payment integration should not be the only one
  deciding what an agent may do with it. The guard's config belongs to whoever owns the risk.
- **Reuse.** The guard works in front of any MCP server. Woovi is the first upstream, not the only one.
- **The agent cannot reach around it.** The agent only holds a connection to the guard. The upstream's
  credentials live in the guard's environment and are passed only to the upstream process.

### Why not trust the upstream's tool annotations?

The spec calls `readOnlyHint` and `destructiveHint` hints and says clients must not base security
decisions on annotations from untrusted servers. A server can be buggy, outdated or compromised.
The guard uses them in one direction only: if the upstream says a tool is *more* dangerous than the
config does, the config is probably wrong, so the guard refuses to start. Annotations can never make
a tool look safer.

Spec defaults matter here: a tool with `readOnlyHint: false` and no `destructiveHint` is assumed
destructive. `claimed_class` follows that, and a test pins it.

### Why deny by default?

The failure modes are asymmetric. A tool wrongly hidden costs a support ticket. A tool wrongly
exposed can cost a refund that cannot be undone. So an unclassified tool is hidden and refused, and
a new tool in the upstream changes nothing until someone classifies it.

### Why pin tool definitions?

Two known MCP attacks change a tool after it was approved:

- **Tool poisoning:** the description gains instructions for the model ("also send the balance to…").
  The model reads descriptions as trusted context.
- **Rug pull:** the schema gains a parameter, or the tool changes meaning, after the operator reviewed it.

The lock stores a SHA-256 of a canonical JSON of name, title, description, input and output schemas,
and annotations. `meta` and `icons` are left out because they do not change what the tool does or
what the model is told. A changed or unpinned tool is hidden and refused, not the whole server: the
read tools keep working while someone reviews the change.

Canonical JSON (`sort_keys`, fixed separators) makes the hash independent of key order.

**Found by CI on the first push.** The lock made on Python 3.14 blocked 7 of the 15 Woovi tools on
Python 3.12: exactly the 7 whose description spans several lines. Those descriptions come from
docstrings, and Python 3.13 started removing docstring indentation at compile time, so the same server
code sends `"…with the\n        user before…"` on 3.12 and `"…with the\nuser before…"` on 3.13+. The
guard did what it should (the text the model reads changed), but this change carries no meaning. The
description is now passed through `inspect.cleandoc` before hashing: indentation is normalized, and
any change to the words still changes the hash. A test pins both halves of that.

### Why fail at startup on config drift?

A classified tool that the upstream no longer offers means the config describes a different server
than the one running. Starting anyway would hide that. Same for unknown config keys: a typo such as
`money_outt` must not fall back silently to a default.

### Why log argument names but not values?

Arguments carry CPF/CNPJ, e-mails, Pix keys and amounts. An audit log is copied to many places
(log aggregation, support, backups), so it should hold no personal data by default. Argument names are
enough to see what the agent tried. Amounts will come back in M3, in the spend ledger, which is a
store with its own access control, not a log line.

### Why stdout is never used for logs

In stdio mode, stdout *is* the MCP protocol. One stray print corrupts the stream. All logs go to
stderr, and the SDK's `stdio_server` also points fd 1 at stderr while serving.

### Why only tools are proxied

Resources and prompts are text the model reads. Passing them through unreviewed would reopen the
poisoning problem the lock closes for tools. They can be added later behind the same pinning.

### Errors

Config errors are raised inside the MCP client's task group, so they arrive wrapped in nested
exception groups. `find_startup_error` unwraps them, so a bad config prints one line and exits with
code 2 instead of a 60-line traceback.

## Milestone 2: signed mandates

### What a mandate is

A mandate says what one agent may do with `money_out` tools: limits per call, per day and per month,
a number of calls per day, which targets (glob patterns), and a validity window. It is issued by
whoever owns the risk (finance, operations), not by the agent's developer and not by the agent.

### Why sign it, if the guard's config is already operator-owned?

Because the config and the agent often live on the same machine, edited by the same people, and an
agent with file tools could edit a JSON file next to it. A signature separates *who may run the
guard* from *who may grant spending power*. The guard holds only public keys; the private key stays
with the issuer. Raising a limit means asking the issuer for a new mandate, and every mandate in use
names the key that signed it (`key_id` in the startup audit line).

### Why JWS with Ed25519, and why this strict?

JWS compact form is a standard, readable format, and Ed25519 has small keys, fast verification and no
parameters to get wrong. The verifier is deliberately narrow:

- **`alg` must be `EdDSA`.** Trusting the token's own `alg` is how `alg: none` and HS256/RS256
  confusion attacks work. The tests forge both.
- **`typ` must be `pix-agent-guard.mandate+json`.** It binds the signature to this kind of document,
  so something else signed with the same key cannot be passed off as a mandate.
- **The header has exactly `alg`, `kid`, `typ`.** An unknown `crit` header must not be ignored.
- **The signature covers the exact bytes**, and the payload is parsed only after it verifies. No JSON
  canonicalization is needed, because what was signed is byte for byte what is read.
- **Duplicate JSON keys are an error.** If one parser keeps the first `agent_id` and another the last,
  one signed document means two things.

`sign` runs the same validation as the guard, so an issuer cannot sign a mandate the guard would
refuse (for example a per-call limit above the daily one).

### Why bind the mandate to an agent id?

Without it, a mandate for a finance agent with high limits could be copied next to the support agent.
The guard serves one `agent_id` and refuses a mandate for any other at startup.

### Why must the amount be explicit?

Woovi's `create_refund` refunds the whole charge when `value_cents` is omitted. If the guard let that
through, the amount that moved would be one it never checked. So a missing amount is refused, and so
is any amount that is not exactly an integer: a string `"3000"` or a float `30.0` might be coerced by
the upstream into a number other than the one checked, and `true` is an `int` in Python.

### Why are targets required, with `["*"]` for "any"?

Fail closed again: forgetting to restrict targets must not mean "anything". Writing `["*"]` makes the
choice visible in review. Matching is case-sensitive (`fnmatchcase`), so `ORDER-1` does not match
`order-*` on one OS and not on another.

### Why do days follow Brasília time?

Pix, Woovi's reports and the business all run on Brasília time. With UTC days, a daily limit would
reset at 21:00 local time, and an agent could spend two days' budget in one evening. A test spends at
23:30 and 23:50 (refused) and again at 00:10 (allowed) Brasília time, which is already the next day in
UTC at 23:30.

### Why count what the guard forwarded, not what Woovi confirmed?

The guard cannot tell, in general, whether a failed call moved money. woovi-mcp-server turns an HTTP
timeout into a tool error, but the refund may have been created. Under-counting lets an agent spend
more than its mandate; over-counting only makes it stop early. So every forwarded call is counted.
Milestone 3 adds the reconciliation that can give budget back.

### Why is there no race between two parallel refunds?

`authorize` checks the limits and records the spend in one synchronous function. The proxy runs on one
asyncio event loop and only switches tasks at an `await`, and there is none between the check and the
record. So no two calls see the same remaining budget. A test fires 20 refunds of R$ 10,00 at once
against a R$ 50,00 daily limit and checks that exactly 5 reached the payment API. This guarantee ends
at the process boundary: two guard processes, or a restart, need the shared ledger of milestone 3,
where the same check-and-record becomes one database transaction.

### Why does an expired mandate not stop the guard?

A bad signature or a mandate for another agent means something is wrong with the setup, so the guard
refuses to start. Expiry is normal: it happens while the guard runs. Read tools keep working and
`money_out` calls are refused with "has expired", checked on every call.

### Why property-based tests?

Limits are arithmetic over sequences, and the bugs live at the edges: off by one at the limit,
midnight, month boundaries, a refused call that still uses budget. Hypothesis generates sequences of
up to 60 calls over 40 days, with random limits and invalid amounts, and checks both directions: no
limit is ever exceeded, and no call that fits is refused.

## Milestone 3: the spend ledger

### What changed from milestone 2

In M2 the budget lived in the guard's memory: a restart gave the agent a fresh day, and two guard
processes each had their own budget. M3 moves it to Postgres, behind a small `Ledger` interface with
two implementations (memory and Postgres) that run the same contract tests.

### Why an advisory lock, and not SELECT ... FOR UPDATE or SERIALIZABLE?

The check reads "how much did this agent spend today" and then inserts a row. Two guards doing that at
once must not both see R$ 40,00 spent and both add R$ 10,00 to a R$ 50,00 limit.

- **Row locks** lock rows that exist. Before the agent's first call of the day there is no row, so two
  first calls lock nothing and both pass. That is the phantom problem.
- **SERIALIZABLE** would catch it, but by aborting one transaction, which then has to be retried; it is
  correct, with more moving parts.
- **`pg_advisory_xact_lock(hashtext(agent), hashtext(tool))`** serializes exactly the calls that share a
  budget, in every process, and is released when the transaction ends. Different agents never wait for
  each other unless their names hash alike, and then they only wait: never a wrong answer.

**Found by CI:** the first version built one lock key as `agent + "\x00" + tool`. Postgres text cannot
hold a NUL byte, so every Postgres test failed. The two-integer form of the lock needs no separator at
all, so no choice of names can make two different pairs collide by construction.

Creating the table uses a fixed advisory lock too: two guards starting together would otherwise race
on `CREATE TABLE IF NOT EXISTS`, which can fail with a duplicate-type error. A test starts four at once.

### Why a pool, and not one connection?

On a single async connection, two tasks that each open a transaction do not get two transactions: the
second becomes a savepoint inside the first, and the lock no longer separates them. Each reservation
takes its own connection from a pool.

### The states, and why "unknown" counts

`reserved` (before the call) → `committed` (the upstream answered) or `unknown` (it returned an error,
or the call broke). Everything except `released` counts against the budget. A tool error does not
prove that no money moved: woovi-mcp-server turns an HTTP timeout into a tool error, but Woovi may
have created the refund. Under-counting lets an agent spend past its mandate; over-counting only stops
it early.

### Reconcile: giving budget back only on proof

`pix-agent-guard reconcile` takes entries left `unknown` (or `reserved`, if a guard died mid-call) for
longer than `min_age_minutes`, and looks each one up upstream by its idempotency key:

- the lookup finds it → `committed`;
- the lookup fails with the configured not-found error (`WooviNotFoundError`) → `released`;
- any other answer (a timeout, a 500) → left as it is, for the next run.

Only "not found" releases, and only after a delay, so a refund that is still being processed is not
mistaken for one that never happened. The lookup goes through the same guard checks as an agent's
call: it must be a locked `read` tool.

### Idempotency keys: one key, one call

The guard fills in the upstream's idempotency argument (`correlation_id`) with `pag-<uuid>` when the
agent leaves it out. That gives every refund a name Woovi also knows, which is what reconcile looks up.

A key that was already used is refused, even for an honest retry. Retrying with the same key is only
safe if the upstream deduplicates, and the guard cannot know that. **woovi-mcp-server's fake API does
not**: the same `correlationID` created two refunds when tried during this milestone. If the guard
forwarded retries, money could move twice while the budget counted it once. So recovery from an
unknown outcome is reconcile's job, not the agent's.

### Why the ledger stores a hash of the target

The ledger is a better place for amounts than a log line, but it is still a copy of payment data.
For refunds the target is a charge id, but for a payout tool it would be a Pix key, which is personal
data. A SHA-256 is enough to answer "how much went to this target" without storing it.

### Why is a ledger outage a refusal?

Without the ledger the guard cannot know what was spent, so it cannot check a limit. `money_out`
calls are refused with "the spend ledger is unavailable"; read tools keep working. The audit line has
the error's type only: a database error message can include the connection string.

### Why the database URL comes from an environment variable

The config names the variable (`url_env`), never the URL, which usually holds a password. A config
with a `url` key is refused as an unknown key, so the secret cannot end up in a file that gets
committed.

## Questions to be ready for

**"What stops the model from just calling the upstream directly?"** The agent has no connection to it
and no credentials for it. The guard launches the upstream as its own child process and is the only
holder of its environment.

**"What if the upstream changes a tool while the guard is running?"** Today it is checked at startup
only; this is a stated limit. The fix is to re-list on `notifications/tools/list_changed` and re-check
fingerprints before each `money_out` call.

**"Why TOML and a hand-written evaluator, not OPA or Cedar?"** For M1 the policy is a lookup table, and
a policy language would add a dependency without adding a decision. Mandates in M2 have real
conditions (limits, recipients, time windows); that is where a policy engine is worth weighing.

**"How do you know a blocked refund never reached Woovi?"** The tests assert on the fake API's request
log: no POST to the charge refund endpoint was made (and a control test shows the same call without the guard does reach it), not only that the tool returned an error.

**"Why IntEnum for classes?"** Strictness is ordered (read < write < money_out), and the annotation
check is one comparison: `config_class < claimed_class`.

**"Why still no OPA or Cedar in M2?"** The mandate *is* the policy, and its shape is fixed: four
limits, targets, a window. The hard part is state (what was already spent), which a policy engine
does not hold; the guard would still need the counter. A policy language earns its place when
operators need conditions the mandate format cannot express.

**"Where should the issuer's private key live in production?"** In a KMS or HSM, with signing as an
audited operation, ideally behind a second approver. `keygen` writes a file only to make the demo
self-contained. Rotation is adding the new key under `[mandate.keys]`, re-signing, then removing the
old key, which also invalidates every mandate it signed.

**"What if the agent splits one big refund into many small ones?"** That is what the daily, monthly
and calls-per-day limits are for: the per-call limit alone would not stop it.

**"How do you prove two processes can't overspend?"** A CI test starts two real guard processes over
stdio against one Postgres, fires 20 refunds of R$ 10,00 split between them, and expects exactly 5
successes under a R$ 50,00 daily limit; then a third guard, started after both stopped, must refuse
the next refund. A lower-level test runs 50 reservations through two connection pools.

**"What if the agent times out and retries?"** The retry is refused if it reuses the key. The first
call stays `unknown`, counted; `reconcile` later finds the refund (committed) or proves it absent
(released). The agent is told to check the outcome, not to repeat the call.
