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
