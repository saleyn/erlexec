# Design

## Context

Today `exec` is a single `gen_server` (`src/exec.erl`) that opens one `exec-port` with
`{packet,2}` framing and handles every request, reply, and `group_exit` notification in
one process. Each command is tracked in the `exec_mon` ETS table, keyed by OS pid.

## Goals / Non-Goals

**Goals**
- Remove the single-gen_server and single-pipe bottleneck for concurrent callers.
- Keep the public API and message shapes unchanged, and keep `exec` as the default name.
- Keep per-caller ordering: one caller's calls reach one shard in order.

**Non-Goals**
- Threads or epoll reactors inside one `exec-port`.
- Cross-shard load balancing for one caller.

## Decisions

**D1. Shards are separate `gen_server`s, each with its own `exec-port`.**
Each shard owns a port, so each shard has its own pipe and its own mailbox. Crash
isolation follows: a crashed port only affects the commands on that shard.

**D2. Route on the client side by caller pid.**
`erlang:phash2(self(), N)` picks the shard. No extra hop through a router process. The
same caller always lands on the same shard. Trade-off: uneven load if few callers exist.

**D3. Record the shard in `exec_mon`.**
Each entry gets the shard identity (a registered name or index). Operations that act on an
existing OS pid (`kill`, `stop`, `send`, `group_exit`) read the entry and go to the
owning shard, not to the caller's shard.

**D4. `exec` is shard 0.**
The registered name `exec` stays as shard 0 so that existing callers and tests need no
changes. Other shards are registered as `exec_<i>`.

**D5. Default N = 1.**
The shard count comes from the application environment. The default keeps today's
single-shard behaviour.

**D6. Measure before changing the default.**
Use callgrind on a concurrent benchmark for N = 1, 2, 4, and 8 before recommending a
default. Use `valgrind --tool=callgrind`, not perf.

## Risks

- `exec_mon` lookups now need the shard in the path, so any code path that assumes a single
  owner must be found and updated.
- Shard crashes restart under the supervisor, and commands on the crashed shard are lost.
  Each shard needs the same `group_exit` notification rules as today.
