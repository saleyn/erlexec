# Proposal

## Why

All erlexec calls share one `exec` gen_server, which owns one `exec-port` OS process.
That port is a single pipe pair, and the gen_server handles every packet in one process.
Under heavy concurrent use (many callers starting, writing to, and stopping commands at
once), the single gen_server mailbox and the single port pipe become the bottleneck.
Adding threads or epoll reactors inside the C++ port would not remove this, because the
pipe and the Erlang-side gen_server are still single-threaded points of contention.

## What Changes

- Split the manager into N shards. Each shard is a `gen_server` that owns its own
  `exec-port` OS process and its own pipe pair.
- Route each call on the client side to one shard, chosen by `erlang:phash2(self(), N)`,
  so a given caller always uses the same shard and message ordering per caller is kept.
- Store the shard index alongside each `exec_mon` entry, keyed by OS pid, so that
  signal, stop, and group-exit operations go to the shard that owns the process.
- Keep the registered name `exec` as the default shard, so existing code calling
  `exec:run/2`, `exec:manage/2`, and friends keeps working without changes.
- Start the N shards under the application supervisor. The shard count is configured
  through the application environment, with a default of 1.
- The default stays N = 1, so behaviour is unchanged unless the caller opts in.

## Capabilities

### New Capabilities

- `exec-port-pool`: running several exec-port shards, client-side routing by caller, and
  shard-aware process tracking.

### Modified Capabilities

None. Existing public functions and message shapes are unchanged.

## Impact

- `src/exec.erl`: shard selection in the client API, shard index in `exec_mon`, supervisor
  children for N shards, and shard lookup in signal and stop paths.
- `src/exec_app.erl` / `src/exec_sup.erl`: start N children instead of one.
- `test/`: tests for N = 1 (unchanged behaviour) and N > 1 (routing, cross-shard kill and
  stop, shard crash isolation).
- Public API: additive only. A new application environment key selects the shard count.

## Out of Scope

- Multiple epoll or poll reactor threads inside one `exec-port`. This does not address the
  single-pipe bottleneck and is not part of this change.
- Changing the port protocol or the C++ event loop.
- Load-balancing a single caller across shards.

## Decision Gate

Benchmark with callgrind (`valgrind --tool=callgrind`) before changing the default shard
count. Do not raise the default above 1 unless the benchmark shows a gain.
