# Design

## Context

Output reaches the Erlang owner through the port: the C++ `exec-port` reads child stdout and
stderr and forwards each chunk as a term. Wall-clock `{timeout, Ms}` is already a watchdog in the
port (`exec_impl.cpp`, around the spawn loop), and `stats` already sends a per-process message just
before the exit notification. Spawn options are validated in `check_cmd_options/5` in `exec.erl`.
See proposal.md for motivation.

The agent MCP server, execution profiles, and container hardening sit on top of these
primitives and the container runner in `src/exec_container.erl`. They are described in the
"Agent MCP server" section below.

## Goals / Non-Goals

**Goals**
- Enforce byte-level limits (output cap, file size, memory, CPU) where the bytes are produced or
  read, so excess never reaches the owner's mailbox.
- Enforce time-based limits (idle timeout) in the existing watchdog loop.
- Run the policy hook and audit callback outside the port's hot path.
- Let every guard and safe default be enabled on its own, and let `{mode, ai}` enable a documented set.
- Make every refusal explicit: an unsupported or failed guard fails the spawn rather than being skipped.

**Non-Goals**
- No seccomp or erlexec-owned filesystem isolation. erlexec does not implement a container runtime:
  container hardening maps onto the runtime's own flags (see the exec-container-hardening spec).
- Host-mode execution is not made safe. Host profiles are documented as unsandboxed.
- No expect-style interaction; stdin closing is the only stdin change.
- No Windows support in this change.
- No change to the existing `{timeout, Ms}` or `stats` semantics.

## Decisions

**D1. Enforce the output cap in the C++ port, not in Erlang.**
The port counts bytes on each stream as it reads them from the child. It forwards the first N bytes
(head), keeps the last N bytes in a ring buffer (tail), and drops the middle. The exit notification
reports `truncated` and the total byte count per stream. Nothing above the cap reaches the owner's
mailbox.

Unit: bytes, not lines. A line cap cannot bound memory, because one unterminated line of any length
would pass it, and binary output has no lines. A line-based view for the agent can be added later as
a presentation option applied to the already-capped output.

Alternative: forward everything and truncate in the owner. Rejected: a fast producer would still
flood the mailbox and cost CPU for every byte. Trade-off: head/tail logic lives in C++ and is tested
through the port.

**D2. Head and rolling tail buffers per stream.**
The head fills to `Bytes/2`. Later bytes go into a ring buffer of `Bytes/2` that overwrites the
oldest bytes. Memory is bounded at `Bytes` per stream plus the read buffer.

**D3. Idle timer is reset by the port.**
The port records the time of the last read on each child's stdout and stderr and checks it in the
existing watchdog loop. An Erlang-side timer would need a message per chunk and fire late.

**D4. Policy runs in the caller, synchronously, before the port opens.**
`{policy, Fun}` is evaluated in `exec:run/2,3` and `exec:start_job/2` before the gen_server call
that spawns the port. A crash in the policy becomes a denial (fail closed).

**D5. One report shape for guard outcomes.**
Truncation, idle termination, normalisation counts, and binary flags are reported through the
existing exit notification path, using a map of the same shape as `stats`. A refused spawn returns
an error from the spawn call and never reaches the exit notification; it is reported to audit only.

**D6. `{mode, ai}` is resolved in Erlang into individual options.**
`exec.erl` expands `{mode, ai}` into the individual options before the port opens, including
`stdin` closed, argv-only, `non_interactive`, and the default `rlimits`. The port never sees
the `mode` option. Alternative: have the port understand it. Rejected: duplicates defaults in two languages.

**D7. Precedence and `infinity`.**
Resolution per option: explicit value, then `{mode, ai}` default, then off. `infinity` is the only way to
remove one `{mode, ai}` default, which avoids a second boolean per option.

**D8. `{mode, ai}` without a policy denies every spawn.**
Command approval is the one thing the library cannot choose for the application. Denial names the
missing policy so the mistake shows on the first spawn.

**D9. Argv-only under `{mode, ai}` is enforced in Erlang, before spawn.**
A string command is rejected in `exec.erl` when `{mode, ai}` is set. The check happens in the caller
so the rejected command never reaches the port. The `mode` option takes one value, so `{mode, shell}`
cannot be set in the same call; a caller who needs a shell under `{mode, ai}` passes the argument list
`["/bin/sh", "-c", Cmd]` explicitly. **Open:** the current
handling of string commands outside `{mode, ai}` must be read in `exec.erl` before implementation; this
design does not assume it. Outside `{mode, ai}` its behaviour is unchanged.

**D10. Resource limits are applied in the child, before exec.**
`setrlimit` runs in the forked child in `exec_impl.cpp`, so limits apply to the process and its
descendants and not to the port. A failed `setrlimit` makes the child report an error to the port,
which fails the spawn. `nproc` is excluded from the `{mode, ai}` defaults because `RLIMIT_NPROC` counts
processes for the whole user and could prevent the spawn itself.

**D11. Network restriction uses a Linux network namespace.**
`{network, none}` runs the child in a new user and network namespace with only loopback. Where the
namespace cannot be created, the spawn fails. Other platforms refuse the option. Not part of `{mode, ai}`
(D6), because it depends on kernel configuration the library does not control.

**D12. Jobs live in an Erlang registry; output is buffered in the port.**
A job registry in the `exec` gen_server maps job ids to port pids, session tags, and status. Each job
keeps a bounded ring buffer of its recent output (`job_buffer`, default 1 MiB per stream), filled from
the same read path as `max_output`. Reads from an offset return `truncated_before` when the buffer has
discarded older bytes. Jobs are independent of the process that started them (D13 handles the exit
cases).

**D13. Jobs are not owned by their starter.**
A job is removed only by its own guards, cancellation, ending its session, or retention expiry. This
lets an agent start a job in one tool call and poll it in later ones. Alternative: link the job to the
starter. Rejected because an agent's tool-call process is short-lived.

**D14. Audit is delivered asynchronously.**
Audit events are sent to a per-application audit process that calls the callback. The spawn and exit
paths only send a message. This keeps a slow callback from blocking spawns, at the cost that events
can arrive slightly after the exit notification. Events for one job stay ordered because they come
from one sender.

**D15. Normalisation is a stateful filter in the port.**
ANSI sequence parsing, carriage-return collapse, and UTF-8 validation keep state across reads. Each
stream has its own filter instance. The filter runs before `max_output`, so that the cap counts the
normalised bytes delivered.

## Agent MCP server

The MCP server is a separate OTP module set on top of erlexec. `exec_mcp` (protocol and tool
dispatch) and `exec_profile` (profile loading and validation) call the public `exec` API.
`exec.erl` gains only the options the guards need, plus the cgroup `required` mode.


**M1. MCP server is a separate OTP module on top of erlexec, not inside `exec.erl`**

`exec_mcp` (protocol and tool dispatch) and `exec_profile` (profile loading and
validation) are new modules that call the public `exec` API. `exec.erl` gains only the
options that the library-side changes need.

Alternative considered: adding MCP handling to `exec.erl`. Rejected because the protocol
has its own lifecycle (sessions, transport) that should not complicate the process-control
module.

**M2. Session owns jobs; jobs are killed when the session ends**

Each MCP session is a gen_server. It starts jobs through `exec:run/2` with
`kill_group`, `notify_group_exit`, and a monitor, and keeps a map from job id to OS pid
and group id. When the session terminates, it calls `exec:stop/1` on every job that has
not reported `'DOWN'`, and waits for `{group_exit, GID, _}` for each before exiting.

Alternative considered: relying on the port to kill children when the BEAM exits. Not
chosen as the primary mechanism, because nothing in the current erlexec code documents
that children are killed when the BEAM exits. Design adds a test that checks it.

**M3. Profiles are data validated at startup**

Profiles are maps loaded from application config (or passed to the embedded start
function). Validation runs once. `run` looks a profile up by name and builds the exec
options from it; the call's arguments can only supply the command (and only where the
profile allows free-form commands). There is no path from call arguments into limit
options.

**M4. Container mode is the default; host mode needs an acknowledgment flag**

See the spec `exec-run-profiles`. The flag name and its location are decided in tasks.

**M5. Required limits are checked by reading back, not by trusting the write**

For cgroup limits, after attaching the process the server reads the limit file back and
compares it with the configured value. A mismatch or read failure stops the start. This
is the only way to know a limit took effect on a system where writes can succeed and
still be ignored.

Alternative considered: trust the cgroup write's return value. Rejected because the
current erlexec cgroup code logs and continues on failure, so a write error alone is not
a reliable signal to a caller.


These are gaps in erlexec as it exists now. Items 1 to 4 are required for this change.
Items 5 to 7 are recommended but can be deferred.

**M6. The standalone server reuses glazer's JSON decoder, encoder, and schema validator through an
erl_nif-compatible term arena.**
The C++ `exec-mcp-server` parses and validates agent input with glazer's `glazer_json.hpp`,
`glazer_json_schema*.hpp`, and their encoder, compiled without the BEAM. These headers include
`erl_nif.h` and use about 90 `enif_*` functions and types. The standalone build provides an
erl_nif-compatible implementation of those functions over an arena, so glazer's sources compile
unchanged in both the NIF build and the standalone build. Set `GLAZER_SHIM_TERMS` in the standalone
build so term types come from `enif_term_type`, as the existing shim path already expects.

The arena implements atoms as interned strings, lists and tuples as arena nodes, maps as key-sorted
arrays, and binaries as arena-backed bytes. Three areas need care to match BEAM behaviour: term
ordering (`enif_compare`), which the schema validator relies on through map key order; the bignum
representation used by the decoder; and `enif_term_to_binary` / `enif_binary_to_term`, which are
used in a few places.

The JSON-RPC 2.0 envelope (`id`, batches, notifications, `method` and `params` types) is expressed
as a JSON Schema and checked by the same validator as method parameters. Rules that JSON Schema
cannot express, such as the `id` rules for responses, are small C++ checks next to the schema.

Alternatives considered:
- Template the decoder and validator over a term backend. Cleaner, but it changes the NIF code
  paths that glazer depends on for performance, so it is the fallback if the shim cannot match
  BEAM behaviour closely enough.
- Write a separate JSON parser for the standalone server. Rejected: it duplicates a tested parser and
  its nesting-depth limits, and the server would then have two parsers to keep correct.

Risks and trade-offs:
- [Shim behaviour diverges from BEAM] -> Run glazer's existing NIF test suite against the shim build
  for the functions the validator uses, and fail the build on any difference.
- [Hot-path cost of the shim] -> The benchmarks in `c_src/tools` show parser costs without the BEAM;
  measure the shim build the same way before relying on it for large inputs.
- [Depends on this change's C++ MCP server decision] -> M1 (an Erlang MCP module) and D6 (resolving
  `mode` in Erlang) assume an Erlang server. This decision assumes the server is C++, so M1 and D6
  must be revised together with it.

**Open:** check which of the hard `enif_*` functions the validator calls on its hot path, to see how
much BEAM semantics the shim must reproduce before choosing between the shim and templating.

### Missing erlexec features

1. **Required-mode cgroup option.** Today `{cgroup, ...}` is best-effort: when the cgroup
   cannot be created or attached, the command runs without the limit and no error is
   returned (`src/exec.erl` cgroup option docs; `c_src/exec_impl.cpp`). Needed: a
   `required` flag that makes the start fail, and a result that lists which limits were
   applied.

2. **Read-back verification of applied limits.** No API reports the effective value of a
   cgroup controller after start. Needed: a verification call, or a start record that
   includes the values read back.

3. **Container hardening keys.** `exec_container` supports `image`, `command`, `args`,
   `env`, `volumes`, `networks`, `ports`, `memory_limit`, `cpu_limit`, `runtime`,
   `remove`, `timeout`, `on_timeout`, and `start_timeout`. It has no `pids_limit`,
   `cap_drop`, `security_opt`, `read_only`, `user`, or explicit "no network" mode.
   Needed: all of these, mapped to runtime flags, with rejection when the runtime lacks
   support (see the `exec-container-hardening` spec).

4. **Container cleanup on timeout.** `on_timeout => kill` only kills the host-side
   client process that `exec:run` started (`src/exec_container.erl`). The container is
   not stopped by name or by a cidfile, so it may keep running after its client is killed.
   This is unverified and must be tested with podman and docker before the design relies
   on either runtime. Needed: a cidfile or a generated container name, and an explicit
   `stop` (or `rm -f`) through the runtime on timeout, cancel, or session end.

5. **Post-SIGKILL window is hard-coded.** After SIGKILL, the deadline is reset with
   `cmd.grp_clean_deadline.set(now, 1)` (`c_src/exec_impl.cpp`, check_group_cleanup_escalation),
   so the wait after SIGKILL is always 1 second, whatever `kill_timeout` is. The option
   documents one window. Needed: either use `kill_timeout` for both windows, or document
   the 1-second post-SIGKILL window and make it configurable.

6. **Process-group guarantee when the BEAM exits.** There is no documented guarantee
   that process groups started with `kill_group` are cleaned up when the Erlang VM exits
   abnormally. Needed: a test that confirms it, and if it does not hold, a cleanup path
   that the MCP server can rely on.

7. **Reaping state visibility.** Group cleanup reports only `ok` or `timeout`. Callers
   cannot see how many members survived. Needed: the surviving count in the
   `{group_exit, GID, timeout}` result, for the `stopped_with_survivors` state in the
   `exec-mcp-server` spec.

## Risks / Trade-offs

- [Head/tail split loses the middle of a log that matters] -> Document it; callers can pass
  `{max_output, infinity}` or use job reads, which keep a separate buffer.
- [Idle timeout kills a legitimately quiet job] -> Off unless enabled; the 60 s `{mode, ai}` default can
  be overridden or removed per option.
- [`{mode, ai}` denies spawns a caller expected to work] -> Errors name the missing option (D8, D9).
- [Network namespaces need kernel support] -> Refusal, never silent (D11). Documented per platform.
- [Jobs leak if the application never ends sessions or forgets jobs] -> 300 s retention bounds
  finished jobs; running jobs of an abandoned session remain until cancelled. Documented.
- [Audit events can be lost if the audit process crashes] -> The audit process is supervised; loss is
  logged. Audit is not a delivery guarantee.
- [Normalisation changes bytes the caller might want exactly] -> Opt-in; `normalise_output` absent
  leaves output unchanged.
- [C++ changes require rebuilt precompiled binaries] -> Publish new binaries with the release; keep the
  source build path working.
- [Container cleanup is unverified] -> Task group 14 tests that the container is gone after a
  timeout with each runtime. Container mode is not documented as safe for long jobs until it passes.
- [Cgroup write succeeds but the limit is ignored] -> Read-back verification (M5). Limits that cannot be
  read back are treated as not applied.
- [Fail-closed breaks existing callers] -> Only the new `required` flag changes behaviour.
- [Profile sprawl] -> Profiles are validated at startup and unknown fields are rejected.
- [Hard-coded 1 s post-SIGKILL window] -> Missing erlexec features item 5. Until resolved, MCP `stop` latency is
  at least `kill_timeout` plus 1 s, documented as such.
- [Scope of this change grows] -> Phase the MCP work after the guards: the server can ship with
  `kill_group`, `notify_group_exit`, timeouts, and containers before the output cap and idle timeout land.
- [Policy and audit callbacks are functions and cannot be serialised] -> Policy receives a plain map
  the application can log.

## Migration Plan

Additive change. No existing option changes meaning, and no default changes for callers who pass none
of the new options. Rollback removes the options; callers that do not pass them are unaffected.

### Agent MCP server rollout

Ordered rollout, each step opt-in:

This is additive. No existing erlexec option changes behavior.

1. Land the guards (tasks 1-10), or the subset the MCP tasks need.
2. Land the required-mode cgroup option and read-back verification.
3. Land the container hardening keys and the container cleanup fix, after the timeout
   test passes for podman and docker.
4. Land `exec_profile` and `exec_mcp` behind a `{enabled, false}` default, so no existing
   application starts the server by accident.
5. Document host-mode profiles as unsandboxed in the README.

Rollback: remove the MCP application from the release. The erlexec library changes
can stay, because each is opt-in.

## Open Questions

- Read the current handling of string commands in `exec.erl` before implementing D9. This must be
  settled first, because it decides how much code the argv check touches.
- Should the exit report use the `stats` map or a separate `{exec_report, OsPid, Map}` message?
  Decide with the implementation; both satisfy the specs.
- Are the defaults (65536 bytes, 60000 ms, 1 GiB, 2 GiB, 600 s, 1 MiB job buffer, 300 s retention)
  right? They are proposed values, not measured ones.
