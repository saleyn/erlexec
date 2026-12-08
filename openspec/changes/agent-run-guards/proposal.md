# Proposal

## Why

Programs that run OS commands on behalf of an AI agent fail in predictable ways.
A single command can produce output large enough to overwhelm the model's context,
or noisy enough (escape codes, progress bars, binary data) to waste it.
A command can go silent or block on terminal input and wait until a long wall-clock
timeout expires. An agent can issue a command that the application never intended to
allow, including one built with shell syntax that runs more than was requested. Agents
also start background services and forget them, cannot poll long jobs without blocking
a tool call, can exhaust disk, memory, or process slots, can reach any network host, and
leave no uniform record of what ran.

erlexec already has wall-clock timeouts, process statistics, and process groups, but
none of them bound output size, detect silence, prevent blocking input, give the
application a hook to approve a command before it runs, track jobs by session, or
record a uniform audit trail.

Agents usually reach these guards through a general-purpose shell, which can read and
write anything the user can and leaves processes behind when a tool call times out.
Applications that give agents command execution need named profiles with bounded
resources and reliable cleanup, exposed through the Model Context Protocol (MCP). The
erlexec primitives for this exist (process groups, `kill_group`, `notify_group_exit`,
rusage, cgroups, and a container runner), but a profile cannot yet be enforced, a
requested limit can be silently ignored, and the container runner exposes no hardening
options.

Callers should be able to adopt these guards one at a time, or switch on the safe
subset together with a single option when the command comes from an AI agent.

## What Changes

Guards and defaults:

- Add an output cap to a spawned process: keep the first and last N bytes of each
  stream, drop the middle, and report that truncation happened along with the total
  byte count. Enabled by `{max_output, Bytes}`.
- Add an idle timeout: terminate a process that produces no stdout or stderr output
  for a configured period. Enabled by `{idle_timeout, Ms}`. The existing wall-clock
  `{timeout, Ms}` is unchanged.
- Add a spawn policy hook: an application-supplied function that is called with the
  command, arguments, working directory, and environment before spawn, and returns
  `allow`, `{deny, Reason}`, or `{rewrite, NewCommand}`. Enabled by `{policy, Fun}`.
- Add a `{mode, ai}` option that enables the three guards above together with
  defaults. Without an explicit `{policy, Fun}`, `{mode, ai}` denies every spawn, so the
  mode fails closed.
- An explicit guard option overrides the `{mode, ai}` default for that guard. The value
  `infinity` disables a single guard under `{mode, ai}`.
- Report the outcome of the guards (truncated, idle-timed-out, denied) to the owner
  process in the exit notification, using the same result shape for all three.

Safe defaults for agent-issued commands:

- Add a stdin default: standard input of a spawned process is closed (or attached to
  `/dev/null`) unless the caller provides input, so a command that reads from the
  terminal fails immediately rather than blocking. Enabled by `{stdin, closed}`.
  Proposed: included in `{mode, ai}`.
- Add an argv default: a command is run from an argument list without a shell by
  default. Running through a shell requires an explicit `{mode, shell}` option. Under
  `{mode, ai}`, a command string that would need a shell is rejected rather than run; a caller
  who needs a shell there passes `["/bin/sh", "-c", Cmd]` as the argument list.
  The `mode` option takes one value, so `{mode, ai}` and `{mode, shell}` cannot be combined.
  Proposed: included in `{mode, ai}`.
- Add a set of environment defaults for non-interactive operation, such as
  `GIT_TERMINAL_PROMPT=0`, applied when the caller opts in with `{non_interactive, true}`.
  Proposed: included in `{mode, ai}`.

Output handling:

- Add an output normalisation option, `{normalise_output, Opts}`, that strips ANSI escape
  sequences, collapses carriage-return progress updates to their final line, flags
  binary output, and ensures the delivered text is valid UTF-8 (invalid bytes replaced
  and counted).

Job handling for long-running commands:

- Add a job handle: a spawn returns an identifier that the owner can use to query status
  (running, exited, or killed, with its cause), read output since a given offset, and
  cancel the job. This lets an agent poll a long command across several tool calls
  without blocking one.
- Add session tracking: a spawn can be tagged with a session identifier. The library can
  list the live jobs for a session and terminate all of them when the session ends.

Resource and network limits:

- Add per-process resource limits: maximum file size written, maximum number of processes,
  maximum address space, and maximum CPU seconds, applied with `setrlimit` before exec.
  Enabled by `{rlimits, [...]}`. Proposed: a conservative default set is included in
  `{mode, ai}`.
- Add a network option, `{network, none | allow}`, that runs the process without network
  access where the platform supports it (for example, a network namespace on Linux). Where
  the platform cannot enforce it, the spawn is refused with an error rather than silently
  allowed. Enabled by `{network, none}`. Not proposed for `{mode, ai}` until the platform
  behaviour is confirmed.

Audit:

- Add an audit event for each spawn and each exit, carrying the command, argv, working
  directory, a summary of env changes (names only, not values), the session identifier if
  any, exit status, duration, and which guards fired. Delivered to an application-supplied
  callback, enabled by `{audit, Fun}`.

Agent MCP server and execution profiles:

- Add an MCP server, `exec-mcp-server`, that speaks JSON-RPC over stdio and exposes
  `run`, `read_output`, `stop`, and `list`. It ships as a standalone release and as an
  OTP application that a host supervisor can start with an embedded transport.
- Add named execution profiles, `exec-run-profiles`. A profile binds a command set, a
  mode (`container` or `host`), a timeout, an output limit, and required limits. The
  agent selects a profile by name and cannot supply limits, mode, or runtime settings.
  Host-mode profiles are marked unsandboxed and are not the default.
- Add container hardening keys to the container spec, `exec-container-hardening`:
  `pids_limit`, `cap_drop` (default `ALL`), `security_opt` (no-new-privileges),
  `read_only` (default true), `user` (root rejected unless allowed), and an explicit
  `none` network mode. An unsupported option on the selected runtime is an error.
- Add fail-closed enforcement, `exec-enforcement-fail-closed`. A `required` cgroup
  limit is read back after attach and the command does not start if it cannot be
  verified. The existing best-effort cgroup behaviour is unchanged for callers that do
  not mark a limit required.
- Container cleanup: a container run gets a generated name or cidfile and is stopped
  through the runtime on timeout, cancel, and session end. Killing the host-side client
  alone is not enough (see design.md, missing features).

Callers that pass none of the new options see no behaviour change.

## Capabilities

### New Capabilities

- `process-output-limits`: bounding the size of stdout and stderr delivered for a
  spawned process, with head and tail retention and truncation reporting.
- `process-idle-timeout`: terminating a spawned process that stops producing output
  for a configured period.
- `process-spawn-policy`: an application hook that allows, denies, or rewrites a
  command before it is spawned.
- `process-ai-mode`: a single option that enables the guards together with defaults,
  and how it combines with the individual options.
- `process-safe-defaults`: closed stdin, argv-only execution, and non-interactive
  environment defaults for agent-issued commands.
- `process-output-normalisation`: stripping escape sequences, collapsing progress
  output, flagging binary data, and enforcing valid UTF-8 in delivered output.
- `process-jobs`: job handles with status, offset-based output reads, and cancellation,
  plus session tagging, listing, and bulk termination.
- `process-resource-limits`: per-process rlimits on file size, process count, memory,
  and CPU time.
- `process-network-control`: running a process without network access where the platform
  can enforce it, and refusing the spawn where it cannot.
- `process-audit`: a per-spawn and per-exit audit event delivered to an application
  callback.
- `exec-mcp-server`: the MCP JSON-RPC interface (`run`, `read_output`, `stop`, `list`),
  its stdio transport, and the OTP application that embeds it. Job state comes from
  `process-jobs`.
- `exec-run-profiles`: named profiles, their schema, the rule that agents cannot
  override profile limits, and mode selection (container or host).
- `exec-container-hardening`: container spec keys that restrict privileges, filesystem
  writes, process count, user identity, and network access.
- `exec-enforcement-fail-closed`: required cgroup limits verified by read-back before
  the command starts.

### Modified Capabilities

None. No main specs exist yet under `openspec/specs/`, so there are no existing
requirements to change.

## Impact

- `src/exec.erl`: option parsing in `check_cmd_options/5`, resolution of `{mode, ai}` and
  safe defaults into individual options before the port is opened, the policy hook call
  in the caller before spawn, job registry and session tables, and the new report and
  audit message handling.
- `c_src/exec_impl.cpp`: byte counting, truncation, and normalisation on the stdout and
  stderr paths; a per-process idle timer alongside the existing `{timeout, Ms}` watchdog;
  stdin setup; `setrlimit` before exec; network namespace setup where supported; and
  offset-addressable output retention for job reads. The port never receives the `mode` option;
  it receives only the resolved options.
- `test/test_exec.erl`: new eunit cases for each capability and for `{mode, ai}` combinations.
- `README.md` and `guides/`: documentation for the new options.
- Public API: additive only. Existing options and message shapes are unchanged. The
  job handle and audit callback are new public surface and need review before release.
- `src/exec_container.erl`: hardening keys mapped to runtime flags, cidfile or generated
  container names, and stop-through-runtime on timeout, cancel, and session end.
- `src/exec_mcp.erl` (protocol and tool dispatch) and `src/exec_profile.erl` (profile
  validation and resolution): new modules, present only in the MCP application.
- Host application supervision: the MCP application is disabled by default so existing
  applications do not start it by accident.
- Precompiled `exec-port` binaries will need rebuilding for the C++ changes.
- Platform support: rlimits and network control are Linux-specific in their strongest
  form; behaviour on other platforms must be specified per capability.

## Assumptions

- The MCP server ships in this repository, under the same release as erlexec.
- The default profile for agent use is container mode, and host mode requires an explicit
  profile and an acknowledgment flag.
- Podman is preferred when both runtimes exist. Rootless operation is documented as the
  recommended setup.

## Out of Scope

- Full sandbox escape prevention beyond what the container runtime provides.
- Windows and macOS enforcement of cgroup or rlimit limits.
- Authentication between the MCP client and server beyond the process boundary (stdio
  ties the server to its parent).
- A hosted or multi-tenant service.
