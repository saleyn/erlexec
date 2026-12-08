# Tasks

## 1. Output cap (process-output-limits)

- [ ] 1.1 Parse `{max_output, Bytes}`; accept positive integers and `infinity`, reject anything else at spawn time
- [ ] 1.2 Add head buffer and rolling tail buffer per stream in `exec_impl.cpp`
- [ ] 1.3 Insert the omission marker between head and tail when output is truncated
- [ ] 1.4 Track total and omitted byte counts per stream
- [ ] 1.5 Report truncation per stream to the owner at exit
- [ ] 1.6 Eunit tests: under cap, over cap (head and tail kept), unbounded producer, enabled without `{mode, ai}`, invalid cap, `infinity`

## 2. Idle timeout (process-idle-timeout)

- [ ] 2.1 Parse `{idle_timeout, Ms}`; accept positive integers and `infinity`, reject anything else at spawn time
- [ ] 2.2 Record last-output time per child in the port and check it in the watchdog loop
- [ ] 2.3 Terminate with SIGTERM then SIGKILL escalation when idle, reusing the `stop/1` path
- [ ] 2.4 Confirm `{timeout, Ms}` is unaffected and whichever fires first is the reported cause
- [ ] 2.5 Report idle termination in the exit notification
- [ ] 2.6 Eunit tests: silent process, active process, wall-clock first, enabled without `{mode, ai}`, invalid value, `infinity`

## 3. Spawn policy (process-spawn-policy)

- [ ] 3.1 Parse `{policy, Fun}` (arity 1) and reject other types at spawn time
- [ ] 3.2 Build the pending-spawn map (command, args, cwd, env) and call the policy in the caller before spawn
- [ ] 3.3 Handle `allow`, `{deny, Reason}`, and `{rewrite, NewCommand}`
- [ ] 3.4 Treat exceptions and unexpected return values as denial
- [ ] 3.5 Eunit tests: allow, deny (no OS process created), rewrite, crashing policy, enabled without `{mode, ai}`

## 4. Safe defaults (process-safe-defaults)

- [ ] 4.1 Read the current string-command handling in `exec.erl` and record its behaviour in the design before changing it (design Open Question)
- [ ] 4.2 Parse `{stdin, closed}`; attach child stdin to `/dev/null` and reject writes to it
- [ ] 4.3 Parse `{mode, shell}`; run string commands through `/bin/sh -c` only when set
- [ ] 4.4 Parse `{non_interactive, true}`; set `GIT_TERMINAL_PROMPT=0` and `DEBIAN_FRONTEND=noninteractive` unless the caller's env sets them
- [ ] 4.5 Eunit tests: closed stdin does not block, write rejected, shell opt-in, argv runs literally, caller env wins

## 5. Output normalisation (process-output-normalisation)

- [ ] 5.1 Parse `{normalise_output, true | Opts}` and reject unknown option names
- [ ] 5.2 Implement stateful ANSI CSI and OSC stripping per stream in `exec_impl.cpp`
- [ ] 5.3 Implement carriage-return collapse per line, with state across reads
- [ ] 5.4 Implement NUL detection and the `binary` flag in the exit report
- [ ] 5.5 Implement UTF-8 validation with U+FFFD replacement and per-stream replacement count
- [ ] 5.6 Order filters so `max_output` counts normalised bytes (design D15)
- [ ] 5.7 Eunit tests: colour codes, sequence split across reads, progress line, binary flag, invalid UTF-8 count, multi-byte split

## 6. Resource limits (process-resource-limits)

- [ ] 6.1 Parse `{rlimits, Limits}` for `fsize`, `as`, `cpu`, `nproc`; reject invalid values at spawn time
- [ ] 6.2 Apply each limit with `setrlimit` in the child before exec in `exec_impl.cpp`
- [ ] 6.3 Report a failed `setrlimit` to the port so the spawn fails with an error
- [ ] 6.4 Eunit tests: file size stops a large write, CPU stops a busy loop, invalid value, `infinity` removes a default
- [ ] 6.5 Confirm `nproc` is not applied by default under `{mode, ai}`

## 7. Network control (process-network-control)

- [ ] 7.1 Parse `{network, none | allow}`
- [ ] 7.2 On Linux, create a user and network namespace with loopback only for `{network, none}` in `exec_impl.cpp`
- [ ] 7.3 Fail the spawn if the namespace cannot be created
- [ ] 7.4 Refuse `{network, none}` on non-Linux platforms with an explicit error
- [ ] 7.5 Eunit tests: outbound connection fails under none, refusal on unsupported platforms, `{mode, ai}` leaves network alone

## 8. Mode resolution (process-ai-mode)

- [ ] 8.1 Parse the `mode` option: accept `ai` and `shell`, reject any other value and a repeated `mode` at spawn time; verify with eunit tests for each rejection
- [ ] 8.2 Expand `{mode, ai}` into the defaults listed in the spec in `exec.erl`, before the port opens; verify the resolved option list in a test
- [ ] 8.3 Apply resolution order per option: explicit value, then the `{mode, ai}` default, then off; verify with an explicit-override test
- [ ] 8.4 Deny the spawn with a named error when `{mode, ai}` is set and no `{policy, Fun}` is given; verify no OS process is created
- [ ] 8.5 Ensure the port receives only resolved options, never the `mode` option; verify by inspecting the options the port is opened with
- [ ] 8.6 Eunit tests: `{mode, ai}` alone (denied), `{mode, ai}` with policy, `{mode, shell}` alone, both modes in one call (rejected), explicit override, `infinity`, invalid value, opt-in features not enabled

## 9. Jobs (process-jobs)

- [ ] 9.1 Add `start_job/2` returning `{ok, JobId}`; keep `run/2` creating no job
- [ ] 9.2 Add the job registry to the `exec` gen_server: job id, port pid, session, status
- [ ] 9.3 Implement `job_status/1` with `running`, `{exited, Info}`, `{killed, Cause}`, and `{error, unknown_job}`
- [ ] 9.4 Add a per-stream ring buffer of `job_buffer` bytes filled from the output read path
- [ ] 9.5 Implement `job_output/2` returning chunk and new offset, with `truncated_before` when the buffer discarded older bytes
- [ ] 9.6 Implement `cancel_job/1` with stop escalation and cause `cancelled`; no-op on exited jobs
- [ ] 9.7 Implement `{session, Id}`, `session_jobs/1`, and `end_session/1` with cause `session_ended`
- [ ] 9.8 Implement 300 s retention after exit and `forget_job/1`
- [ ] 9.9 Ensure jobs keep running when their starter exits (design D13)
- [ ] 9.10 Eunit tests: status, incremental reads, discarded offset, cancel, session isolation, end_session, retention, starter exit

## 10. Audit (process-audit)

- [ ] 10.1 Parse `{audit, Fun}` (arity 1) and reject other types at spawn time
- [ ] 10.2 Add a supervised audit process that calls the callback asynchronously and catches exceptions
- [ ] 10.3 Emit `spawned`, `exited`, and `denied` events with the fields in the spec
- [ ] 10.4 Record `env_names` only, never values
- [ ] 10.5 Ensure `spawned` is delivered before `exited` for each process
- [ ] 10.6 Eunit tests: both events, secret values absent, failing callback isolated, denial recorded

## 11. Verify erlexec assumptions

- [ ] 11.1 Write an eunit test that starts a `kill_group` job, lets the BEAM exit abnormally, and checks no member of the group is still running; record the result in design.md, Missing erlexec features item 6
- [ ] 11.2 Write a test that runs `exec:run_container/1` with `timeout` and `on_timeout => kill` against podman and docker, then checks whether the container is still running; skip a runtime that is not installed; record the result in design.md, Missing erlexec features item 4
- [ ] 11.3 Measure the post-SIGKILL window with `kill_timeout` set to 5 and confirm it is 1 second; record the result in design.md, Missing erlexec features item 5

## 12. Required-mode cgroup and read-back (exec-enforcement-fail-closed)

- [ ] 12.1 Add a `required` flag to the cgroup option in `src/exec.erl` and make a required start fail when attach fails; verify with an eunit test that a required cgroup on a non-permitted path returns an error and starts no process
- [ ] 12.2 Read back each configured cgroup limit after attach and compare it with the configured value; verify with a test that a mismatched value stops the start and names the limit
- [ ] 12.3 Return the list of verified limits in the job's start record; verify with a test that a memory and pids limit both appear
- [ ] 12.4 Document the `required` flag and read-back in README.md under the cgroup section; verify the README example runs as written
- [ ] 12.5 Confirm that a non-required cgroup option still returns success on a failed attach, unchanged from today; verify with the existing cgroup tests passing

## 13. Container hardening (exec-container-hardening)

- [ ] 13.1 Add `pids_limit`, `cap_drop`, `read_only`, `user`, and `security_opt` (no-new-privileges) to `src/exec_container.erl`, mapped to runtime flags; verify with a unit test that the generated argv contains each flag
- [ ] 13.2 Reject invalid values (zero or negative `pids_limit`, unknown capability, root `user` without an explicit allow flag) before any runtime is invoked; verify with eunit tests that each case returns an error and starts no process
- [ ] 13.3 Add an explicit `none` network mode and make an empty `networks` list mean no network; verify with a container test that an outbound connection fails
- [ ] 13.4 Reject a hardening option the selected runtime does not support; verify with a test that names the unsupported option
- [ ] 13.5 Document the new container spec keys in `src/exec_container.erl` and README.md "Running a command in a container"; verify the documented example runs

## 14. Container cleanup on timeout and cancel

- [ ] 14.1 Give each container a generated name or cidfile and stop it through the runtime on timeout, cancel, and session end; verify with the container test from 1.2 that no container remains after the timeout
- [ ] 14.2 Apply the cleanup from 4.1 to the MCP session end path; verify with a test that closing the session stops its containers
- [ ] 14.3 Document the cleanup behavior and the runtime requirement in README.md; verify the README wording matches the observed behavior from 4.1

## 15. Profiles (exec-run-profiles)

- [ ] 15.1 Create `src/exec_profile.erl` with profile validation: name, mode, timeout, output limit, required limits, and allowed commands; verify with eunit tests that each missing required field is rejected with the profile name in the error
- [ ] 15.2 Implement mode selection so container profiles start through the container runner and host profiles through `exec:run/2`; verify with a test per mode
- [ ] 15.3 Require an explicit acknowledgment flag for a host-mode default profile; verify with a test that startup fails without the flag
- [ ] 15.4 Mark host-mode profiles as unsandboxed in the profile listing; verify with a test of the listing output
- [ ] 15.5 Document profile configuration with one example per mode in README.md; verify the example config loads

## 16. MCP server (exec-mcp-server)

- [ ] 16.1 Create `src/exec_mcp.erl` JSON-RPC framing over stdio, one message per line, with diagnostics on stderr only; verify with a test that malformed input returns a parse error and the server keeps serving
- [ ] 16.2 Implement `tools/list` and the four tools `run`, `read_output`, `stop`, and `list` with input schemas; verify with a test that an unknown tool and an extra field in `run` each return an error and start no process
- [ ] 16.3 Implement the session gen_server that owns jobs, with job ids, offset-based `read_output`, and session-scoped `list`; verify with tests for job ownership across two sessions
- [ ] 16.4 Implement `stop` with `kill_group` and `notify_group_exit`, reporting `stopping`, `stopped`, and `stopped_with_survivors`; verify with the group test from 1.1 driven through the MCP tool
- [ ] 16.5 Stop every owned job when the session ends and wait for group exit before returning; verify with a test that a disconnect during a running job leaves no process
- [ ] 16.6 Add the OTP application start function and embedded transport so a host supervisor can start the server without stdio; verify with a test that an embedded call to `run` returns a job id
- [ ] 16.7 Add a standalone release entry point that uses stdio; verify by piping `tools/list` into the release and checking the four tool names are returned
- [ ] 16.8 Document the MCP tools, the stdio and embedded usage, and the host-mode warning in README.md; verify the stdio example runs as written

## 17. Integration checks

- [ ] 17.1 Run an agent-style sequence through the stdio server: run a profile command, read its output, stop it, and confirm no process remains; verify with a scripted client and `ps`
- [ ] 17.2 Run the full eunit suite with `rebar3 eunit` on Linux; verify it passes, with container tests skipped only when no runtime is installed

## 18. Documentation and release

- [ ] 18.1 Document every new option in the `exec:cmd_option()` reference in `src/exec.erl`
- [ ] 18.2 Add a README section and a guide under `guides/`, including that `{mode, ai}` denies spawns without a policy and what it does not enable
- [ ] 18.3 Document platform behaviour for network control and rlimits
- [ ] 18.4 Add a CHANGELOG entry
- [ ] 18.5 Rebuild precompiled `exec-port` binaries for the supported platforms
