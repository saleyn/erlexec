# Testing Guide for erlexec

This document captures important lessons learned about testing erlexec across different platforms and environments.

## Cross-Platform Compatibility

### macOS CI Gotchas

#### ⚠️ /bin/true is not available on macOS CI runners

**Problem**: Tests that use `/bin/true` will fail with "cannot execute" on macOS CI.

**Solution**: Use `/bin/sh -c true` instead - the `true` builtin is available in all POSIX shells.

```erlang
% ❌ DON'T - fails on macOS CI
exec:run(["/bin/true"], [...])

% ✅ DO - works everywhere
exec:run(["/bin/sh", "-c", "true"], [...])
```

This applies to any command that might not be in standard locations. When in doubt, wrap with `/bin/sh -c`.

#### Unreaped zombies: `kill(-pgid, 0)` differs between macOS and Linux

**Problem**: A group member that has exited but was never reaped (a zombie whose
parent is alive) is handled differently by the two kernels. macOS can report the
group as empty (`kill(-pgid, 0)` returns ESRCH) while Linux keeps reporting it
as alive (`kill(-pgid, 0)` returns 0). The macOS answer also varies: macOS 27.2.1
(arm64) returns EPERM for a group whose only member is such a zombie. A test that
checks the group after a member becomes a zombie can pass on Linux and fail on
macOS.

**Solution**: Do not rely on a single `kill(-pgid, 0)` probe for group state.
Use the library's group-exit notification (`notify_group_exit`), which applies
the same rules on both platforms. Any new liveness check must handle both the
first probe and any recheck.

**Root cause** (issue #217): after the SIGKILL grace period, `check_children()`
in `c_src/exec_impl.cpp` re-probed the group with a bare `kill(-pgid, 0)` and
treated ESRCH as "dead". On macOS that probe can return ESRCH for an unreaped
zombie whose parent is still alive, so the recheck reported `{group_exit, GID,
ok}` instead of `timeout`. The zombie rules had been applied only to the first
probe.

**Kernel detail (verified on macOS CI)**: a zombie keeps its process group ID in
the kernel process table, and it stays listed in its group. The group can
therefore be found by reading the kernel process table (`sysctl(KERN_PROC_ALL)`
filtered by `e_pgid`), not by probing with `kill`.

**Fix** (`0a2996e`):
- Both liveness probes use the same rules. `group_alive` comes from `kill(-pgid,
  0)` (EPERM counts as alive), refined by `group_has_live_members()` (ignores
  orphan zombies reparented to PID 1) and `group_has_unreaped_child()` (a zombie
  member whose parent is not PID 1 keeps the group alive).
- macOS member lists come from `sysctl(KERN_PROC_ALL)`. `KERN_PROC_PGRP` is not
  used.
- `kill_group_members()` on macOS converts the `proc_listpids()` byte count to a
  PID count before indexing the `pids` array. The old code used the byte count
  and could read past the end of the array.

**Rule for new liveness checks**: call the same helper on both the first probe
and any recheck. A check that runs on only one path can pass in CI and still
fail on the other.

## Docker Container Limitations

### Process Group Notifications Unreliable in Docker

**Problem**: The `test_exec_issue_218` test suite fails in Docker containers
when running on Linux CI because managed process notifications don't work
reliably.

**Root Cause**:
- Docker uses PID namespace isolation
- The exec port runs in host namespace but child processes are in container
  namespace
- Signal delivery for process groups (via `kill(-(pgid), 0)`) behaves
  differently across namespace boundaries
- Zombie process handling differs in containerized environments

**Symptoms**:
- `receive_group_exit/2` timeouts waiting for `{group_exit, Pgid, Result}`
  message
- Approximately 5 test_exec_issue_218 tests fail per run when not skipped

**Solution**: Skip test_exec_issue_218 on Docker-based CI runners.

```erlang
case is_docker() of
  true -> {skip, "Issue #218 tests require managed process notifications (unreliable in Docker)"};
  false -> <actual tests>
end.
```

This is correct behavior, not a bug. The tests run successfully on:
- macOS CI (native, not containerized)
- Local development (native systems)

### PTY Mode: stdout and stderr are inseparable

**Problem**: When using `pty` mode in `exec:run()`, stdout and stderr cannot be captured separately.

**Reason**: In PTY (pseudo-terminal) mode, both stdout and stderr connect to the
same terminal device. The operating system does not distinguish between them.

**Example - with pty (combined output)**:
```erlang
{ok, Pid} = exec:run(["/bin/sh", "-c", "echo OUT; echo ERR >&2"],
  [stdout, stderr, pty])
% Both messages arrive mixed in one stream
% Cannot distinguish which came from stderr vs stdout
```

**Example - without pty (separate streams)**:
```erlang
{ok, Pid} = exec:run(["/bin/sh", "-c", "echo OUT; echo ERR >&2"],
  [stdout, stderr])
% stdout and stderr are properly separated:
% {stdout, ["OUT\n"]}
% {stderr, ["ERR\n"]}
```

**When to use PTY**: For interactive terminal emulation where merged output is acceptable.

**When to avoid PTY**: For structured output capture or when you need to
distinguish stream sources.

## Stress Test Configuration

### Concurrency Tuning

**Default Setting**: 900 concurrent processes

The stress test uses dynamic timeout calculation based on concurrency:
- Timeout = `max(300, N div 2 + 100)` where N = process count
- For 900 processes: ~550 second timeout, completes in ~10 seconds
- For 200 processes: ~300 second timeout, completes in ~2 seconds

**Why 900 is safe**: Prior investigation showed that 900 processes worked fine
on Dec 6, 2026. The earlier CI cancellations were NOT due to process count, but
due to test_exec_issue_218 running on Docker (where it fails and leaves
lingering process groups). With proper Docker skip in place, 900 processes is
safe.

**Override for Local Testing**:
```bash
# Default (900 processes, ~10 seconds)
rebar3 eunit -m test_exec

# Less stress (200 processes, ~2 seconds for faster feedback)
RUN_COUNT=200 rebar3 eunit -m test_exec

# Minimal stress (10 processes, fastest)
RUN_COUNT=10 rebar3 eunit -m test_exec
```

**Investigation History**: The stress test was temporarily reduced to 200 as a
symptom fix when CI was cancelling tests. Root cause analysis revealed the
actual problem was lingering process groups from test_exec_issue_218 running in
Docker containers, not the concurrency level itself.

## Investigation Tools

### Process Group Diagnostics

For investigating process group behavior differences between native and Docker environments:

**Test Suite**: `test/test_docker_pgid.erl`

Tests available:
- `test_process_group_cleanup` - Verifies groups transition alive→dead
- `test_zombie_accumulation` - Detects zombie process leaks
- `test_group_state_after_sigkill` - Checks post-SIGKILL state
- `test_group_state_reporting` - Detailed group state inspection

**Run with debug output**:
```bash
rebar3 eunit -m test_docker_pgid -v
```

**Debug Logging**: The C++ code logs process group liveness checks:
```
Group liveness check: pgid=12345, kill_result=-1, errno=3(No such process),
  alive=no, sigterm_sent=yes, sigkill_sent=no
```

Shows:
- Result of `kill(-(pgid), 0)` syscall
- errno value and name
- Whether group is alive or dead
- Signal states

**Investigation Strategy**:
1. Run test suite on macOS locally (baseline)
2. Run on native Linux (should match macOS)
3. Run in Docker container (compare behavior)
4. If Docker differs: investigate namespace isolation, signal delivery, zombie
   handling

## CI Environment Characteristics

| Environment | Type | stdout/stderr | Process Groups | PTY Support |
|---|---|---|---|---|
| macOS CI | Native | Separate | ✅ Works | ✅ |
| Linux GNU-14 CI | Docker | Separate | ⚠️ Unreliable | ✅ |
| Linux LLVM-18 CI | Docker | Separate | ⚠️ Unreliable | ✅ |

## Best Practices

1. **Avoid hardcoded tool paths** - Use `/bin/sh -c` wrappers for portability
2. **Use dynamic timeouts** - Base them on test complexity/concurrency
3. **Document platform differences** - Explain why tests behave differently
4. **Test on native platforms** - Process group features need native OS access
5. **Skip Docker tests when necessary** - Don't force tests to work in
   incompatible environments
6. **Use investigation tools** - When adding process group features, compare
   native vs Docker behavior

## Related Documentation

- [Graphs Guide](../graphs.md) - Graph pipeline documentation
- [Precompiled Binaries Guide](../precompiled-binaries.md) - Binary compilation
