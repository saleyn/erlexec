![Banner](https://github.com/saleyn/erlexec/blob/master/assets/erlexec-banner.png)

# Erlexec - OS Process Manager for the Erlang VM

[![build](https://github.com/saleyn/erlexec/actions/workflows/erlang.yaml/badge.svg)](https://github.com/saleyn/erlexec/actions/workflows/erlang.yaml)
[![Hex.pm](https://img.shields.io/hexpm/v/erlexec.svg)](https://hex.pm/packages/erlexec)
[![Hex.pm](https://img.shields.io/hexpm/dt/erlexec.svg)](https://hex.pm/packages/erlexec)

**Author** Serge Aleynikov <saleyn(at)gmail.com>

## Summary

Execute and control OS processes from Erlang/OTP.

This project implements an Erlang application with a C++ port program that gives
light-weight Erlang processes fine-grain control over execution of OS processes.

Erlexec began as a toy project, built to overcome the limitations of Erlang/OTP
in reliably managing OS processes. Since its inception around 2003 it has
matured into a solid, featureful library. Along the way, extensive testing and
systems programming have given us a deep understanding of process management,
and we have built that hard-won knowledge into the library.

The following features are supported:

* Start/stop OS commands and get their OS process IDs, and termination reason
  (exit code, signal number, core dump status).
* Support OS commands with unicode characters.
* Manage/monitor externally started OS processes.
* Execute OS processes synchronously and asynchronously.
* Set OS command's working directory, environment, process group, effective user, process priority.
* Provide custom termination command for killing a process or relying on
  default SIGTERM/SIGKILL behavior.
* Specify custom timeout for SIGKILL after the termination command or SIGTERM
  was executed and the running OS child process is still alive.
* Link Erlang processes to OS processes (via intermediate Erlang Pids that are linked
  to an associated OS process), so that the termination of an OS process results
  in termination of an Erlang Pid, and vice versa.
* Monitor termination of OS processes using `erlang:monitor/2`.
* Terminate all processes belonging to an OS process group.
* Kill processes belonging to an OS process group at process exit.
* Communicate with an OS process via its STDIN.
* Redirect STDOUT and STDERR of an OS process to a file, erlang process,
  or a custom function. When redirected to a file, the file can be open in
  append/truncate mode, and given at creation an access mask.
* Run interactive processes with psudo-terminal pty support.
* Support all RFC4254 pty psudo-terminal options defined in
  [section-8](https://datatracker.ietf.org/doc/html/rfc4254#section-8) of the spec.
  PTY commands use the session/process group created by `setsid()`, so
  `{group, 0}` remains the equivalent of "own process group" in PTY mode.
* Execute OS processes under different user credentials (using Linux capabilities).
* Attach spawned processes to Linux cgroups for resource isolation and control.
* Perform proper cleanup of OS child processes at port program termination time.
* Execute commands in containers (supporting `podman` and `docker`) with
  `exec:run_container/1`.
* Run declarative process graphs (`run_graph/2`) with native (no Erlang
  round-trip) sibling-to-sibling piping, multi-destination fan-out, per-task and
  whole-graph wall-clock timeouts, and per-task completion events. See [Running
  Process Graphs](#running-process-graphs) and [Graphs Guide](guides/graphs.md).
* Enforce a wall-clock watchdog (`{timeout, Ms}`) that kills a process if it runs
  longer than allowed, independent of the termination-command timeout above.
* Collect resource-usage statistics (`stats` option) — wall-clock duration and
  `rusage` (CPU time, max RSS) delivered just before a process's exit notification.

This application provides significantly better control over OS processes than
built-in `erlang:open_port/2` command with a `{spawn, Command}` option, and
performs proper OS child process cleanup when the emulator exits.

With support of Linux Control Groups (`cgroup`), `erlexec` is a robust tool for
running untrusted or resource-intensive workloads safely within constrained
environments, such as containerized or multi-tenant systems.

The `erlexec` application has been in use by many projects, and is considered
production stable.

## Donations

<img src="https://github.com/saleyn/erlexec/blob/master/assets/erlexec-donate.png" alt="Donation" width="200" height="200" align="right">

If you find this project useful, and use it in production systems, please donate
to:

* Bitcoin:  `12pt8TcoMWMkF6iY66VJQk95ntdN4pFihg`
* Ethereum: `0x268295486F258037CF53E504fcC1E67eba014218`

Erlexec has been built over 20 years, one careful fix at a time: chasing down
process-group leaks, zombie processes, communication pipes, and signal edge
cases that only show up under real load and on real operating systems. Every
donation directly funds that work, helping us keep the library reliable, test it
on more platforms, and respond to the bugs and feature requests that matter most
to the people running it in production.

If erlexec saves you from a night of debugging orphaned processes, or keeps your
systems running cleanly, a small contribution is a genuine thank-you that keeps
this project alive and improving for everyone who depends on it. Thank you for
being part of it.
<br clear="right">

## Table of Contents

- [Erlexec - OS Process Manager for the Erlang VM](#erlexec---os-process-manager-for-the-erlang-vm)
  - [Summary](#summary)
  - [Donations](#donations)
  - [Table of Contents](#table-of-contents)
  - [Supported Platforms](#supported-platforms)
  - [Documentation](#documentation)
  - [Usage](#usage)
    - [Erlang: import as a dependency](#erlang-import-as-a-dependency)
    - [Elixir: import as a dependency](#elixir-import-as-a-dependency)
  - [Precompiled Binaries](#precompiled-binaries)
  - [Building From Source](#building-from-source)
  - [Architecture](#architecture)
  - [Configuration Options](#configuration-options)
  - [Debugging](#debugging)
  - [Testing gotchas - lessons learned](#testing-gotchas---lessons-learned)
  - [Examples](#examples)
  - [License](#license)

## Supported Platforms

Linux, Solaris, FreeBSD, DragonFly, OpenBSD, MacOS X

## Documentation

See https://hexdocs.pm/erlexec/readme.html

## Usage

### Erlang: import as a dependency

- Add dependency in `rebar.config`:
```erlang
{deps,
 [% ...
  {erlexec, "~> 2.0"}
  ]}.
```

- Include in your `*.app.src`:
```erlang
{applications,
   [kernel,
    stdlib,
    % ...
    erlexec     %% <-- This will start the erlexec application automatically
   ]}
```

### Elixir: import as a dependency

```elixir
defp deps do
  [
    # ...
    {:erlexec, "~> 2.0"}
  ]
end
```

`erlexec` is a plain Erlang application, so Elixir projects use it directly,
with no Elixir wrapper. Elixir strings are Erlang binaries, and erlexec accepts
them for commands, argument lists, working directories, and environment
variables:

```elixir
{:ok, _pid, _os_pid} = :exec.run("sleep 10", [])
{:ok, [stdout: ["hello\n"]]} = :exec.run("echo hello", [:sync, :stdout])
```

## Precompiled Binaries

Erlexec ships with precompiled `exec-port` binaries for popular platforms. When
erlexec is built as a dependency of another project, the build downloads the
precompiled binary for your platform, speeding up the build process
significantly. Set `REBUILD_ERLEXEC` to build `exec-port` from source instead.

| Build mode | `REBAR_BARE_COMPILER_OUTPUT_DIR` | `REBUILD_ERLEXEC` | Precompiled binary downloaded | Compiled from source |
|---|---|---|---|---|
| Plain `make` in the erlexec repository | not set | not set | ❌ | ✅ |
| Dependency build | **must be set** | not set | ✅ | ❌ (only if the download fails) |
| Dependency build with `REBUILD_ERLEXEC=1` | **must be set** | set | ❌ | ✅ |

A dependency build is detected by `REBAR_BARE_COMPILER_OUTPUT_DIR`. rebar3 sets
it when it builds erlexec as a dependency. Tools that don't use rebar3 must set
it themselves for the download to run.

**Supported platforms with precompiled binaries:**
- Linux x86_64
- Linux ARM64 (aarch64)
- macOS x86_64
- macOS ARM64 (Apple Silicon)
- Windows x86_64

If a precompiled binary is not available for your platform or network access is unavailable, a dependency build falls back to compiling from source.

For more information, see [Precompiled Binaries](guides/precompiled-binaries.md), which covers:
- How automatic downloads work
- Manual binary downloads
- Verification and troubleshooting
- Fallback to source compilation

## Building From Source

Make sure you have [rebar3](http://github.com/basho/rebar3) installed locally
and the rebar script is in the path.

If you are deploying the application on Linux and would like to take advantage
of exec-port running tasks using effective user IDs different from the real user
ID that started exec-port, then either make sure that libcap-dev[el] library is
installed or make sure that the user running the port program has `sudo` rights.

OS-specific libcap-dev installation instructions:

* Fedora, CentOS: "yum install libcap-devel"
* Ubuntu:         "apt-get install libcap-dev"

```bash
$ git clone git@github.com:saleyn/erlexec.git
$ make

# NOTE: for disabling optimized build of exec-port, do the following instead:
$ OPTIMIZE=0 make

# To build exec-port from source even as a dependency (skips the download):
$ REBUILD_ERLEXEC=1 make
```

On Linux, port program's implementation uses the `epoll(7)` call for event
demultiplexing. On other platforms it uses `poll(2)`. To use `poll(2)` on Linux,
set the following environment variable:
```bash
$ USE_EPOLL=0 make
```
To use `select(2)` instead, set:
```bash
$ USE_POLL=0 make
```

## Architecture

![Architecture](https://github.com/saleyn/erlexec/blob/master/assets/erlexec-architecture.png)

<!--
<pre>
┌───────────────────────────┐
│   ┌────┐ ┌────┐ ┌────┐    │
│   │Pid1│ │Pid2│ │PidN│    │   Erlang light-weight Pids associated
│   └────┘ └────┘ └────┘    │   one-to-one with managed OsPids
│         ╲   │   ╱         │
│          ╲  │  ╱          │
│           ╲ │ ╱ (links)   │
│         ┌──────┐          │
│         │ exec │          │   Exec application running in Erlang VM
│         └──────┘          │
│ Erlang VM   │             │
└─────────────┼─────────────┘
              │
        ┌───────────┐
        │ exec-port │           Port program (separate OS process)
        └───────────┘
         ╱    │    ╲
(optional stdin/stdout/stderr pipes)
       ╱      │      ╲
  ┌──────┐ ┌──────┐ ┌──────┐
  │OsPid1│ │OsPid2│ │OsPidN│    Managed Child OS processes
  └──────┘ └──────┘ └──────┘
</pre>
-->

## Configuration Options

See description of types in {@link exec:exec_options()}.

The `exec-port` program requires the `SHELL` variable to be set. If you are
running Erlang inside a docker container, you might need to ensure that `SHELL`
is properly set prior to starting the emulator.

## Debugging

`exec` supports several debugging options passed to `exec:start/1`:

* `{debug, Level}` - turns on debug verbosity in the port program.
* `verbose`        - turns on verbosity in the Erlang code.
* `valgrind`       - runs exec under the Valgrind tool, which needs
  to be installed in the OS. This generates a local
  `valgrind.YYYYMMDDhhmmss.log` file containing Valgrind's output.
  If you need to customize the Valgrind command options, use
  `{valgrind, "/path/to/valgrind Args ..."}` option.

## Testing gotchas - lessons learned

Platform-specific behaviour that broke or nearly broke the test suite on CI:
macOS vs. Linux differences for `/bin/true` and unreaped zombies, Docker
limitations for process-group notifications, and PTY stdout/stderr merging. See
[Testing Gotchas](guides/development/TESTING.md).

## Examples

A list of detailed worked use cases for each feature (starting and stopping
processes, containers, cgroups, pty, process graphs, process groups and more)
are in the [Examples Guide](guides/examples.md).

## License

The program is distributed under BSD license.

Copyright (c) 2003 Serge Aleynikov
