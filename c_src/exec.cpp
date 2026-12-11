// vim:ts=2:sw=2:et
//-----------------------------------------------------------------------------
// Copyright (c) 2003 Serge Aleynikov. All rights reserved.
//-----------------------------------------------------------------------------
/*
  exec.cpp

  Description:
  ============

  Erlang port program for spawning and controlling OS tasks.
  It listens for commands sent from Erlang and executes them until
  the pipe connecting it to Erlang VM is closed or the program
  receives SIGINT or SIGTERM. At that point it kills all processes
  it forked by issuing SIGTERM followed by SIGKILL in 6 seconds.

  Marshalling protocol:
    Erlang                                                  C++
      | ---- {TransId::integer(), Instruction::tuple()} ---> |
      | <----------- {TransId::integer(), Reply} ----------- |

  Instruction =
    {manage, OsPid::integer(), Options}              |
    {run,   Cmd::string(), Options}                  |
    {list}                                           |
    {debug,Level::integer()}                         |
    {stop, OsPid::integer()}                         |
    {kill, OsPid::integer(), Signal::integer()}      |
    {stdin, OsPid::integer(), Data::binary()}        |
    {write_file, Path::string()|binary(), Data::binary()} | // Append Data to Path
    {open_pipe}                                        // Graph-internal: allocate a
                                                         // sibling-to-sibling pipe; see
                                                         // exec_graph:allocate_sibling_pipes/1

  Options = [Option]
  Option  =
    {cd, Dir::string()}                              |
    {env, [clear | string() | {string(), string()}]} |
    {kill, Cmd::string()}                            |
    {kill_timeout, Sec::integer()}                   |
    kill_group                                       |
    {timeout, Ms::integer()}                         | // Wall-clock watchdog: kill the
                                                       // process if still running Ms ms
                                                       // after spawn. Distinct from
                                                       // kill_timeout, which only governs
                                                       // the escalation window *after* a
                                                       // stop/kill was already requested.
    stats                                            | // Deliver {pid_stats, ...} (rusage +
                                                       // wall time) just before exit_status
    {group, integer() | string()}                    |
    {user, User::string()}                           |
    {nice, Priority::integer()}                      |
    stdin  | {stdin, null | close | File::string()}  |
    stdout | {stdout, Device::string()}              |
    stderr | {stderr, Device::string()}              |
    {stdout_files, [{Path, [Option]} | Path]}        | // Native multi-destination fanout:
    {stderr_files, [{Path, [Option]} | Path]}        | // fan out to extra files beyond the
                                                       // primary stdout/stderr redirect
    pty    | {pty, [{echo, 1}, ...]}                 |
    pty_echo                                         |
    {success_exit_code, N::integer()}                |
    {graph_group}                                    | // Graph-internal: on *abnormal* exit
                                                       // only, kill the rest of this task's
                                                       // process group (see CmdInfo::graph_group)
    {stdout_sibling_pipes, [{ConsumerId, WriteFd}]}  | // Graph-internal: native sibling-pipe
    {stderr_sibling_pipes, [{ConsumerId, WriteFd}]}  | // fanout write-ends (see
                                                       // exec_graph:add_sibling_pipe_opts/3)
    {stdin_from_sibling, ReadFd::integer()}            // Graph-internal: use this
                                                       // pre-opened read-end as stdin
                                                       // instead of creating a new pipe

  Device  = close | null | stderr | stdout | File::string() | {append, File::string()}

  Reply = ok                    |   // For kill/stop commands
    {pid, OsPid}                |   // For run command
    {ok, [OsPid]}               |   // For list command
    {ok, Int}                   |   // For debug command
    {ok, ReadFd, WriteFd}       |   // For open_pipe command
    {error, Reason}             |
    {pid_stats, OsPid, WallMs, HaveRusage, UtimeUs, StimeUs, MaxrssKb} | // Sent just before
                                     // the exit_status below, only if `stats` was requested
    {exit_status, OsPid, Status}    // OsPid terminated with Status

  Reason = atom() | string()
  OsPid  = integer()
  Status = integer()
*/

#include <set>
#include "exec.hpp"
#include "fd_raii.hpp"
#if defined(USE_POLL) && USE_POLL
# include <sys/poll.h>
#endif

using namespace ei;

//-----------------------------------------------------------------------------
// Global variables
//-----------------------------------------------------------------------------

ei::Serializer ei::eis(/* packet header size */ 2);

int   ei::debug           = 0;
int   ei::alarm_max_time  = FINALIZE_DEADLINE_SEC + 5;
bool  ei::terminated      = false;       // indicates that we got a SIGINT/SIGTERM
bool  ei::pipe_valid      = true;
int   ei::max_fds;
int   ei::dev_null;
int   ei::sigchld_pipe[2] = { -1, -1 };  // Pipe for delivering sig child details
static bool finalize_group_isolated = false;

static int run_as_euid    = std::numeric_limits<int>::max();
static std::string g_capabilities = "";  // Custom capabilities to set on startup
// Sibling pipe fds handed out by {open_pipe} that no spawn has consumed yet.
// {close_pipe, Fd} may close only these, so a stale or foreign fd is never touched.
static std::set<int> g_pending_pipe_fds;

//-----------------------------------------------------------------------------
// Types & variables
//-----------------------------------------------------------------------------

MapChildrenT     ei::children;       // Map containing all managed processes
                                     // started by this port program.
MapKillPidT      ei::transient_pids; // Map of pids of custom kill commands.
ExitedChildrenT  ei::exited_children;// Set of processed SIGCHLD events
MapGroupCleanupT ei::group_cleanups; // Map of pids pending group cleanup
pid_t            ei::self_pid;
sigset_t         ei::sigchld_mask;   // Signal mask for SIGCHLD synchronization

//-----------------------------------------------------------------------------
// Local Functions
//-----------------------------------------------------------------------------
bool    process_command(bool is_err);
void    initialize(int userid, bool use_alt_fds, bool is_root,
           bool requested_root);
int     finalize();

// Called after a successful spawn: the sibling fds handed to that child are now
// owned by the child or by its CmdInfo, so they are no longer pending.
static void consume_sibling_pipe_fds(const CmdOptions& po)
{
  if (po.stdin_from_sibling() >= 0)
    g_pending_pipe_fds.erase(po.stdin_from_sibling());
  for (int i = STDOUT_FILENO; i <= STDERR_FILENO; ++i)
    for (const auto& writer : po.sibling_stdin_writes(i))
      g_pending_pipe_fds.erase(writer.second);
}

// Appends data to path and returns 0, or the errno of the failing call. The file
// is opened for each call and closed before returning. A cached fd would keep
// writing to the old inode after the file was deleted or replaced, and would hold
// one fd per path until the port exits.
static int append_file_chunk(const std::string& path, const std::string& data)
{
  if (path.empty())
    return ENOENT;

  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd < 0)
    return errno;

  const char* buf = data.data();
  ssize_t remaining = static_cast<ssize_t>(data.size());
  int err = 0;

  while (remaining > 0) {
    ssize_t n = write(fd, buf, static_cast<size_t>(remaining));
    if (n < 0) {
      if (errno == EINTR)
        continue;
      err = errno;
      break;
    }
    buf += n;
    remaining -= n;
  }

  close(fd);
  return err;
}

//-----------------------------------------------------------------------------
// Local Functions
//-----------------------------------------------------------------------------

static void usage(char* progname) {
  fprintf(stderr,
    "Usage:\n"
    "   %s [-n] [-root] [-alarm N] [-debug [Level]] [-user User] [-cap Capabilities]\n"
    "Options:\n"
    "   -n              - Use marshaling file descriptors 3&4 instead of default 0&1.\n"
    "   --whoami        - Output the name of effective user and exit\n"
    "   -alarm N        - Allow up to <N> seconds to live after receiving SIGTERM/SIGINT (default %d)\n"
    "   -debug [Level]  - Turn on debug mode (default Level: 1)\n"
    "   -user User      - If started by root, run as User\n"
    "   -cap Caps       - Capabilities to set on the port program and inherit by child processes.\n"
    "                     This option allows the exec-port program to set Linux capabilities on itself\n"
    "                     and inherit them to child processes. This enables running privileged operations\n"
    "                     without full root access.\n"
    "                     Supported modes:\n"
    "                     - (empty/default): Set cap_setuid=eip cap_kill=eip cap_sys_nice=eip\n"
    "                     - 'all': Inherit all capabilities currently available on this process\n"
    "                     - comma-separated: e.g., 'setuid,kill,sys_nice' (with or without cap_ prefix)\n"
    "Description:\n"
    "   This is a port program intended to be started by an Erlang\n"
    "   virtual machine.  It can start/kill/list OS processes\n"
    "   as requested by the virtual machine.\r\n",
    progname, alarm_max_time);
  exit(1);
}

//-----------------------------------------------------------------------------
// MAIN
//-----------------------------------------------------------------------------

int main(int argc, char* argv[])
{
  FdHandler fdhandler;
  struct sigaction sact, sterm;
  int    userid         = 0;
  bool   use_alt_fds    = false;
  bool   is_root        = geteuid() == 0;
  bool   requested_root = false;

  self_pid = getpid();

  // Setup termination signal handlers
  sterm.sa_handler = gotsignal;
  sterm.sa_flags   = 0;
  sigemptyset(&sterm.sa_mask);
  sigaction(SIGINT,  &sterm, NULL);
  sigaction(SIGTERM, &sterm, NULL);
  sigaction(SIGHUP,  &sterm, NULL);

  // Ignore SIGPIPE: a write to a closed pipe then returns EPIPE rather than
  // raising a signal. Erlang shutdown is detected by EOF on the command pipe
  // (see process_command), not by SIGPIPE.
  sterm.sa_handler = SIG_IGN;
  sigaction(SIGPIPE, &sterm, NULL);

  // Process command arguments and do initialization
  if (argc > 1) {
    for(int res = 1; res < argc; res++) {
      if (strcmp(argv[res], "-h") == 0 || strcmp(argv[res], "--help") == 0) {
        usage(argv[0]);
      } else if (strcmp(argv[res], "-debug") == 0) {
        debug = (res+1 < argc && argv[res+1][0] != '-') ? atoi(argv[++res]) : 1;
        if (debug > 3)
          eis.debug(true);
      } else if (strcmp(argv[res], "-alarm") == 0 && res+1 < argc) {
        if (argv[res+1][0] != '-')
          alarm_max_time = atoi(argv[++res]);
        else
          usage(argv[0]);
      } else if (strcmp(argv[res], "-n") == 0) {
        use_alt_fds = true;
      } else if (strcmp(argv[res], "--whoami") == 0) {
        struct passwd* pws = getpwuid(geteuid());
        DEBUG(true, "%s\n", pws->pw_name);
        exit(0);
      } else if (strcmp(argv[res], "-user") == 0 && res+1 < argc && argv[res+1][0] != '-') {
        char* run_as_user = argv[++res];
        struct stat st;
        requested_root    = strcmp(run_as_user, "root") == 0;
        if (requested_root) {
          userid = 0;
        } else {
          struct passwd *pw = NULL;
          if ((pw = getpwnam(run_as_user)) == NULL) {
            DEBUG(true, "User %s not found!", run_as_user);
            exit(3);
          }
          userid = pw->pw_uid;
        }
        run_as_euid = userid;
        if (stat(argv[0], &st) < 0) {
          DEBUG(true, "Cannot stat the %s file: %s", argv[0],
                    strerror(errno));
          exit(3);
        }
        if (st.st_mode & S_ISUID && st.st_uid == 0)
          is_root = true;
        if (debug > 2)
          DEBUG(true, "SUID bit %sset on %s owned by uid=%d",
                    argv[0], (st.st_mode & S_ISUID) ? "" : " NOT", st.st_uid);
      } else if (strcmp(argv[res], "-cap") == 0 && res+1 < argc && argv[res+1][0] != '-') {
        g_capabilities = argv[++res];
        DEBUG(debug, "exec: capabilities requested: %s", g_capabilities.c_str());
      }
    }
  }

  initialize(userid, use_alt_fds, is_root, requested_root);

  // Set up a pipe to deliver SIGCHLD details to pselect() and setup SIGCHLD handler
#ifdef HAVE_PIPE2
  auto res = pipe2(sigchld_pipe, O_CLOEXEC);
#else
  auto res = pipe(sigchld_pipe);
#endif

  if (res < 0) {
    DEBUG(true, "Cannot create pipe: %s", strerror(errno));
    exit(3);
  }

  // Make signal pipe larger to reduce chance of buffer overflow
  #ifdef F_SETPIPE_SZ
  int pipe_size = SIGCHLD_MAX_SIZE * 4; // 4x buffer size for safety
  if (fcntl(sigchld_pipe[1], F_SETPIPE_SZ, pipe_size) == -1) {
    DEBUG(debug, "Warning: Could not increase signal pipe buffer size: %s", strerror(errno));
  }
  #endif

  set_nonblock_flag(self_pid, sigchld_pipe[0], true);
  set_nonblock_flag(self_pid, sigchld_pipe[1], true);

#ifndef HAVE_PIPE2
  if (!set_cloexec_flag(sigchld_pipe[0], true) || !set_cloexec_flag(sigchld_pipe[1], true)) {
    DEBUG(true, "Cannot set CLOEXEC flag on pipe: %s", strerror(errno));
    exit(3);
  }
#endif
  //DEBUG(true, "SIGCHILD will be delivered on pipe fds: %d -> %d", sigchld_pipe[1], sigchld_pipe[0]);

  sact.sa_handler   = NULL;
  sact.sa_sigaction = gotsigchild;
  sact.sa_flags     = SA_SIGINFO | SA_RESTART | SA_NOCLDSTOP; // NOTE: use SA_RESTART (see sigaction(2))
  sigemptyset(&sact.sa_mask);
  sigaction(SIGCHLD, &sact, NULL);

  // Initialize signal mask for SIGCHLD synchronization to prevent races
  sigemptyset(&sigchld_mask);
  sigaddset(&sigchld_mask, SIGCHLD);

  // Time of the last check_children() run. The loop below services deadlines at
  // least every CHECK_CHILDREN_INTERVAL_USEC, not only when wait_for_event()
  // times out: a child that writes to its stdout faster than that timeout keeps
  // wait_for_event() returning with data, which otherwise starves SIGKILL
  // escalation and group_exit notification (issue #218).
  TimeVal last_check(TimeVal::NOW);

  // Main processing loop
  while (!terminated) {

    double  wakeup = SLEEP_TIMEOUT_SEC;
    TimeVal now(TimeVal::NOW);

    if (now.diff_microsec(last_check) >= CHECK_CHILDREN_INTERVAL_USEC) {
      last_check = now;
      if (check_children(now, terminated, pipe_valid) < 0) {
        terminated = true;
        break;
      }
    }

    fdhandler.clear();
    fdhandler.append_read_fd(eis.read_handle(), FdType::COMMAND);  // Erlang communication pipe
    fdhandler.append_read_fd(sigchld_pipe[0], FdType::SIGCHILD);   // pipe for delivering SIGCHLD signals
    // Set up all stdout/stderr input streams that we need to monitor and
    // redirect to Erlang
    for (auto &it: children) {
      it.second.include_stream_fd(fdhandler);
      if (!it.second.deadline.zero())
        wakeup = std::max(0.1, std::min(wakeup, it.second.deadline.diff(now)));
      // Fold the {timeout, Ms} watchdog deadline into the wakeup calculation
      // too, or a process could run up to SLEEP_TIMEOUT_SEC past its deadline
      // before check_child() gets a chance to notice and stop it.
      if (!it.second.run_deadline.zero())
        wakeup = std::max(0.1, std::min(wakeup, it.second.run_deadline.diff(now)));
      // Likewise, wake up in time to escalate a pending group cleanup to
      // SIGKILL, and then again once the post-SIGKILL grace period expires so
      // the leader entry gets erased.
      if (it.second.grp_clean_sigterm && !it.second.grp_clean_deadline.zero())
        wakeup = std::max(0.1, std::min(wakeup, it.second.grp_clean_deadline.diff(now)));
      // With notify_group_exit, poll until the group is empty. A member that
      // exits on SIGTERM produces no SIGCHLD for this process, so the outcome
      // would otherwise wait for the deadline.
      if (it.second.grp_clean_sigterm && it.second.notify_grp_exit)
        wakeup = std::max(0.1, std::min(wakeup, 0.1));
    }

    if (terminated || wakeup < 0) break;

    // Fix potential integer overflow in timeout calculations
    int secs = int(wakeup);
    double usec_frac = (wakeup - secs) * 1000000.0 + 0.5;
    // Clamp to prevent overflow
    if (usec_frac > 999999.0) usec_frac = 999999.0;
    if (usec_frac < 0.0) usec_frac = 0.0;
    ei::TimeVal timeout(secs, int(usec_frac));

    // Fanout destinations with queued output: wake up when they become writable.
    fanout_register_writes(fdhandler);

    DEBUG(debug > 2, "Selecting fds=%d (sleep=%dms)\r\n",
          int(fdhandler.size()),
          int(timeout.millisec()));
    int cnt = fdhandler.wait_for_event(timeout);
    fanout_flush_all();
    int interrupted = (cnt < 0 && errno == EINTR);
    // Note that the process will not be interrupted while outside of pselectx()

    DEBUG(debug > 2, "Select got %d events%s",
          cnt, interrupted ?  " (interrupted)" : "");

    if (interrupted || cnt == 0) {
      now.now();
      if (check_children(now, terminated, pipe_valid) < 0) {
        terminated = true;
        break;
      }
      continue;
    } else if (cnt < 0) {
      if (errno == EBADF) {
        DEBUG(debug, "Error EBADF(9) in select: %s (terminated=%d)",
            strerror(errno), terminated);
        continue;
      }
      DEBUG(true, "Error %d in select: %s", errno, strerror(errno));
      terminated = true;
      break;
    }

    auto is_err = false;

    // Check for SIGCHLD
    if (fdhandler.is_readable(FdType::SIGCHILD)) {
      if (!process_sigchld())
        break;
      now.now();
      if (check_children(now, terminated, pipe_valid) < 0) {
        terminated = true;
        break;
      }
    }
    // Check for command from Erlang or hangup
    else if (fdhandler.is_readable(FdType::COMMAND) || (is_err = fdhandler.is_error(FdType::COMMAND)))
    {
      // Read from input stream a command sent by Erlang
      if (!process_command(is_err))
        break;
    } else {
      // Check if any stdout/stderr streams have data
      for(auto &it: children)
        it.second.process_stream_data(fdhandler);
    }
  }

  return finalize();
}

bool process_command(bool is_err)
{
  int  arity;
  long transId;
  std::string command;

  auto rc = is_err ? 0 : eis.read();
  if  (rc <= 0) {
    int err = errno;

    DEBUG(debug, "Broken Erlang command pipe %s(%d): %s",
        is_err ? "[was error] " : "",
        errno, errno==EAGAIN ? "EAGAIN" : strerror(errno));

    /*
    // If we were using non-blocking reads, we'd also need to check
    // for EAGAIN, that is not an error.
    if (rc < 0 && err == EAGAIN)
      return true;
    */
    terminated = (err != 0) || is_err;
    return false;
  }

  /* Our marshalling spec is that we are expecting a tuple
   * TransId, {Cmd::atom(), Arg1, Arg2, ...}} */
  if (eis.decodeTupleSize() != 2 ||
    (eis.decodeInt(transId)) < 0 ||
    (arity = eis.decodeTupleSize()) < 1)
  {
    terminated = true;
    return false;
  }

  enum CmdTypeT        {  MANAGE,  RUN,  STOP,  KILL,  LIST,  SHUTDOWN,  STDIN,  DEBUG,  WINSZ,  PTY_OPTS,  WRITE_FILE,  OPEN_PIPE,  CLOSE_PIPE  } cmd;
  const char* cmds[] = { "manage","run","stop","kill","list","shutdown","stdin","debug","winsz","pty_opts","write_file","open_pipe","close_pipe" };

  /* Determine the command */
  if ((int)(cmd = (CmdTypeT) eis.decodeAtomIndex(cmds, command)) < 0) {
    if (send_error_str(transId, false, "Unknown command: %s", command.c_str()) < 0) {
      terminated = true;
      return false;
    }
    return true;
  }

  switch (cmd) {
    case SHUTDOWN: {
      terminated = false;
      return false;
    }
    case MANAGE: {
      // {manage, Cmd::string(), Options::list()}
      CmdOptions po;
      long       pid;
      pid_t      realpid;
      int        ret;

      if (arity != 3 || (eis.decodeInt(pid)) < 0 || po.ei_decode(false) < 0 || pid <= 0) {
        send_error_str(transId, true, "badarg");
        return true;
      }
      realpid = pid;

      while ((ret = kill(pid, 0)) < 0 && errno == EINTR);

      if (ret < 0) {
        send_error_str(transId, true, "not_found");
        return true;
      }

      // kill_group takes the group of a managed process from getpgid(3). If the process is not
      // a group leader, that group can be erlexec's own, and killing it would kill erlexec too.
      if (po.kill_group()) {
        pid_t managed_gid = getpgid(realpid);
        if (managed_gid <= 0 || managed_gid == getpgrp()) {
          send_error_str(transId, false,
                         "kill_group not allowed: process group %d is shared with erlexec",
                         int(managed_gid));
          return true;
        }
      }

      // Block SIGCHLD during children map modification to prevent race conditions
      sigprocmask(SIG_BLOCK, &sigchld_mask, NULL);
      auto managed = children.emplace(realpid, CmdInfo(true, po.kill_cmd(), realpid,
                              po.success_exit_code(), po.kill_group(), po.dbg(),
                              po.kill_timeout()));
      // Report the group outcome for a managed kill_group process (issue #218).
      managed.first->second.notify_grp_exit = po.notify_group_exit();
      sigprocmask(SIG_UNBLOCK, &sigchld_mask, NULL);

      // Set nice priority for managed process if option is present
      std::string error;
      set_nice(realpid,po.nice(),error);

      send_pid(transId, pid);
      break;
    }
    case RUN: {
      // {run, Cmd::string(), Options::list()}
      CmdOptions po(run_as_euid);

      if (arity != 3 || po.ei_decode(true) < 0) {
        send_error_str(transId, false, po.error().c_str());
        break;
      } else if (po.cmd().empty() || po.cmd().front().empty()) {
        send_error_str(transId, false, "empty command provided");
        break;
      }

      // A requested group equal to erlexec's own would make kill_group kill erlexec too.
      if (po.kill_group() && po.group() == getpgrp()) {
        send_error_str(transId, false,
                       "kill_group not allowed: process group %d is shared with erlexec",
                       po.group());
        break;
      }

      pid_t pid;
      std::string err;
      bool group_joined = true;
      if ((pid = start_child(po, err, &group_joined)) < 0)
        send_error_str(transId, false, "Couldn't start pid: %s", err.c_str());
      else {
        // The child exits without running its command when it could not join
        // the requested {group, Pgid}. It is still tracked and reported through
        // its exit status as before, but group cleanup is never armed against a
        // group it did not join (issue #218).
        bool join_failed = po.kill_group() && !group_joined;
        consume_sibling_pipe_fds(po);
        // PTY children create their own session/process group via setsid().
        // When kill_group is set and a specific group is requested, use the
        // requested group instead of the actual current group. This prevents
        // scenarios where the child inherits the port's group and kill_group
        // ends up killing the port process itself.
        pid_t gid = join_failed ? 0 :
                    po.pty_owns_group() ? pid :
                    (po.kill_group() && po.group() == 0) ? pid :
                    (po.kill_group() && po.group() > 0) ? po.group() :
                    getpgid(pid);
        // Block SIGCHLD during children map modification to prevent race conditions
        sigprocmask(SIG_BLOCK, &sigchld_mask, NULL);
        children.emplace(pid, CmdInfo(po.cmd(), po.kill_cmd(), pid,
                              gid,
                              po.success_exit_code(), false,
                              po.stream_fd(STDIN_FILENO),
                              po.stream_fd(STDOUT_FILENO),
                              po.stream_fd(STDERR_FILENO),
                              po.kill_timeout(),
                              po.kill_group() && !join_failed,
                              po.dbg(),
                              po.graph_group(),
                              po.opened_fanout_fds(STDOUT_FILENO),
                              po.opened_fanout_fds(STDERR_FILENO),
                              po.fanout_forced(STDOUT_FILENO),
                              po.fanout_forced(STDERR_FILENO),
                              po.timeout_ms(),
                              po.want_stats(),
                              po.notify_group_exit() && !join_failed));
        sigprocmask(SIG_UNBLOCK, &sigchld_mask, NULL);
        send_pid(transId, pid, join_failed);
      }
      break;
    }
    case STOP: {
      // {stop, OsPid::integer()}
      long pid;
      if (arity != 2 || eis.decodeInt(pid) < 0) {
        send_error_str(transId, true, "badarg");
        break;
      }
      stop_child(pid, transId, TimeVal(TimeVal::NOW));
      break;
    }
    case KILL: {
      // {kill, OsPid::integer(), Signal::integer()}
      long pid, sig;
      if (arity != 3 || eis.decodeInt(pid) < 0 || eis.decodeInt(sig) < 0 || pid == -1) {
        send_error_str(transId, true, "badarg");
        break;
      } else if (pid < 0) {
        send_error_str(transId, false, "Not allowed to send signal to all processes");
        break;
      } else if (!child_exists(pid)) {
        send_error_str(transId, false, "Cannot kill a pid not managed by this application");
        break;
      }
      kill_child(pid, sig, transId);
      break;
    }
    case LIST: {
      // {list}
      if (arity != 1) {
        send_error_str(transId, true, "badarg");
        break;
      }
      send_pid_list(transId, children);
      break;
    }
    case WINSZ: {
      // {winsz, OsPid::integer(), rows::integer(), cols::integer()}
      long pid, rows, cols;
      if (arity != 4
        || eis.decodeInt(pid) < 0
        || eis.decodeInt(rows) < 0
        || eis.decodeInt(cols) < 0) {
        send_error_str(transId, true, "badarg");
        break;
      }
      MapChildrenT::iterator it = children.find(pid);
      if (it == children.end()) {
        send_error_str(transId, false, "pid %ld doesn't exist", pid);
        break;
      }
      if (set_pid_winsz(it->second, rows, cols))
        send_ok(transId, -1);
      else
        send_error_str(transId, false, "failed to set window size");
      break;
    }
    case PTY_OPTS: {
      // {pty_opts, OsPid::integer(), pty_opts::list()}
      long pid;
      if (arity != 3 || eis.decodeInt(pid) < 0) {
        send_error_str(transId, true, "badarg");
        break;
      }

      auto it = children.find(pid);
      if (it == children.end()) {
        send_error_str(transId, false, "pid %ld doesn't exist", pid);
        break;
      }

      int opt_env_sz = eis.decodeListSize();
      if (opt_env_sz < 0) {
        send_error_str(transId, true, "badarg");
        break;
      }

      CmdInfo&       ci = it->second;
      int&           fd = ci.stream_fd[STDIN_FILENO];
      struct termios ios;
      tcgetattr(fd, &ios);

      for (int i=0; i < opt_env_sz; i++) {
        std::string key;
        int         val;

        if (eis.decodeTupleSize() != 2 || eis.decodeAtom(key) < 0 || key.empty()) {
          send_error_str(transId, true, "badarg");
          return true;
        }

        if (!eis.decodeIntOrBool(val)) {
          send_error_str(transId, false, "bad value type of pty option %s", key.c_str());
          return true;
        }

        if (!set_pty_opt(&ios, key, val)) {
          send_error_str(transId, false, "failed to set pty option %s", key.c_str());
          return true;
        }
      }
      eis.decodeListEnd();

      if (tcsetattr(fd, TCSANOW, &ios) == 0)
        send_ok(transId, -1);
      else
        send_error_str(transId, false, "failed to set pty opts");

      break;
    }

    case STDIN: {
      // {stdin, OsPid::integer(), Data::binary()}
      long pid;
      std::string data;
      std::string s;
      bool eof = false;
      if (arity != 3 || eis.decodeInt(pid) < 0 ||
          (eis.decodeBinary(data) < 0 &&
           (eis.decodeAtom(s) < 0 || !(eof = (s == "eof")))
          )) {
        send_error_str(transId, true, "badarg");
        break;
      }

      auto it = children.find(pid);
      if (it == children.end()) {
        DEBUG(debug, "Stdin (%ld bytes) cannot be sent to non-existing pid %ld",
            data.size(), pid);
        break;
      }

      if (eof) {
        it->second.eof_arrived = true;
        process_pid_input(it->second);
        break;
      }

      if (data.empty()) {
        DEBUG(debug, "Warning: ignoring empty input on stdin of pid %ld.", pid);
        break;
      }

      it->second.stdin_queue.push_front(data);
      process_pid_input(it->second);
      break;
    }
    case DEBUG: {
      // {debug, Level::integer()}
      long level;
      if (arity != 2 || eis.decodeInt(level) < 0 || level < 0 || level > 10) {
        send_error_str(transId, true, "badarg");
        break;
      }
      int old = debug;
      debug   = level;
      send_ok(transId, old);
      break;
    }
    case WRITE_FILE: {
      // {write_file, Path::string()|binary(), Data::binary()}
      std::string path;
      std::string data;
      if (arity != 3 || eis.decodeStringOrBinary(path) < 0 || eis.decodeBinary(data) < 0) {
        send_error_str(transId, true, "badarg");
        break;
      }

      // Reply to Erlang, so write_file/2 returns only after the data is written.
      if (int err = append_file_chunk(path, data); err == 0)
        send_ok(transId, -1);
      else
        send_error_str(transId, false, "write_file failed for '%s': %s",
                       path.c_str(), strerror(err));
      break;
    }
    case OPEN_PIPE: {
      // {open_pipe}
      // Graph-only: pre-allocate a pipe for sibling-to-sibling piping
      // (exec_graph:allocate_sibling_pipes/1). Returns {ReadFd, WriteFd} to Erlang, which
      // threads them into {stdin_from_sibling, ReadFd} / {sibling_pipes, [{Id,WriteFd},...]}
      // spawn options for the consumer/producer tasks respectively. Both fds are marked
      // non-blocking and CLOEXEC-safe: the read-end survives in the consumer's child
      // (dup2'd onto its real stdin, close-on-exec cleared for fd 0 as usual), the write-end
      // is used directly by process_pid_output's existing fanout loop in the producer's
      // parent process.
      int fds[2];
      ei::StringBuffer<128> err;
      if (open_pipe(fds, "sibling_pipe", err) < 0) {
        send_error_str(transId, false, "%s", err.c_str());
        break;
      }
      // Only the port writes to the write end, and it never blocks: a full pipe
      // queues the output (see fanout_write in exec_impl.cpp). The read end stays
      // blocking for the consumer child.
      fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL) | O_NONBLOCK);
      g_pending_pipe_fds.insert(fds[0]);
      g_pending_pipe_fds.insert(fds[1]);
      eis.reset();
      eis.encodeTupleSize(2);
      eis.encode(transId);
      eis.encodeTupleSize(3);
      eis.encode(atom_t("ok"));
      eis.encode(fds[0]);
      eis.encode(fds[1]);
      eis.write();
      break;
    }
    case CLOSE_PIPE: {
      // {close_pipe, Fd::integer()}
      // Graph-only: release a sibling pipe fd from {open_pipe} that no spawn has
      // consumed, e.g. after the graph failed to start. Fds that are not pending
      // (already consumed, or never opened by {open_pipe}) are left alone.
      long fd;
      if (arity != 2 || eis.decodeInt(fd) < 0) {
        send_error_str(transId, true, "badarg");
        break;
      }
      if (g_pending_pipe_fds.erase(static_cast<int>(fd)) > 0) {
        int pending_fd = static_cast<int>(fd);
        close_fd_if_open(pending_fd);
      }
      send_ok(transId, -1);
      break;
    }
  }
  return true;
}

int ei::set_euid(int userid)
{
  #ifdef HAVE_SETRESUID
  int res = setresuid(-1, userid, geteuid()); // glibc, FreeBSD, OpenBSD, HP-UX
  #elif HAVE_SETREUID
  int res = setreuid(-1,  userid);            // MacOSX, NetBSD, AIX, IRIX, Solaris>=2.5, OSF/1, Cygwin
  #else
  #error setresuid(3) not supported!
  #endif
  return res < 0 ? res : geteuid();
}

void initialize(int userid, bool use_alt_fds, bool is_root, bool requested_root)
{
  // Initialize capability string-to-int conversion maps
  #ifdef HAVE_CAP
  Caps::init_maps();
  #endif

  // In root mode, we are running exec-port as another effective
  // user `userid`, and the spawned child processes to be the
  // effective user `userid` by default, unless overridden in the
  // `{user, User}` option by the executed command (in which case
  // only users from the `{limit_users, Users}` list are permitted
  // to be effective users.

  if (is_root && userid == 0 && !requested_root) {
    DEBUG(true, "Not allowed to run as root without setting effective user (-user option)!");
    exit(4);
  } else if (!is_root && userid == 0 && requested_root) {
    DEBUG(true, "Requested to run as root (-user root), but effective user is not root!");
    exit(4);
  } else if (!is_root && userid > 0 && int(geteuid()) != userid) {
    DEBUG(true, "Cannot switch effective user to euid=%d", userid);
    exit(4);
  } else if (!getenv("SHELL") || strcmp(getenv("SHELL"), "") == 0) {
    DEBUG(true, "SHELL environment variable not set!");
    exit(4);
  }

  // (is_root && requested_root && userid > 0)
  // Make sure that we can switch effective user without issues
  if (userid > 0 && ei::set_euid(userid) < 0) {
    DEBUG(true, "Failed to set effective userid: %s", strerror(errno));
    exit(4);
  }

  DEBUG(debug, "Initializing: uid=%d, userid=%d%s%s%s",
      getuid(), userid, is_root ? " is-root":"",
      requested_root ? " requested-root":"",
      #if defined(USE_EPOLL) && USE_EPOLL
      ", use-epoll=1"
      #elif defined(USE_POLL) && USE_POLL
      ", use-poll=1"
      #else
      ""
      #endif
    );

  // Final shutdown uses kill(0, SIGTERM) to preserve cleanup of shell-spawned
  // descendants. Treat process-group isolation as a startup invariant so that
  // cleanup never has to choose between leaking descendants and signaling
  // unrelated processes.
  if (getpgrp() == self_pid) {
    finalize_group_isolated = true;
  } else if (setpgid(0, 0) == 0) {
    finalize_group_isolated = true;
  } else {
    DEBUG(true, "exec: failed to isolate its process group: %s", strerror(errno));
    exit(4);
  }

  // If we were root, set capabilities
  // to be able to adjust niceness and run commands as other users.
  // unless run_as_root is set
  if (userid > 0 && is_root) {
    #ifdef HAVE_CAP
    if (prctl(PR_SET_KEEPCAPS, 1) < 0) {
      perror("Failed to call prctl to keep capabilities");
      exit(5);
    }
    #endif

    struct passwd* pw;
    DEBUG(debug && (pw = getpwuid(geteuid())) != NULL,
        "exec: running as: %s (euid=%d)\r\n", pw->pw_name, geteuid());

    #ifdef HAVE_CAP
    cap_t cur;

    // Determine which capabilities to use
    std::string cap_str = g_capabilities;

    // If no custom capabilities specified, use defaults
    if (cap_str.empty()) {
      cap_str = "cap_setuid=eip cap_kill=eip cap_sys_nice=eip";
    } else if (cap_str == "all") {
      // Special case: inherit all capabilities - skip cap_from_text and use cap_get_proc
      cur = cap_get_proc();
      if (cur == NULL) {
        DEBUG(true, "exec: failed to get current capabilities");
        exit(8);
      }
      // Make all capabilities inheritable
      if (cap_set_flag(cur, CAP_INHERITABLE, cap_max_bits(), NULL, CAP_SET) < 0) {
        DEBUG(true, "exec: failed to set inheritable capabilities");
        cap_free(cur);
        exit(9);
      }
      if (cap_set_proc(cur) < 0) {
        DEBUG(true, "exec: failed to set capabilities");
        cap_free(cur);
        exit(9);
      }
      cap_free(cur);
      DEBUG(debug, "exec: set all inheritable capabilities");
      if (debug) {
        cur = cap_get_proc();
        DEBUG(true, "exec: current capabilities: %s", cur ? cap_to_text(cur, NULL) : "none");
        cap_free(cur);
      }
    } else {
      // Convert comma-separated capability names to cap_from_text format
      std::string cap_text = "";
      size_t pos = 0;
      while (pos < cap_str.length()) {
        size_t comma_pos = cap_str.find(',', pos);
        if (comma_pos == std::string::npos) comma_pos = cap_str.length();

        std::string cap_name = cap_str.substr(pos, comma_pos - pos);
        // Trim whitespace
        size_t start = cap_name.find_first_not_of(" \t");
        size_t end = cap_name.find_last_not_of(" \t");
        if (start != std::string::npos)
          cap_name = cap_name.substr(start, end - start + 1);

        if (!cap_name.empty()) {
          if (!cap_text.empty()) cap_text += " ";
          cap_text += cap_name + "=eip";
        }
        pos = comma_pos + 1;
      }

      DEBUG(debug, "exec: setting capabilities: %s", cap_text.c_str());
      if ((cur = cap_from_text(cap_text.c_str())) == 0) {
        DEBUG(true, "exec: failed to convert capabilities from text: %s", cap_text.c_str());
        exit(8);
      }
      if (cap_set_proc(cur) < 0) {
        DEBUG(true, "exec: failed to set capabilities");
        cap_free(cur);
        exit(9);
      }
      cap_free(cur);
    }

    if (debug) {
      cur = cap_get_proc();
      DEBUG(true, "exec: current capabilities: %s", cur ? cap_to_text(cur, NULL) : "none");
      cap_free(cur);
    }
    #else
    DEBUG(debug, "exec: capability feature is not implemented for this platform!");
    #endif

  }

  #if !defined(NO_SYSCONF)
  max_fds = sysconf(_SC_OPEN_MAX);
  #else
  max_fds = OPEN_MAX;
  #endif
  if (max_fds < 1024) max_fds = 1024;

  dev_null = open(CS_DEV_NULL, O_RDWR | O_CLOEXEC);

  if (dev_null < 0) {
    DEBUG(true, "exec: cannot open %s: %s", CS_DEV_NULL, strerror(errno));
    exit(10);
  }

  if (use_alt_fds) {
    // TODO: when closing stdin/stdout we need to ensure that redirected
    // streams in the forked children have FDs different from 0,1,2 or else
    // wrong file handles get closed. Therefore for now just leave
    // stdin/stdout open even when not needed

    //eis.close_handles(); // Close stdin, stdout
    eis.set_handles(3, 4);
  }

  // Close fd's on fork, as they are not needed by child processes
  set_cloexec_flag(eis.read_handle(),  true);
  set_cloexec_flag(eis.write_handle(), true);
}

int finalize()
{
  DEBUG(debug, "Setting alarm to %d seconds", alarm_max_time);
  alarm(alarm_max_time);  // Die in <alarm_max_time> seconds if not done

  int old_terminated = terminated ? 1 : 0;
  terminated = false;

  if (finalize_group_isolated)
    kill(0, SIGTERM); // Kill all children in our process group

  TimeVal now(TimeVal::NOW);
  TimeVal deadline(now, FINALIZE_DEADLINE_SEC, 0);

  while (!children.empty()) {
    now.now();
    if (!children.empty() || !exited_children.empty()) {
      bool term = false;
      check_children(now, term, pipe_valid);
    }

    for(auto it=children.begin(), end=children.end(); it != end; ++it)
      stop_child(it->second, 0, now, false);

    // Check if we need to kill the custom kill commands, but give them enough
    // time to execute the kill action.
    for(auto it=transient_pids.begin(); it != transient_pids.end(); ) {
      auto& pid_deadline = it->second.second;
      if ((now - pid_deadline).millisec() < 100) {
        ++it;
        continue;
      }
      // Kill helpers are tracked in transient_pids, not in children, so probe
      // the helper pid itself.
      if (erl_exec_kill(it->first, 0, SRCLOC) == 0)
        erl_exec_kill(it->first, SIGKILL, SRCLOC);
      it = transient_pids.erase(it);
    }

    if (children.empty())
      break;

    FdHandler fdhandler;

    while (true) {
      TimeVal timeout(TimeVal::NOW);
      if (deadline < timeout)
        break;

      int cnt;

      fdhandler.clear();
      fdhandler.append_read_fd(sigchld_pipe[0], FdType::SIGCHILD, true);
      auto ts = deadline - timeout;
      // Wake at least every CHECK_CHILDREN_INTERVAL_USEC: a group member that is
      // not our child produces no SIGCHLD, so only check_children() notices
      // that it has gone and reports the group outcome (issue #218).
      if (ts.diff_microsec(TimeVal()) > CHECK_CHILDREN_INTERVAL_USEC)
        ts = CHECK_CHILDREN_INTERVAL;
      while ((cnt = fdhandler.wait_for_event(ts)) < 0 && errno == EINTR);

      if (cnt < 0) {
        DEBUG(true, "Error in finalizing pselect(2): %s", strerror(errno));
        break;
      }
      if (cnt && fdhandler.is_readable(FdType::SIGCHILD))
        if (!process_sigchld())
          break;

      // Report the exits and escalate group cleanup now, so that the wait ends as soon as
      // the last child is gone instead of running until the whole deadline.
      TimeVal reaped(TimeVal::NOW);
      bool term = false;
      check_children(reaped, term, pipe_valid);
      if (children.empty())
        break;
    }
  }

  DEBUG(debug, "Exiting (%d)", old_terminated);

  return old_terminated;
}
