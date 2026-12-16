// vim:ts=2:sw=2:et
//-----------------------------------------------------------------------------
// Copyright (c) 2006 Serge Aleynikov. All rights reserved.
//-----------------------------------------------------------------------------
#include "exec.hpp"
#include "fd_raii.hpp"
#include "graph_tee.hpp"
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <ctype.h>
#include <algorithm>
#include <queue>
#include <unordered_map>
#include <sys/uio.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#ifdef __APPLE__
#include <libproc.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#endif

namespace ei {

//-----------------------------------------------------------------------------
// Safe file descriptor management functions to prevent double-close
// vulnerabilities
//-----------------------------------------------------------------------------
void safe_close_fd(int& fd)
{
  close_fd_if_open(fd);
}

bool is_valid_fd(int fd)
{
  return fd >= 0 && fcntl(fd, F_GETFD) != -1;
}

//-----------------------------------------------------------------------------
// DARWIN doesn't have ptsname_r()
//-----------------------------------------------------------------------------
#if defined(__MACH__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__DragonFly__) || defined(__OpenBSD__)
int ptsname_r(int fd, char* buf, size_t buflen) {
  char *name = ptsname(fd);
  if (name == NULL) {
    errno = EINVAL;
    return -1;
  }
  if (strlen(name) + 1 > buflen) {
    errno = ERANGE;
    return -1;
  }
  strncpy(buf, name, buflen);
  return 0;
}
#endif

//-----------------------------------------------------------------------------
// CmdInfo
//-----------------------------------------------------------------------------
static bool fanout_backlogged(const std::vector<int>& fds);

//-----------------------------------------------------------------------------
// Event registrations. g_event_fds holds the fds the loop waits on. A child's
// stdin, stdout and stderr are in it only while they need service, and they
// are added and removed as their state changes. Nothing is rebuilt per pass.
//-----------------------------------------------------------------------------
FdHandler                     g_event_fds;
static std::unordered_map<int, pid_t> g_fd_owner;  // registered child fd -> its pid
static std::set<pid_t>        g_sync_pending;      // children whose registrations may be stale

void mark_child_sync(pid_t pid)
{
  g_sync_pending.insert(pid);
}

void sync_marked_children()
{
  if (g_sync_pending.empty())
    return;

  std::vector<pid_t> pids(g_sync_pending.begin(), g_sync_pending.end());
  g_sync_pending.clear();
  for (pid_t pid : pids) {
    auto it = children.find(pid);
    if (it != children.end())
      it->second.sync_watches();
  }
}

// Makes g_event_fds match this child's stream state.
void CmdInfo::sync_watches()
{
  // stdin is watched for writing while input is queued. stdout and stderr are
  // watched for reading unless a fanout destination is backed up, which is the
  // backpressure path.
  std::vector<std::pair<int,int>> want;
  for (int i = STDIN_FILENO; i <= STDERR_FILENO; i++) {
    int fd = stream_fd[i];
    if (fd < 0)
      continue;

    int ev = 0;
    if (i == STDIN_FILENO) {
      if (stdin_wr_pos > 0 || !stdin_queue.empty())
        ev = WATCH_WRITE;
    } else if (!fanout_backlogged(fanout_fds[i])) {
      ev = WATCH_READ;
    }
    if (ev == 0)
      continue;

    // In pty mode the stdin, stdout and stderr slots can share one fd.
    bool merged = false;
    for (auto& w : want)
      if (w.first == fd) {
        w.second |= ev;
        merged = true;
      }
    if (!merged)
      want.emplace_back(fd, ev);
  }

  // Drop registrations this child no longer needs.
  for (auto it = m_watched.begin(); it != m_watched.end(); ) {
    bool still_wanted = false;
    for (const auto& w : want)
      if (w.first == it->first) {
        still_wanted = true;
        break;
      }
    if (still_wanted) {
      ++it;
      continue;
    }
    g_event_fds.unwatch(it->first);
    g_fd_owner.erase(it->first);
    it = m_watched.erase(it);
  }

  // Add the new registrations and change the ones whose interest differs.
  for (const auto& w : want) {
    auto it = m_watched.begin();
    while (it != m_watched.end() && it->first != w.first)
      ++it;
    if (it != m_watched.end() && it->second == w.second)
      continue;

    DEBUG(debug > 2, "Pid %d watching fd=%d (events=%d)", cmd_pid, w.first, w.second);
    g_event_fds.watch(w.first, w.second);
    g_fd_owner[w.first] = cmd_pid;
    if (it != m_watched.end())
      it->second = w.second;
    else
      m_watched.push_back(w);
  }
}

// Removes fd from g_event_fds. Call before closing a stream fd, so the loop
// never waits on a closed descriptor.
void CmdInfo::forget_watch(int fd)
{
  for (auto it = m_watched.begin(); it != m_watched.end(); ) {
    if (it->first != fd) {
      ++it;
      continue;
    }
    g_event_fds.unwatch(fd);
    auto owner = g_fd_owner.find(fd);
    if (owner != g_fd_owner.end() && owner->second == cmd_pid)
      g_fd_owner.erase(owner);
    it = m_watched.erase(it);
  }
}

void CmdInfo::unwatch_all()
{
  for (const auto& w : m_watched) {
    g_event_fds.unwatch(w.first);
    auto owner = g_fd_owner.find(w.first);
    if (owner != g_fd_owner.end() && owner->second == cmd_pid)
      g_fd_owner.erase(owner);
  }
  m_watched.clear();
}

// Handles the stream fd that the loop reported ready for this child.
void CmdInfo::process_stream_fd(int fd)
{
  for (int i = STDIN_FILENO; i <= STDERR_FILENO; i++) {
    if (stream_fd[i] != fd)
      continue;
    if (i == STDIN_FILENO) {
      if (g_event_fds.is_writable(fd))
        process_pid_input(*this);
    } else if (g_event_fds.is_readable(fd)) {
      process_pid_output(*this, i);
    }
  }
}

//-----------------------------------------------------------------------------
std::string fd_type(int tp) {
  switch (tp) {
    case REDIRECT_STDOUT:   return "stdout";
    case REDIRECT_STDERR:   return "stderr";
    case REDIRECT_NONE:     return "none";
    case REDIRECT_CLOSE:    return "close";
    case REDIRECT_ERL:      return "erlang";
    case REDIRECT_FILE:     return "file";
    case REDIRECT_NULL:     return "null";
    default: {
      std::stringstream s;
      if (tp == dev_null)
        s << "null(fd:" << tp << ')';
      else
        s << "fd:" << tp;
      return s.str();
    }
  }
  return std::string(); // Keep the compiler happy
}

//-----------------------------------------------------------------------------
const char* stream_name(int i) {
  switch (i) {
    case STDIN_FILENO:  return "stdin";
    case STDOUT_FILENO: return "stdout";
    case STDERR_FILENO: return "stderr";
    default:            return "<unknown>";
  }
}

//-----------------------------------------------------------------------------
// Read details of terminated child from pipe
//-----------------------------------------------------------------------------
int read_sigchld(pid_t& child)
{
  int         n = 0;
  char*       p = (char*)&child;
  const char* e = p + sizeof(pid_t);

  do    { n = read(sigchld_pipe[0], p, e-p); if (n > 0) p += n; }
  while ((n < 0 && errno == EINTR) || (n > 0 && p < e));

  if (n < 0 && errno != EAGAIN)
    DEBUG(debug, "Error reading from sigchld pipe descriptor: %s", strerror(errno));

  return n <= 0 ? n : p - (char*)&child;
}

//-----------------------------------------------------------------------------
// Process queued SIGCHLD events
//-----------------------------------------------------------------------------
static void reap_other_exited_children(int max_reaps);

bool process_sigchld()
{
  // Got SIGCHLD event - process all available signals to prevent buffer overflow
  pid_t child;
  int   n;
  int   processed = 0;
  const int max_signals = static_cast<int>(SIGCHLD_MAX_SIZE / sizeof(pid_t));

  while ((n = read_sigchld(child)) > 0) {
    check_child_exit(child);
    // Prevent infinite loop in case of corrupted pipe data
    if (++processed > max_signals) {
      DEBUG(debug, "Warning: processed %d SIGCHLD signals in one batch, breaking to prevent infinite loop", processed);
      break;
    }
  }

  if (processed > 0)
    DEBUG(debug > 1, "Processed %d SIGCHLD signals from pipe", processed);

  auto pipe_ok = n > 0 || (n < 0 && errno == EAGAIN);
  reap_other_exited_children(max_signals);
  return pipe_ok;
}

//-----------------------------------------------------------------------------
// SIGCHLD is not queued: children that exit together may raise one signal that
// carries only one of their pids. Find every other child that has exited, and
// record it as its own SIGCHLD would have. WNOWAIT leaves the zombie in place,
// so check_child_exit() still reaps it (with its rusage).
//-----------------------------------------------------------------------------
static void reap_other_exited_children(int max_reaps)
{
#ifdef WNOWAIT
  pid_t last = 0;
  for (int i = 0; i < max_reaps; ++i) {
    siginfo_t si{};
    int rc;
    while ((rc = waitid(P_ALL, 0, &si, WEXITED | WNOHANG | WNOWAIT)) < 0 && errno == EINTR);
    if (rc < 0 || si.si_pid == 0)
      break;
    // check_child_exit() did not reap it: stop rather than loop on it.
    if (si.si_pid == last)
      break;
    last = si.si_pid;
    check_child_exit(si.si_pid);
  }
#else
  (void)max_reaps;
  g_sigchld_lost = 1;
#endif
}

//-----------------------------------------------------------------------------
int set_nice(pid_t pid,int nice, std::string& error)
{
  ei::StringBuffer<128> err;

  if (nice != std::numeric_limits<int>::max() && setpriority(PRIO_PROCESS, pid, nice) < 0) {
    err.write("Cannot set priority of pid %d to %d", pid, nice);
    error = err.c_str();
    DEBUG(debug, "%s", error.c_str());
    return -1;
  }
  return 0;
}

//-----------------------------------------------------------------------------
#ifdef __linux__
static bool ensure_cgroup_dir(const std::string& path, std::string& error)
{
  std::string p = path;
  if (p.empty()) {
    error = "cgroup path is empty";
    return false;
  }

  while (!p.empty() && p.back() == '/')
    p.pop_back();
  if (p.empty()) {
    error = "cgroup path is empty";
    return false;
  }

  std::string current = "/";
  size_t start = 0;
  while (start < p.size()) {
    size_t end = p.find('/', start);
    if (end == std::string::npos)
      end = p.size();
    if (end > start) {
      std::string part = p.substr(start, end - start);
      if (!part.empty()) {
        current += part;
        struct stat st;
        if (stat(current.c_str(), &st) != 0) {
          if (mkdir(current.c_str(), 0755) != 0 && errno != EEXIST) {
            error = "Cannot create cgroup directory '" + current + "': " + strerror(errno);
            return false;
          }
        } else if (!S_ISDIR(st.st_mode)) {
          error = "Cgroup path component is not a directory: " + current;
          return false;
        }
        current += "/";
      }
    }
    start = end + 1;
  }
  return true;
}

static std::string resolve_cgroup_limit_file(const std::string& key)
{
  if (key.empty())
    return key;

  if (key.find('.') != std::string::npos || key.find('/') != std::string::npos)
    return key;

  return key + ".max";
}

static std::string cgroup_controller_name(const std::string& key)
{
  if (key.empty())
    return key;

  std::string normalized = key;
  while (!normalized.empty() && normalized.front() == '/')
    normalized.erase(normalized.begin());

  size_t pos = normalized.find('.');
  if (pos != std::string::npos)
    normalized = normalized.substr(0, pos);

  pos = normalized.find('/');
  if (pos != std::string::npos)
    normalized = normalized.substr(0, pos);

  return normalized;
}

//-----------------------------------------------------------------------------
// The cgroup option names a directory relative to the cgroup v2 mount, so
// "/erlexec/job" and "erlexec/job" both map to "/sys/fs/cgroup/erlexec/job".
// A ".." component is rejected so the path cannot escape the mount.
static bool resolve_cgroup_path(const std::string& cgroup_path,
    std::string& resolved, std::string& error)
{
  const std::string root = "/sys/fs/cgroup";
  resolved = root;
  size_t start = 0;
  while (start < cgroup_path.size()) {
    size_t end = cgroup_path.find('/', start);
    if (end == std::string::npos)
      end = cgroup_path.size();
    auto part = cgroup_path.substr(start, end - start);
    start = end + 1;
    if (part.empty() || part == ".")
      continue;
    if (part == "..") {
      error = "cgroup path must not contain '..': " + cgroup_path;
      return false;
    }
    resolved += "/" + part;
  }
  if (resolved == root) {
    error = "cgroup path is empty";
    return false;
  }
  return true;
}

static bool enable_cgroup_controllers(const std::string& cgroup_path,
    const std::map<std::string, std::string>& limits,
    std::string& error)
{
  if (cgroup_path.empty() || limits.empty())
    return true;

  std::set<std::string> controllers;
  for (const auto& it : limits) {
    auto controller = cgroup_controller_name(it.first);
    if (!controller.empty())
      controllers.insert(controller);
  }
  if (controllers.empty())
    return true;

  auto path = cgroup_path;
  while (!path.empty() && path.back() == '/')
    path.pop_back();
  if (path.empty())
    return true;

  auto parent = path;
  size_t slash = parent.find_last_of('/');
  if (slash == std::string::npos)
    parent = "/";
  else if (slash == 0)
    parent = "/";
  else
    parent = parent.substr(0, slash);

  auto subtree_file = parent == "/"
      ? std::string("/cgroup.subtree_control")
      : parent + "/cgroup.subtree_control";

  std::string enable = "";
  for (const auto& c : controllers)
    enable += enable.empty() ? ("+" + c) : (" +" + c);

  // Enable the controllers you need (must be done on the parent), e.g.:
  // `echo "+cpu +memory +pids" | sudo tee /sys/fs/cgroup/cgroup.subtree_control`
  FileDescriptor subtree_fd(subtree_file, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
  if (!subtree_fd) {
    error = std::string("Failed to open cgroup.subtree_control at '") + subtree_file + "': " + strerror(errno);
    return false;
  }

  auto n = write(subtree_fd.get(), enable.c_str(), enable.size());
  if (n < 0) {
    error = std::string("Failed to enable cgroup controllers in '") + subtree_file + "': " + strerror(errno);
    return false;
  }

  return true;
}

static bool apply_cgroup_limits(const std::string& path,
    const std::map<std::string, std::string>& limits,
    std::string& error)
{
  if (!enable_cgroup_controllers(path, limits, error))
    return false;

  for (const auto& it : limits) {
    auto& controller = it.first;
    auto& value      = it.second;
    auto  key        = resolve_cgroup_limit_file(controller);
    auto  file       = path + "/" + key;
    FileDescriptor limit_fd(file, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (limit_fd) {
      auto n = write(limit_fd.get(), value.c_str(), value.size());
      if (n < 0) {
        error = std::string("Failed to write to cgroup limit file: ") + strerror(errno);
        return false;
      }
    }
  }
  return true;
}

static bool attach_pid_to_cgroup(const std::string& cgroup_path,
    const std::map<std::string, std::string>& limits,
    pid_t pid,
    std::string& error)
{
  if (cgroup_path.empty())
    return true;

  std::string path;
  if (!resolve_cgroup_path(cgroup_path, path, error))
    return false;

  if (!ensure_cgroup_dir(path, error))
    return false;

  if (!apply_cgroup_limits(path, limits, error))
    return false;

  std::string procs_file = path + "/cgroup.procs";
  int fd = open(procs_file.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0) {
    error = "Cannot open cgroup.procs for '" + path + "': " + strerror(errno);
    return false;
  }

  char pidbuf[32];
  snprintf(pidbuf, sizeof(pidbuf), "%ld", (long)pid);
  ssize_t n = write(fd, pidbuf, strlen(pidbuf));
  close_fd_if_open(fd);
  if (n < 0) {
    error = "Cannot add pid " + std::to_string(pid) + " to cgroup '" + path + "': " + strerror(errno);
    return false;
  }
  return true;
}
#endif

//-----------------------------------------------------------------------------
bool set_winsz(int fd, int rows, int cols) {
  struct winsize ws{};
  ws.ws_row =  rows;
  ws.ws_col =  cols;

  int r = ioctl(fd, TIOCSWINSZ, &ws);

  if (r == -1 || ws.ws_row == 0 || ws.ws_col == 0) {
    int tty = open("/dev/tty", O_RDONLY);
    DEBUG(debug, "TIOCSWINSZ rows=%d cols=%d tty=%d ret=%d", ws.ws_row, ws.ws_col, r, tty);
    if (tty != -1) {
      r = ioctl(tty, TIOCGWINSZ, &ws);
      close_fd_if_open(tty);
    }
  }

  DEBUG(debug, "TIOCSWINSZ rows=%d cols=%d ret=%d", rows, cols, r);

  return r == 0;
}

//-----------------------------------------------------------------------------
bool set_pid_winsz(CmdInfo& ci, int rows, int cols)
{
  int&   fd = ci.stream_fd[STDIN_FILENO];
  return set_winsz(fd, rows, cols);
}

//-----------------------------------------------------------------------------
bool set_pty_opt(struct termios* tio, const std::string& key, int value) {
#define TTYCHAR(NAME, STR_NAME)                                               \
  if (key == STR_NAME) {                                                      \
    DEBUG(debug, "set tty_char %s", #NAME);                                   \
    if (tio) tio->c_cc[NAME] = value;                                         \
    return true;                                                              \
  }

#define TTYMODE(NAME, FIELD, STR_NAME)                                        \
  if (key == STR_NAME) {                                                      \
    DEBUG(debug, "tty mode %s %s", #NAME, value?"enabled":"disabled");        \
    if (tio) {                                                                \
      if (value)                                                              \
        tio->FIELD |=  NAME;                                                  \
      else                                                                    \
        tio->FIELD &= ~NAME;                                                  \
    }                                                                         \
    return true;                                                              \
  }

#define TTYSPEED(VALUE)                                                       \
  if (key == "tty_op_ispeed" && value == VALUE) {                             \
    DEBUG(debug, "set tty_ispeed %d", value);                                 \
    return !tio || cfsetispeed(tio, value) == 0;                              \
  }                                                                           \
  if (key == "tty_op_ospeed" && value == VALUE) {                             \
    DEBUG(debug, "set tty_ospeed %d", value);                                 \
    return !tio || cfsetospeed(tio, value) == 0;                              \
  }

#include "ttymodes.hpp"

#undef TTYCHAR
#undef TTYMODE
#undef TTYSPEED

  // fallback for systems without pre-defined baud rates
  if (key == "tty_op_ispeed") {
    DEBUG(debug, "set tty_ispeed %d", value);
    return !tio || cfsetispeed(tio, value) == 0;
  }
  if (key == "tty_op_ospeed") {
    DEBUG(debug, "set tty_ospeed %d", value);
    return !tio || cfsetospeed(tio, value) == 0;
  }

  return false;
}

//-----------------------------------------------------------------------------
bool process_pid_input(CmdInfo& ci)
{
  int& fd = ci.stream_fd[STDIN_FILENO];

  if (fd < 0) return true;

  while (!ci.stdin_queue.empty()) {
    std::string& s = ci.stdin_queue.back();
    const void*  p = s.c_str() + ci.stdin_wr_pos;
    int   n,   len = s.size()  - ci.stdin_wr_pos;

    // SIGPIPE is ignored by the port (see main() in exec.cpp), so a child whose
    // stdin reader has exited makes write() return EPIPE. That closes this
    // child's stdin below.
    while ((n = write(fd, p, len)) < 0 && errno == EINTR);

    auto err = errno;

    if (n < 0)
      DEBUG(debug, "Error writing %d bytes to stdin (fd=%d) of pid %d: %s",
        len, fd, ci.cmd_pid, strerror(err));
    else
      DEBUG(debug, "Wrote %d/%d bytes to stdin (fd=%d) of pid %d",
        n, len, fd, ci.cmd_pid);

    if (n > 0 && n < len) {
      ci.stdin_wr_pos += n;
      return false;
    } else if (n < 0 && err == EAGAIN) {
      break;
    } else if (n <= 0) {
      close_stdin(ci);
      return true;
    }

    ci.stdin_queue.pop_back();
    ci.stdin_wr_pos = 0;
  }

  if (ci.stdin_queue.empty() && ci.eof_arrived) {
    close_stdin(ci);
  }

  return true;
}

//-----------------------------------------------------------------------------
// Fanout backlog
//-----------------------------------------------------------------------------
// Fanout destinations (sibling pipes and extra files) are written without
// blocking. Bytes that a destination does not accept at once are queued per fd
// and written when the event loop sees that fd writable. A slow reader therefore
// no longer blocks the whole port. Once a queue passes FANOUT_HIGH_WATER, the
// producer's stdout/stderr leaves the poll set, so its own pipe applies
// backpressure and the queue stops growing.
struct FanoutQueue {
  std::string data;     // Queued bytes; data[pos..] has not been written yet
  size_t      pos = 0;
  pid_t       owner = 0; // Child whose output this queue backs up
};

static std::map<int, FanoutQueue> g_fanout_backlog;
static std::set<int>               g_fanout_closing;  // Closed when their queue drains
static const size_t                FANOUT_HIGH_WATER = 1024 * 1024;

// Writes buf to a fanout fd without blocking. Bytes the fd does not accept are
// queued behind any data already queued for it, which keeps the order.
static void fanout_write(int fd, const char* buf, size_t n, pid_t owner)
{
  auto it = g_fanout_backlog.find(fd);
  if (it == g_fanout_backlog.end()) {
    ssize_t w;
    do
      w = write(fd, buf, n);
    while (w < 0 && errno == EINTR);

    if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
      DEBUG(debug, "Fanout write to fd %d failed, dropping %zu bytes: %s",
          fd, n, strerror(errno));
      return;
    }

    size_t done = w > 0 ? static_cast<size_t>(w) : 0;
    buf += done;
    n   -= done;
    if (n == 0)
      return;
    it = g_fanout_backlog.emplace(fd, FanoutQueue()).first;
    it->second.owner = owner;
    g_event_fds.watch(fd, WATCH_WRITE);
  }
  it->second.data.append(buf, n);
}

// Writes as much queued data for fd as the fd accepts now. Drops the queue when
// the reader has gone. Closes fd when its queue is empty and it was marked for
// closing.
static void fanout_flush(int fd)
{
  auto it = g_fanout_backlog.find(fd);
  if (it == g_fanout_backlog.end())
    return;

  FanoutQueue& q = it->second;
  while (q.pos < q.data.size()) {
    ssize_t w = write(fd, q.data.data() + q.pos, q.data.size() - q.pos);
    if (w < 0 && errno == EINTR)
      continue;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
      return;
    if (w < 0) {
      DEBUG(debug, "Fanout write to fd %d failed, dropping %zu queued bytes: %s",
          fd, q.data.size() - q.pos, strerror(errno));
      break;
    }
    q.pos += static_cast<size_t>(w);
  }

  pid_t owner = q.owner;
  g_fanout_backlog.erase(it);
  g_event_fds.unwatch(fd);
  mark_child_sync(owner);
  if (g_fanout_closing.erase(fd) > 0) {
    int f = fd;
    close_fd_if_open(f);
  }
}

// True when a fanout fd of this stream has more queued data than the high-water
// mark allows.
static bool fanout_backlogged(const std::vector<int>& fds)
{
  for (int fd : fds) {
    auto it = g_fanout_backlog.find(fd);
    if (it != g_fanout_backlog.end() &&
        it->second.data.size() - it->second.pos > FANOUT_HIGH_WATER)
      return true;
  }
  return false;
}

static void on_managed_exit(pid_t pid, CmdInfo& ci);
static void close_managed_pidfd(CmdInfo& ci);

// Handles an fd that the loop reported ready. A fanout destination is flushed.
// Any other fd is passed to the child that owns it: a managed process's pidfd,
// or one of its streams.
void dispatch_ready_fd(int fd)
{
  if (g_fanout_backlog.count(fd) > 0) {
    fanout_flush(fd);
    return;
  }
  auto owner = g_fd_owner.find(fd);
  if (owner == g_fd_owner.end())
    return;
  auto it = children.find(owner->second);
  if (it == children.end())
    return;
  if (fd == it->second.m_pidfd) {
    on_managed_exit(it->first, it->second);
    return;
  }
  it->second.process_stream_fd(fd);
  mark_child_sync(it->first);
}

//-----------------------------------------------------------------------------
void process_pid_output(CmdInfo& ci, int stream_id, int maxsize)
{
  // Static: the port is single-threaded, and this function does not recurse.
  static char buf[MAX_OUTPUT_CHUNK];
  bool dead = false;

  assert(stream_id >= STDOUT_FILENO && stream_id <= STDERR_FILENO);
  int& fd = ci.stream_fd[stream_id];

  if (fd >= 0) {
    for(int got=0, n=sizeof(buf); got < maxsize && n == sizeof(buf); got += n) {
      while ((n = read(fd, buf, sizeof(buf))) < 0 && errno == EINTR);
      DEBUG(debug > 1, "Read %d bytes from pid %d's %s (fd=%d): %s",
          n, ci.cmd_pid, stream_name(stream_id), fd, n > 0 ? "ok" : strerror(errno));
      if (n > 0) {
        // Send to Erlang ONLY if this stream wasn't forced for fanout purposes.
        // If the user explicitly requested stdout/stderr via {stdout, ...} or
        // just {stdout}, then ci.fanout_forced[stream_id] will be false and we
        // send. If we only forced the pipe for {stdout_files, ...} without
        // explicit {stdout}, then ci.fanout_forced[stream_id] will be true and
        // we skip Erlang delivery.
        if (!ci.fanout_forced[stream_id]) {
          send_ospid_output(ci.cmd_pid, stream_id, buf, n);
        }

        // Fanout to additional destination files and sibling pipes. Note: we
        // cannot use splice() for multi-destination fanout because splice() is
        // destructive (consumes data from the source pipe), so the first splice
        // would empty the pipe and subsequent destinations would get nothing.
        //
        // fanout_write() never blocks: what a full destination does not accept is
        // queued and written once the event loop sees it writable. A reader that
        // has exited is logged, and its output is dropped.
        if (!ci.fanout_fds[stream_id].empty())
          for (int dest_fd : ci.fanout_fds[stream_id]) {
            if (dest_fd < 0) continue;
            fanout_write(dest_fd, buf, static_cast<size_t>(n), ci.cmd_pid);
          }

        if (n < (int)sizeof(buf))
          break;
      } else if (n < 0 && errno == EAGAIN)
        break;
      else if (n <= 0) {
        int fdc = fd;
        ci.forget_watch(fd);
        close(fd);
        fd = REDIRECT_CLOSE;
        // In pty mode the stdin, stdout and stderr slots can share this master fd.
        // Invalidate every slot that holds it, so erase_child() does not close an
        // fd that reuses its number. If stdin was one of them, drop its queued
        // input, as close_stdin() does.
        if (ci.stream_fd[STDIN_FILENO] == fdc) {
          ci.stdin_wr_pos = 0;
          ci.stdin_queue.clear();
        }
        for (int i = STDIN_FILENO; i <= STDERR_FILENO; i++)
          if (ci.stream_fd[i] == fdc)
            ci.stream_fd[i] = REDIRECT_CLOSE;
        DEBUG(debug, "Eof reading pid %d's %s, closing fd=%d (%d)",
            ci.cmd_pid, stream_name(stream_id), fdc, ci.stream_fd[stream_id]);
        dead = true;
        break;
      }
    }
  }

  if (dead)
    check_child_exit(ci.cmd_pid);
}

//-----------------------------------------------------------------------------
static int getpty(int& fdmp, ei::StringBuffer<128>& err) {
  int fdm;
  int rc;

  fdm = posix_openpt(O_RDWR);
  if (fdm < 0) {
    err.write("error %d on posix_openpt: %s\n", errno, strerror(errno));
    return -1;
  }
  // Keep the master out of children forked while this pty job runs.
  fcntl(fdm, F_SETFD, FD_CLOEXEC);

  rc = grantpt(fdm);
  if (rc != 0) {
    close_fd_if_open(fdm);
    err.write("error %d on grantpt: %s\n", errno, strerror(errno));
    return -1;
  }

  rc = unlockpt(fdm);
  if (rc != 0) {
    close_fd_if_open(fdm);
    err.write("error %d on unlockpt: %s\n", errno, strerror(errno));
    return -1;
  }

  fdmp = fdm;

  DEBUG(debug, "  Opened PTY master=%d", fdm);

  return 0;
}

//-----------------------------------------------------------------------------
//-----------------------------------------------------------------------------
#ifdef HAVE_CAP
// Placeholder for decoding capability names passed in the "run child" command
// awk '
//  /^#define +CAP_LAST_CAP/{exit}
//  /^#define +CAP_.*/{
//    gsub("CAP_", "", $2);
//    printf("\"%-20s // %d\n", tolower($2)",", $3)
//  }' /usr/include/linux/capability.h
//
const char* Caps::s_cap_name[] = {
  "chown",                // 0
  "dac_override",         // 1
  "dac_read_search",      // 2
  "fowner",               // 3
  "fsetid",               // 4
  "kill",                 // 5
  "setgid",               // 6
  "setuid",               // 7
  "setpcap",              // 8
  "linux_immutable",      // 9
  "net_bind_service",     // 10
  "net_broadcast",        // 11
  "net_admin",            // 12
  "net_raw",              // 13
  "ipc_lock",             // 14
  "ipc_owner",            // 15
  "sys_module",           // 16
  "sys_rawio",            // 17
  "sys_chroot",           // 18
  "sys_ptrace",           // 19
  "sys_pacct",            // 20
  "sys_admin",            // 21
  "sys_boot",             // 22
  "sys_nice",             // 23
  "sys_resource",         // 24
  "sys_time",             // 25
  "sys_tty_config",       // 26
  "mknod",                // 27
  "lease",                // 28
  "audit_write",          // 29
  "audit_control",        // 30
  "setfcap",              // 31
  "mac_override",         // 32
  "mac_admin",            // 33
  "syslog",               // 34
  "wake_alarm",           // 35
  "block_suspend",        // 36
  "audit_read",           // 37
  "perfmon",              // 38
  "bpf",                  // 39
  "checkpoint_restore",   // 40
};

std::unordered_map<std::string, cap_value_t> Caps::s_cap_s2i;
std::unordered_map<cap_value_t, std::string> Caps::s_cap_i2s;

#endif

//-----------------------------------------------------------------------------
bool propagate_caps(CmdOptions const& op, ei::StringBuffer<128>& err)
{
#ifdef HAVE_CAP
  if (!op.has_caps())
    return true;

  Caps caps;

  // Get the current process capabilities
  if (!caps.valid()) {
    err.write("error %d on cap_get_proc: %s\n", errno, strerror(errno));
    return false;
  }

  DEBUG(debug > 1, "PID (%d) requested caps: %s", getpid(), op.caps_to_string().c_str());

  // Get the bounding set of capabilities
  cap_flag_value_t cap_value;
  for (cap_value_t i = 0; i < Caps::TOTAL_CAP_COUNT; ++i) {
    // Check if the user requested this process to inherit capabilities
    if (!op.has_cap(i)) {
      DEBUG(debug > 1, "PID (%d) capability %s not set", getpid(), Caps::value_to_string(i).c_str());
      continue;
    }

    if (cap_get_flag(caps.value(), i, CAP_PERMITTED, &cap_value) < 0) {
      err.write("cap_get_flag(%s) error(%d): %s", Caps::value_to_string(i).c_str(), errno, strerror(errno));
      return false;
    }

    if (cap_value == CAP_SET)
      caps.add(i);
    else {
      DEBUG(debug > 1, "PID (%d) value of capability %s not set!", getpid(), Caps::value_to_string(i).c_str());
    }
  }

  // Set inheritable capabilities to all permitted capabilities
  if (caps.size()) {
    if (cap_set_flag(caps.value(), CAP_INHERITABLE, caps.size(), caps.list(), CAP_SET) < 0) {
      err.write("cap_set_flag([%s]) error(%d): %s", caps.to_string().c_str(), errno, strerror(errno));
      return false;
    }

    // Apply inheritable capabilities
    if (cap_set_proc(caps.value()) < 0) {
      err.write("cap_set_proc error(%d): %s", errno, strerror(errno));
      return false;
    }

    DEBUG(debug > 1, "PID(%d) setting capabilities: %s", getpid(), caps.to_string().c_str());

    // Set ambient capabilities
    for (size_t i = 0; i < caps.size(); i++)
      if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, caps.list()[i], 0, 0) < 0) {
        err.write("PR_CAP_AMBIENT_RAISE[%d] error(%d): %s\n", i, errno, strerror(errno));
        return false;
      }
  }
#endif
  return true;
}

//-----------------------------------------------------------------------------
// Owns the fds that start_child() opens before fork(). Any early return closes
// them. disarm() after a successful fork() hands them over to the parent, which
// then manages them through stream_fd and CmdOptions.
//-----------------------------------------------------------------------------
class SpawnFds {
public:
  // sibling_fd is owned by the caller (stdin fed by a graph sibling), so it is
  // never closed here.
  SpawnFds(int (&stream_fd)[3][2], int sibling_fd)
  : m_stream_fd(stream_fd)
  , m_sibling_fd(sibling_fd)
  {}

  ~SpawnFds()
  {
    if (m_armed)
      close_all();
  }

  SpawnFds(const SpawnFds&)            = delete;
  SpawnFds& operator=(const SpawnFds&) = delete;

  void disarm() { m_armed = false; }
  void pty_master(int fd) { m_pty_master = fd; }
  void own(int fd) { m_owned.push_back(fd); }

private:
  void close_all()
  {
    // In pty mode the master fd is stored in the stdin slot and in the
    // stdout/stderr slot, so it is closed once below and skipped here.
    for (auto& slots : m_stream_fd)
      for (int& fd : slots)
        if (fd >= 0 && fd != dev_null && fd != m_sibling_fd && fd != m_pty_master)
          close_fd_if_open(fd);
    close_fd_if_open(m_pty_master);
    for (int& fd : m_owned)
      close_fd_if_open(fd);
  }

  int (&m_stream_fd)[3][2];
  int  m_sibling_fd;
  int  m_pty_master = -1;
  bool m_armed = true;
  std::vector<int> m_owned;
};

pid_t start_child(CmdOptions& op, std::string& error, bool* group_joined)
{
  enum { RD = 0, WR = 1 };

  int stream_fd[][2] = {
    // ChildReadFD    ChildWriteFD
    { REDIRECT_NULL, REDIRECT_NONE },
    { REDIRECT_NONE, REDIRECT_NULL },
    { REDIRECT_NONE, REDIRECT_NULL }
  };

  ei::StringBuffer<128> err;

  // Closes every fd opened below on an early return or a failed fork().
  SpawnFds spawn_fds(stream_fd, op.stdin_from_sibling());

  // Optionally setup pseudoterminal
  int fdm = 0;
  #ifdef __APPLE__
  // Declared at function scope so it remains visible in both the child
  // and parent branches after fork(), where __APPLE__ blocks reference it.
  int fds_pre = -1;
  #endif

  if (op.pty()) {
    if (getpty(fdm, err) < 0) {
      error = err.c_str();
      return -1;
    }
    spawn_fds.pty_master(fdm);

    // Configure PTY termios and winsz on the slave *before* fork() to eliminate
    // the race condition (issue #193) where the parent writes to the master fd
    // before the child has a chance to disable echo.
    //
    // On Linux, tcsetattr on the master fd propagates directly to the slave's
    // line discipline and the settings are preserved even with no slave fd
    // open. On macOS, we must open the slave (with O_NOCTTY) to configure
    // termios; we keep it open until after fork() so the settings are not
    // discarded, then close it in the parent after fork(); the child uses it
    // directly.
    #ifdef __APPLE__
    {
      char pts_name_pre[256];
      if (ptsname_r(fdm, pts_name_pre, sizeof(pts_name_pre)) == 0) {
        fds_pre = open(pts_name_pre, O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (fds_pre >= 0) {
          spawn_fds.own(fds_pre);
          if (!op.pty_echo()) {
            struct termios ios{};
            if (tcgetattr(fds_pre, &ios) == 0) {
              ios.c_lflag &= ~(ECHO | ECHONL | ECHOE | ECHOK);
              tcsetattr(fds_pre, TCSANOW, &ios);
            }
          }
          if (!op.pty_opts().empty()) {
            const MapPtyOpt& pty_opts = op.pty_opts();
            struct termios ios{};
            if (tcgetattr(fds_pre, &ios) == 0) {
              for (auto it = pty_opts.begin(), end = pty_opts.end(); it != end; ++it)
                set_pty_opt(&ios, it->first, it->second);
              tcsetattr(fds_pre, TCSANOW, &ios);
            }
          }
        }
      }
    }
    #else
    // On Linux, configure via master fd; settings persist in the kernel.
    if (!op.pty_echo()) {
      struct termios ios{};
      if (tcgetattr(fdm, &ios) == 0) {
        ios.c_lflag &= ~(ECHO | ECHONL | ECHOE | ECHOK);
        tcsetattr(fdm, TCSANOW, &ios);
      }
    }
    if (!op.pty_opts().empty()) {
      const MapPtyOpt& pty_opts = op.pty_opts();
      struct termios ios{};
      if (tcgetattr(fdm, &ios) == 0) {
        for (auto it = pty_opts.begin(), end = pty_opts.end(); it != end; ++it)
          set_pty_opt(&ios, it->first, it->second);
        tcsetattr(fdm, TCSANOW, &ios);
      }
    }
    #endif
    {
      auto [rows, cols] = op.winsz();
      if (rows && cols)
        set_winsz(fdm, rows, cols);
    }
  }

  // Optionally setup stdin/stdout/stderr redirect
  for (int i=STDIN_FILENO; i <= STDERR_FILENO; i++) {
    int  crw = i==0 ? RD : WR;
    int  cfd = op.stream_fd(i);
    int* sfd = stream_fd[i];

    // Sibling-to-sibling piping (graph tasks): if this task's stdin is already
    // connected to an upstream sibling's stdout fanout list (via
    // exec_graph:allocate_sibling_pipes/1), use that pre-opened read-end
    // directly instead of creating a new REDIRECT_ERL pipe. This takes priority
    // over the normal stdin redirect switch below.
    if (i == STDIN_FILENO && op.stdin_from_sibling() >= 0) {
      sfd[RD] = op.stdin_from_sibling();
      DEBUG(debug, "  Redirecting [%s -> sibling pipe:{r=%d}]", stream_name(i), sfd[RD]);
      continue;
    }

    // If fanout files/sibling-pipes are present but primary redirect is not
    // ERL, force pipe creation so that process_pid_output runs and can write to
    // fanout destinations.
    bool has_fanout = !op.stream_extra_files(i).empty() ||
               (i != STDIN_FILENO && !op.sibling_stdin_writes(i).empty());
    bool primary_is_erl = (cfd == REDIRECT_ERL);

    // Optionally setup stdout redirect
    switch (cfd) {
      case REDIRECT_CLOSE:
        sfd[RD] = cfd;
        sfd[WR] = cfd;
        DEBUG(debug, "  Closing %s", stream_name(i));
        break;
      case REDIRECT_STDOUT:
      case REDIRECT_STDERR:
        sfd[crw] = cfd;
        DEBUG(debug, "  Redirecting [%s -> %s]",
            stream_name(i), fd_type(cfd).c_str());
        break;
      case REDIRECT_ERL:
        if (op.pty()) {
          if (i == STDIN_FILENO) {
            sfd[RD] = -1; // assign later in the child process when pty gets open
            sfd[WR] = fdm;
          } else {
            sfd[WR] = -1;
            sfd[RD] = fdm;
          }
          DEBUG(debug, "  Redirecting [%s -> pipe:{r=%d,w=%d}] (PTY)",
              stream_name(i), sfd[0], sfd[1]);
        } else if (open_pipe(sfd, stream_name(i), err) < 0) {
          error = err.c_str();
          return -1;
        }
        break;
      case REDIRECT_NULL:
        sfd[crw] = dev_null;
        if (!op.is_kill_cmd())
          DEBUG(debug, "  Redirecting [%s -> null]", stream_name(i));
        break;
      case REDIRECT_FILE: {
        FileOpenFlag flag = i == STDIN_FILENO   ? READ   :
                    op.stream_append(i) ? APPEND :
                    TRUNCATE;
        sfd[crw] = open_file(op.stream_file(i), flag,
                     stream_name(i), err, op.stream_mode(i));
        if (sfd[crw] < 0) {
          error = err.c_str();
          return -1;
        }
        break;
      }
    }

    // If fanout files are present but the primary redirect is NOT REDIRECT_ERL,
    // force pipe creation so process_pid_output will run. The pipe data will
    // be:
    // - Forwarded to Erlang ONLY if the user explicitly requested it (via
    //   stdout/stderr option)
    // - Fanned out to files regardless via write() in process_pid_output
    if (has_fanout && !primary_is_erl && i != STDIN_FILENO) {
      // Overwrite the primary redirect to be a pipe, so process_pid_output
      // runs. We mark this so that process_pid_output won't send data to
      // Erlang, only to fanout files.
      if (open_pipe(sfd, stream_name(i), err) < 0) {
        error = err.c_str();
        return -1;
      }
      // Store a marker so we can skip Erlang delivery for this stream (fanout-only)
      op.set_fanout_forced(i, true);
      DEBUG(debug, "  Forcing pipe [%s] for fanout (overriding primary redirect=%s)",
          stream_name(i), fd_type(cfd).c_str());
    }

    // Multi-destination file fanout (stdout_files/stderr_files): open every
    // extra destination file now, at spawn time, independent of the primary
    // redirect above. Opened fds are written back onto `op` so the RUN case in
    // exec.cpp can read them via po.opened_fanout_fds(i) and thread them into
    // CmdInfo::fanout_fds.
    for (auto& dest : op.stream_extra_files(i)) {
      FileOpenFlag flag = dest.append ? APPEND : TRUNCATE;
      int extra_fd = open_file(dest.path.c_str(), flag, stream_name(i), err, dest.mode);
      if (extra_fd < 0) {
        error = err.c_str();
        return -1;
      }
      spawn_fds.own(extra_fd);
      op.add_opened_fanout_fd(i, extra_fd);
      DEBUG(debug, "  Redirecting [%s -> fanout file:%s, fd:%d%s]",
          stream_name(i), dest.path.c_str(), extra_fd, dest.append ? " (append)" : " (truncate)");
    }

    // Sibling-to-sibling piping (graph tasks): fold each downstream sibling's
    // stdin pipe write-end into this stream's fanout fd list. The write-ends
    // were pre-opened by Erlang (exec_graph:allocate_sibling_pipes/1) and
    // handed to us via the {stdout_sibling_pipes, [{ConsumerId, WriteFd}, ...]}
    // / stderr_sibling_pipes option. Once in opened_fanout_fds,
    // process_pid_output's existing fanout loop writes to them on every chunk
    // with zero additional code -- they're indistinguishable from file fanout
    // fds at the write layer.
    if (i != STDIN_FILENO) {
      for (auto& [consumer_id, write_fd] : op.sibling_stdin_writes(i)) {
        op.add_opened_fanout_fd(i, write_fd);
        DEBUG(debug, "  Redirecting [%s -> sibling '%s' stdin, fd:%d]",
            stream_name(i), consumer_id.c_str(), write_fd);
      }
    }
  }

  if (debug || op.dbg()) {
    DEBUG(true, "Starting %s: '%s' (euid=%d)",
        op.is_kill_cmd() ? "custom kill command" : "child",
        op.cmd().front().c_str(), op.user() == std::numeric_limits<int>::max() ? -1 : op.user());
    if (!op.is_kill_cmd())
      fprintf(stderr,
          "  child  = (stdin=%s, stdout=%s, stderr=%s)\r\n"
          "  parent = (stdin=%s, stdout=%s, stderr=%s)\r\n",
        fd_type(stream_fd[STDIN_FILENO ][RD]).c_str(),
        fd_type(stream_fd[STDOUT_FILENO][WR]).c_str(),
        fd_type(stream_fd[STDERR_FILENO][WR]).c_str(),
        fd_type(stream_fd[STDIN_FILENO ][WR]).c_str(),
        fd_type(stream_fd[STDOUT_FILENO][RD]).c_str(),
        fd_type(stream_fd[STDERR_FILENO][RD]).c_str()
      );
    if (!op.executable().empty())
      fprintf(stderr, "  Executable: %s", op.executable().c_str());
    if (!op.cmd().empty()) {
      int i = 0;
      if (op.shell()) {
        const char* s = getenv("SHELL");
        fprintf(stderr, "  Args[%d]: %s\r\n"
                "  Args[%d]: -c\r\n", i, s ? s : "(null)", i+1);
        i+=2;
      }
      typedef CmdArgsList::const_iterator const_iter;
      for(const_iter it = op.cmd().begin(), end = op.cmd().end(); it != end; ++it)
        fprintf(stderr, "  Args[%d]: %s\r\n", i++, it->c_str());
    } else {
      error = "cannot run empty command";
      return -1;
    }
    if (!op.mapenv().empty() && (debug || op.dbg())) {
      for (auto& kv : op.mapenv())
        if (kv.second)
          fprintf(stderr, "  Env[%s]: %s\r\n", kv.first.c_str(), kv.second->c_str());
        else
          fprintf(stderr, "  Env[%s]: (unset)\r\n", kv.first.c_str());
    }
  }

  pid_t pid = fork();

  if (pid < 0) {
    error = strerror(errno);
    return pid;
  } else if (pid == 0) {
    // I am the child
    if (op.pty()) {
      int fds;

      // Slave pty termios/winsz were pre-configured in the parent before fork().
      #ifdef __APPLE__
      // On macOS the slave fd (fds_pre) was kept open by the parent to preserve
      // termios settings; the child inherits it directly.
      fds = fds_pre;
      if (fds < 0) {
        DEBUG(true, "slave pty fd not available in child");
        exit(1);
      }
      #else
      char pts_name[256];
      // On Linux settings were applied via master fd; open slave fresh here.
      int r = ptsname_r(fdm, pts_name, sizeof(pts_name));
      if (r < 0) {
        DEBUG(true, "ptsname_r(%d) failed: %s", fdm, strerror(errno));
        exit(1);
      }
      fds = open(pts_name, O_RDWR | O_CLOEXEC);
      if (fds < 0) {
        DEBUG(true, "open slave pty %s failed: %s", pts_name, strerror(errno));
        exit(1);
      }
      #endif
      for (int i=STDIN_FILENO; i <= STDERR_FILENO; i++) {
        int* sfd = stream_fd[i];
        int  cfd = op.stream_fd(i);
        if (cfd == REDIRECT_ERL) {
          sfd[i == STDIN_FILENO ? RD : WR] = fds;
          DEBUG(debug, "  Redirecting [%s -> pipe:{r=%d,w=%d}] (PTY)",
              stream_name(i), sfd[0], sfd[1]);
        }
      }
    }

    // Clear the child process signal mask
    sigset_t sig;
    sigemptyset(&sig);
    sigprocmask(SIG_SETMASK, &sig, NULL);

    // The port ignores SIGPIPE, and an ignored disposition survives execve().
    // Restore the default so the child behaves as if it were started normally.
    struct sigaction sigpipe_dfl;
    sigpipe_dfl.sa_handler = SIG_DFL;
    sigpipe_dfl.sa_flags   = 0;
    sigemptyset(&sigpipe_dfl.sa_mask);
    sigaction(SIGPIPE, &sigpipe_dfl, NULL);

    // Setup stdin/stdout/stderr redirect
    for (int fd=STDIN_FILENO; fd <= STDERR_FILENO; fd++) {
      int (&sfd)[2] = stream_fd[fd];
      int crw       = fd==STDIN_FILENO ? RD : WR;
      int prw       = fd==STDIN_FILENO ? WR : RD;

      if (sfd[prw] >= 0)
        close(sfd[prw]);            // Close parent end of child pipes

      if (sfd[crw] == REDIRECT_CLOSE)
        close(fd);
      else if (sfd[crw] >= 0) {       // Child end of the parent pipe
        dup2(sfd[crw], fd);
        // Don't close sfd[crw] here, since if the same fd is used for
        // redirecting stdout and stdin (e.g. /dev/null) if won't work
        // correctly. Instead the loop following this one will close all extra
        // fds.

        //setlinebuf(stdout);                       // Set line buffering
      }
    }

    // See if we need to redirect STDOUT <-> STDERR
    if (stream_fd[STDOUT_FILENO][WR] == REDIRECT_STDERR)
      dup2(STDERR_FILENO, STDOUT_FILENO);
    if (stream_fd[STDERR_FILENO][WR] == REDIRECT_STDOUT)
      dup2(STDOUT_FILENO, STDERR_FILENO);

    // Note: we don't need to close fds inherited from parent because they were
    // open with O_CLOEXEC or FD_CLOEXEC and will be automatically closed in the
    // execve(2) call below

    if (op.pty()) {
      // Termios (echo/opts) and winsz were already set on the slave in the
      // parent before fork() and persist in the kernel's line discipline. Here
      // we only need to become a session leader and claim the slave pty as our
      // controlling terminal.

      // Make the current process a new session leader
      setsid();

      // as a session leader, set the controlling terminal to be the
      // slave side
      ioctl(STDIN_FILENO, TIOCSCTTY, 1);
    }

    #if !defined(__CYGWIN__) && !defined(__WIN32)
    if (op.user() != std::numeric_limits<int>::max() &&
      #ifdef HAVE_SETRESUID
        setresuid(op.user(), op.user(), op.user())
      #elif HAVE_SETREUID
        setreuid(op.user(), op.user())
      #else
        #error setresuid(3) not supported!
      #endif
    < 0) {
      err.write("Cannot set effective user to %d", op.user());
      perror(err.c_str());
      exit(EXIT_FAILURE);
    }
    #endif

    // PTY children that own their session/group already got it from setsid().
    if (!op.pty_owns_group() && op.group() != std::numeric_limits<int>::max()) {
      pid_t gid = op.group() ? op.group() : getpid();
      if (setpgid(0, gid) < 0) {
        int group_errno = errno;
        pid_t current_group = getpgrp();
        // The parent also assigns this group immediately after fork(). On macOS
        // the child's concurrent call can fail even when the parent already
        // established the requested group. Verify the resulting group before
        // treating the failure as fatal; do not retry or accept a child that
        // remains in a different group.
        if (current_group != gid) {
          fprintf(stderr, "Group join failed: requested=%d, got=%d, errno=%d, "
                          "sid=%d, op.group()=%d\n",
                          gid, current_group, group_errno, getsid(0), op.group());
          fflush(stderr);
          exit(EXIT_FAILURE);
        } else {
          // Group was set by parent even though our setpgid() failed
          DEBUG(debug, "setpgid(0,%d) failed with errno=%d but group is correct",
                gid, group_errno);
        }
      } else {
        DEBUG(debug, "Successfully set group to %d", gid);
      }
    }

    // Build the command arguments list
    size_t sz = op.cmd().size() + 1 + (op.shell() ? 2 : 0);
    const char** argv = new const char*[sz];
    const char** p = argv;

    if (op.shell()) {
      *p++ = getenv("SHELL");
      *p++ = "-c";
    }

    for (std::list<std::string>::const_iterator it = op.cmd().begin(), end = op.cmd().end();
       it != end; ++it)
      *p++ = it->c_str();

    *p++ = (char*)NULL;

    if (op.cd() != NULL && op.cd()[0] != '\0' && chdir(op.cd()) < 0) {
      err.write("Cannot chdir to '%s'", op.cd());
      perror(err.c_str());
      exit(EXIT_FAILURE);
    }

    // Setup process environment
    if (op.init_cenv() < 0) {
      perror(err.c_str());
      exit(EXIT_FAILURE);
    }
    /*
    // Print the environment of the child
    if ((debug > 3 || op.dbg() > 3) && op.env()) {
      int i=0;
      for (auto p = op.env()[i]; p; p = op.env()[++i])
        fprintf(stderr, "  CEnv: %s\r\n", p);
    }
    */

    const char* executable = op.executable().empty()
      ? argv[0] : op.executable().c_str();

    // Apply per-command Linux capabilities before execve
    #ifdef HAVE_CAP
    if (!propagate_caps(op, err)) {
      perror(err.c_str());
      exit(EXIT_FAILURE);
    }
    #endif

    if (!op.cgroup().empty()) {
    #ifdef __linux__
      std::string cgroup_err;
      if (!attach_pid_to_cgroup(op.cgroup(), op.cgroup_limits(),
            getpid(), cgroup_err)) {
        err.write("Cannot attach pid %d to cgroup '%s': %s",
            getpid(), op.cgroup().c_str(), cgroup_err.c_str());
        fprintf(stderr, "%s\n", err.c_str());
        exit(EXIT_FAILURE);
      }
    #else
      err.write("Cannot attach pid %d to cgroup '%s': not supported on this platform",
        getpid(), op.cgroup().c_str());
      perror(err.c_str());
      exit(EXIT_FAILURE);
    #endif
    }

    // Execute the process
    if (execve(executable, (char* const*)argv, op.env()) < 0) {
      err.write("Pid %d: cannot execute '%s'", getpid(), executable);
      perror(err.c_str());
      exit(EXIT_FAILURE);
    }
    // On success execve never returns
    exit(EXIT_FAILURE);
  }

  // I am the parent

  // From here on the parent owns the fds (see stream_fd and CmdOptions below).
  spawn_fds.disarm();

  #ifdef __APPLE__
  // Close the pre-opened slave fd; the child has inherited it and uses it directly.
  if (op.pty() && fds_pre >= 0)
    close_fd_if_open(fds_pre);
  #endif

  DEBUG(debug > 1, "Spawned child pid %d", pid);

  // Either the parent or the child could use setpgid() to change the process
  // group ID of the child. However, because the scheduling of the parent and
  // child is indeterminate after a fork(), we can’t rely on the parent changing
  // the child’s process group ID before the child does an exec(); nor can we
  // rely on the child changing its process group ID before the parent tries to
  // send any job-control signals to it (dependence on either one of these
  // behaviors would result in a race condition). Therefore, here the parent and
  // the child process both call setpgid() to change the child’s process group
  // ID to the same value immediately after a fork(), and the parent ignores any
  // occurrence of the EACCES error on the setpgid() call.

  // EACCES means the child already exec'd, which happens only after its own
  // setpgid() succeeded. Any other failure means the child never joins the
  // group: its own setpgid() fails the same way and it exits with EXIT_FAILURE
  // (see above).
  bool group_failed = false;
  if (!op.pty_owns_group() && op.group() != std::numeric_limits<int>::max()) {
    pid_t gid = op.group() ? op.group() : pid;
    if (setpgid(pid, gid) == -1 && errno != EACCES) {
      DEBUG(debug, "  Parent failed to set group of pid %d to %d: %s",
          pid, gid, strerror(errno));
      group_failed = true;
    } else
      DEBUG(debug, "  Set group of pid %d to %d", pid, gid);
  }
  if (group_joined)
    *group_joined = !group_failed;

  for (int i=STDIN_FILENO; i <= STDERR_FILENO; i++) {
    int  wr  = i==STDIN_FILENO ? WR : RD;
    int& cfd = op.stream_fd(i);
    int* sfd = stream_fd[i];

    int fd = sfd[i==0 ? RD : WR];
    if (fd >= 0 && fd != dev_null) {
      DEBUG(debug, "  Parent closing pid %d pipe %s end (fd=%d)",
          pid, i==STDIN_FILENO ? "reading" : "writing", fd);
      // Close stdin/reading or stdout(err)/writing end of the child pipe
      close_fd_if_open(fd);
    }

    if (sfd[wr] >= 0 && sfd[wr] != dev_null) {
      cfd = sfd[wr];
      // Make sure the writing end is non-blocking
      set_nonblock_flag(pid, cfd, true);

      DEBUG(debug, "  Setup %s end of pid %d %s redirection (fd=%d%s)",
          i==STDIN_FILENO ? "writing" : "reading", pid, stream_name(i), cfd,
          (fcntl(cfd, F_GETFL, 0) & O_NONBLOCK) == O_NONBLOCK ? " [non-block]" : "");
    }
  }

  set_nice(pid,op.nice(),error);

  return pid;
}

//-----------------------------------------------------------------------------
int stop_child(CmdInfo& ci, int transId, const TimeVal& now, bool notify)
{
  bool use_kill = false;

  if (ci.sigkill) {   // Kill signal already sent
    if (notify) send_ok(transId);
    return 0;
  }

  if (ci.kill_cmd_pid > 0 || ci.sigterm) {
    // There was already an attempt to kill it.
    if (now.diff(ci.deadline) > 0) {
      DEBUG(debug,
          "PID %d: more than %ds elapsed since the kill attempt by pid %d: "
          "executing SIGKILL",
          ci.cmd_pid, KILL_TIMEOUT_SEC, ci.kill_cmd_pid);
      erl_exec_kill(ci.kill_group ? -ci.cmd_gid : ci.cmd_pid, SIGKILL, SRCLOC);
      if (ci.kill_cmd_pid > 0)
        erl_exec_kill(ci.kill_cmd_pid, SIGKILL, SRCLOC);

      ci.sigkill = true;
    }
    if (notify) send_ok(transId);
    return 0;
  }

  DEBUG(debug, "Request to stop pid %d", ci.cmd_pid);

  if (!ci.kill_cmd.empty()) {
    // This is the first attempt to kill this pid and kill command is provided.
    CmdArgsList kill_cmd;
    kill_cmd.push_front(ci.kill_cmd.c_str());
    MapEnv env{{"CHILD_PID", std::optional<std::string>(std::to_string(ci.cmd_pid))}};
    CmdOptions co(kill_cmd, NULL, env,
            std::numeric_limits<int>::max(), // user
            std::numeric_limits<int>::max(), // nice
            std::numeric_limits<int>::max(), // group
            true     // this is a custom kill command
           );

    if (debug > 3 || co.dbg() > 3) // Don't redirect STDERR of the kill command
      co.stream_redirect(STDERR_FILENO, REDIRECT_NONE);

    std::string err;
    ci.kill_cmd_pid = start_child(co, err);
    if (!err.empty())
       DEBUG(debug, "Error executing kill command '%s': %s\r\r",
         ci.kill_cmd.c_str(), err.c_str());

    if (ci.kill_cmd_pid > 0) {
      ci.deadline.set(now, ci.kill_timeout);
      arm_child_timer(ci.cmd_pid, ChildTimer::DEADLINE, ci.deadline);
      DEBUG(debug, "Set kill deadline for pid %d of %ds (for being killed by custom command's pid %d)",
          ci.cmd_pid, ci.kill_timeout, ci.kill_cmd_pid);
      transient_pids[ci.kill_cmd_pid] = std::make_pair(ci.cmd_pid, ci.deadline);
      if (notify) send_ok(transId);
      return 0;
    } else {
      if (notify) send_error_str(transId, false, "bad kill command - using SIGTERM");
      use_kill = true;
      notify = false;
    }
  } else {
    // This is the first attempt to kill this pid and no kill command is provided.
    use_kill = true;
  }

  if (use_kill) {
    // Use SIGTERM / SIGKILL to nuke the pid
    pid_t       pid  = ci.kill_group ? -ci.cmd_gid : ci.cmd_pid;
    const char* spid = ci.kill_group ? "gid" : "pid";
    int         n;
    if (!ci.sigterm && (n = kill_child(pid, SIGTERM, transId, notify)) == 0) {
      DEBUG(debug, "Sent SIGTERM to %s %d (timeout=%ds)",
          spid, abs(pid), ci.kill_timeout);
      ci.deadline.set(now, ci.kill_timeout);
      arm_child_timer(ci.cmd_pid, ChildTimer::DEADLINE, ci.deadline);
    } else if (!ci.sigkill && (n = kill_child(pid, SIGKILL, 0, false)) == 0) {
      DEBUG(debug, "Sent SIGKILL to %s %d", spid, abs(pid));
      ci.deadline.clear();
      ci.sigkill = true;
    } else {
      n = 0; // FIXME
      // Failed to send SIGTERM & SIGKILL to the process - give up
      ci.deadline.clear();
      ci.sigkill = true;
      // Keep ci tracked. Erasing it here would free the entry that the caller
      // still references. check_child() reaps the pid and reports its exit.
      DEBUG(debug, "Failed to kill %s %d - leaving a zombie", spid, abs(pid));
    }
    ci.sigterm = true;
    return n;
  }
  return 0;
}

//-----------------------------------------------------------------------------
void stop_child(pid_t pid, int transId, const TimeVal& now)
{
  int n = 0;

  auto it = children.find(pid);
  if (it == children.end()) {
    send_error_str(transId, false, "pid not alive");
    return;
  } else if ((n = erl_exec_kill(pid, 0, SRCLOC)) < 0) {
    send_error_str(transId, false, "pid not alive (err: %d)", n);
    return;
  }
  stop_child(it->second, transId, now);
}

//-----------------------------------------------------------------------------
static int send_std_error(int err, bool notify, int transId)
{
  if (err == 0) {
    if (notify) send_ok(transId);
    return 0;
  }

  switch (errno) {
    case EACCES:
      if (notify) send_error_str(transId, true, "eacces");
      break;
    case EINVAL:
      if (notify) send_error_str(transId, true, "einval");
      break;
    case ESRCH:
      if (notify) send_error_str(transId, true, "esrch");
      break;
    case EPERM:
      if (notify) send_error_str(transId, true, "eperm");
      break;
    default:
      if (notify) send_error_str(transId, false, strerror(errno));
      break;
  }
  return err;
}

//-----------------------------------------------------------------------------
int kill_child(pid_t pid, int signal, int transId, bool notify)
{
  // We can't use -pid here to kill the whole process group, because our process
  // is the group leader.
  int err = erl_exec_kill(pid, signal, SRCLOC);
  switch (err) {
    case EINVAL:
      if (notify) send_error_str(transId, false, "Invalid signal: %d", signal);
      break;
    default:
      send_std_error(err, notify, transId);
      break;
  }
  return err;
}

//-----------------------------------------------------------------------------
void close_stdin(CmdInfo& ci)
{
  int& fd = ci.stream_fd[STDIN_FILENO];

  if (fd < 0) return;
  DEBUG(debug, "Eof writing pid %d's stdin, closing fd=%d: %s",
      ci.cmd_pid, fd, strerror(errno));
  ci.stdin_wr_pos = 0;
  const int closed_fd = fd;
  ci.forget_watch(fd);
  close_fd_if_open(fd);
  fd = REDIRECT_CLOSE;
  // In pty mode stdout and stderr share this master fd. Invalidate their slots
  // too, so erase_child() neither closes it again nor closes an fd that reuses
  // its number.
  for (int i = STDOUT_FILENO; i <= STDERR_FILENO; i++)
    if (ci.stream_fd[i] == closed_fd)
      ci.stream_fd[i] = REDIRECT_CLOSE;
  ci.stdin_queue.clear();
}

//-----------------------------------------------------------------------------
void erase_child(MapChildrenT::iterator& it)
{
  it->second.unwatch_all();
  close_managed_pidfd(it->second);
  // Use safe close to prevent double-close vulnerabilities
  for (int i=STDIN_FILENO; i<=STDERR_FILENO; i++) {
    if (it->second.stream_fd[i] >= 0) {
      DEBUG(debug, "Closing pid %d's %s", it->first, stream_name(i));
      safe_close_fd(it->second.stream_fd[i]);
    }
    // Fanout destination files (stdout_files/stderr_files): opened once at
    // spawn, closed once here at reap. Independent of the primary stream_fd's
    // lifecycle -- process_pid_output() closes stream_fd on
    // EOF-of-pipe-to-Erlang, which must NOT touch these, since they're separate
    // file destinations, not tied to that pipe.
    for (int fd : it->second.fanout_fds[i]) {
      if (fd < 0)
        continue;
      // Queued output must still reach the reader. The fd is closed once its
      // queue drains (see fanout_flush).
      if (g_fanout_backlog.count(fd) > 0)
        g_fanout_closing.insert(fd);
      else
        close_fd_if_open(fd);
    }
  }

  children.erase(it);
}

// Forward declaration
static void kill_group_members(pid_t pgid);

// Diagnostic: logs every process still in group <pgid> with its state (a 'Z'
// state means an unreaped zombie), credentials, and whether kill(pid, 0) is
// permitted. <reason> says why the group is being inspected.
static void log_group_members(pid_t pgid, const char* reason)
{
#ifdef __linux__
  DIR* proc_dir = opendir("/proc");
  if (!proc_dir)
    return;

  struct dirent* entry;
  while ((entry = readdir(proc_dir)) != nullptr) {
    if (!isdigit(entry->d_name[0]))
      continue;

    pid_t pid = atoi(entry->d_name);
    if (pid <= 0 || getpgid(pid) != pgid)
      continue;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE* f = fopen(path, "r");
    if (!f)
      continue;

    std::string info;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
      if (strncmp(line, "Name:", 5) == 0 || strncmp(line, "State:", 6) == 0 ||
          strncmp(line, "PPid:", 5) == 0 || strncmp(line, "Uid:", 4) == 0 ||
          strncmp(line, "Gid:", 4) == 0) {
        line[strcspn(line, "\n")] = '\0';
        info += " | ";
        info += line;
      }
    }
    fclose(f);

    errno = 0;
    int r = kill(pid, 0);
    int e = errno;
    DEBUG(debug, "GROUP diag (%s): group %d member pid=%d kill(pid,0)=%d "
          "errno=%d(%s)%s", reason, pgid, pid, r, e, strerror(e), info.c_str());
  }
  closedir(proc_dir);
#elif defined(__APPLE__)
  pid_t pids[2048];
  int n = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof(pids)) / (int)sizeof(pid_t);
  for (int i = 0; i < n; i++) {
    pid_t pid = pids[i];
    if (pid <= 0 || getpgid(pid) != pgid)
      continue;

    struct proc_bsdinfo bi;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) != (int)sizeof(bi))
      continue;

    errno = 0;
    int r = kill(pid, 0);
    int e = errno;
    DEBUG(debug, "GROUP diag (%s): group %d member pid=%d status=%u comm=%s "
          "ppid=%u uid=%u gid=%u kill(pid,0)=%d errno=%d(%s)", reason, pgid, pid,
          unsigned(bi.pbi_status), bi.pbi_comm, unsigned(bi.pbi_ppid),
          unsigned(bi.pbi_uid), unsigned(bi.pbi_gid), r, e, strerror(e));
  }
#else
  (void)pgid;
  (void)reason;
#endif
}

// Returns true when <pid> has exited but is not reaped, and its parent is PID 1.
// Nobody will ever reap such a process, yet kill(pid, 0) still succeeds on it.
static bool is_orphan_zombie(pid_t pid)
{
#ifdef __linux__
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/stat", pid);
  FILE* f = fopen(path, "r");
  if (!f)
    return false;

  char buf[512];
  size_t len = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[len] = '\0';

  // Format: "pid (comm) state ppid ..."; comm may contain spaces or ')'
  char* p = strrchr(buf, ')');
  char state = 0;
  int ppid = 0;
  return p && sscanf(p + 1, " %c %d", &state, &ppid) == 2 &&
         state == 'Z' && ppid == 1;
#elif defined(__APPLE__)
  struct proc_bsdinfo bi;
  if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) != int(sizeof(bi)))
    return false;
  // 5 is SZOMB in <sys/proc.h>: an exited process not yet reaped
  return bi.pbi_status == 5 && bi.pbi_ppid == 1;
#else
  (void)pid;
  return false;
#endif
}

#ifdef __APPLE__
// Lists the processes in group <pgid> from sysctl(KERN_PROC_ALL), the table
// ps reads, and keeps those whose e_pgid matches. Unlike proc_listpids() +
// getpgid(), this includes zombies. KERN_PROC_PGRP is not used because it may
// omit zombies.
static std::vector<kinfo_proc> mac_group_procs(pid_t pgid)
{
  int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
  size_t len = 0;
  if (sysctl(mib, 4, nullptr, &len, nullptr, 0) < 0)
    return {};

  // Slack for processes that appear between the two calls
  std::vector<kinfo_proc> procs(len / sizeof(kinfo_proc) + 64);
  len = procs.size() * sizeof(kinfo_proc);
  if (sysctl(mib, 4, procs.data(), &len, nullptr, 0) < 0)
    return {};
  procs.resize(len / sizeof(kinfo_proc));

  std::vector<kinfo_proc> group;
  for (const kinfo_proc& kp : procs)
    if (kp.kp_eproc.e_pgid == pgid)
      group.push_back(kp);
  return group;
}

// True when group <pgid> still holds a zombie whose parent is alive (not PID 1).
// Such a zombie has exited but nobody has waited for it. macOS can report ESRCH
// for it in kill(-pgid, 0), so the group must be treated as alive here. (macOS
// 27.2.1 reports EPERM instead, which the callers already count as alive.)
static bool group_has_unreaped_child(pid_t pgid)
{
  for (const kinfo_proc& kp : mac_group_procs(pgid))
    if (kp.kp_proc.p_stat == SZOMB && kp.kp_eproc.e_ppid != 1)
      return true;
  return false;
}
#else
static bool group_has_unreaped_child(pid_t)
{
  return false;
}
#endif

// Returns false when every process still in group <pgid> is an orphan zombie
// (see is_orphan_zombie). Such a member has exited and is never reaped by us,
// so it must not keep the group alive. Returns true when some member is still
// live, or when no member is visible (the kernel's answer is then kept).
static bool group_has_live_members(pid_t pgid)
{
  int found = 0;
  int live = 0;
#ifdef __linux__
  DIR* proc_dir = opendir("/proc");
  if (!proc_dir)
    return true;

  struct dirent* entry;
  while ((entry = readdir(proc_dir)) != nullptr) {
    if (!isdigit(entry->d_name[0]))
      continue;

    pid_t pid = atoi(entry->d_name);
    if (pid <= 0 || getpgid(pid) != pgid)
      continue;

    ++found;
    if (!is_orphan_zombie(pid))
      ++live;
  }
  closedir(proc_dir);
#elif defined(__APPLE__)
  for (const kinfo_proc& kp : mac_group_procs(pgid)) {
    ++found;
    bool orphan_zombie = kp.kp_proc.p_stat == SZOMB && kp.kp_eproc.e_ppid == 1;
    if (!orphan_zombie)
      ++live;
  }
#else
  (void)pgid;
  return true;
#endif
  return found == 0 || live > 0;
}

//-----------------------------------------------------------------------------
static int fire_due_child_timers(const TimeVal& now, bool& is_terminated);

int check_children(const TimeVal& now, bool& is_terminated, bool notify)
{
  DEBUG(debug > 2, "Checking %ld running children (exited count=%ld)",
      children.size(), exited_children.size());

  // Children are not scanned here. Exits of our own children arrive through
  // SIGCHLD (and sweep_children() after a lost signal), and managed processes
  // are watched through a pidfd or a MANAGED_POLL timer. Fire due timers first,
  // so that an exit found by a timer is reported below in this same call.
  if (fire_due_child_timers(now, is_terminated) < 0)
    return -1;

  DEBUG(debug > 2, "Checking %ld exited children (notify=%d)",
      exited_children.size(), notify);

  // For each process info in the <exited_children> queue deliver it to the Erlang VM
  // and remove it from the managed <children> map.
  for (auto it=exited_children.begin(); !is_terminated && it!=exited_children.end();)
  {
    auto i = children.find(it->first);
    MapKillPidT::iterator j;

    if (i != children.end()) {
      for(int stream_id=STDOUT_FILENO; stream_id <= STDERR_FILENO; ++stream_id)
        process_pid_output(i->second, stream_id, std::numeric_limits<int>::max());
      // Override status code if termination was requested by Erlang (but NOT if
      // the kill was instead triggered by our own {timeout, Ms} watchdog --
      // that should still be reported as an abnormal exit, not masked to a
      // clean 0/normal status).
      PidStatusT ps(it->first,
        (i->second.sigterm && !i->second.timed_out)
        ? 0 // Override status code if termination was requested by Erlang
        : i->second.success_code && !it->second
          ? i->second.success_code // Override success status code
          : it->second);
      // The process exited and it requires to kill all other processes in the
      // group. Initiate group cleanup: send SIGTERM and set deadline for
      // escalation to SIGKILL.
      if (i->second.kill_group && i->second.cmd_gid != std::numeric_limits<int>::max() && i->second.cmd_gid) {
        if (!i->second.grp_clean_sigterm) {
          // Kill all children in this group
          erl_exec_kill(-(i->second.cmd_gid), SIGTERM, SRCLOC);
          i->second.grp_clean_sigterm = true;
          i->second.grp_clean_deadline.set(now, i->second.kill_timeout);
          arm_child_timer(it->first, ChildTimer::GROUP_POLL, now);
          DEBUG(debug, "PID %d: initiated group cleanup (gid=%d, timeout=%ds)",
                i->second.cmd_pid, i->second.cmd_gid, i->second.kill_timeout);
          // Fall through and report the leader's exit; group cleanup continues
          // asynchronously
        }
      }

      // Graph pipeline: kill the rest of the group only on *abnormal* exit
      // (signaled, non-zero exit code, or unknown/already-gone status), never
      // on a clean zero-exit completion, and never when Erlang itself requested
      // the termination (sigterm). This differs from kill_group above, which
      // fires unconditionally on any exit of that task.
      if (i->second.graph_group && !i->second.sigterm &&
          i->second.cmd_gid != std::numeric_limits<int>::max() && i->second.cmd_gid) {
        int status = it->second;
        bool abnormal =
          status < 0 ||                                    // unknown / already gone (ESRCH)
          WIFSIGNALED(status) ||                           // killed by a signal
          (WIFEXITED(status) && WEXITSTATUS(status) != 0); // non-zero exit code
        if (abnormal) // Kill all children in this group
          erl_exec_kill(-(i->second.cmd_gid), SIGTERM, SRCLOC);
      }

      if (notify && i->second.want_stats) {
        int64_t wall_ms = (int64_t)(now.diff(i->second.start_time) * 1000.0);
        if (send_pid_stats_term(it->first, wall_ms, i->second.have_rusage, i->second.last_rusage) < 0) {
          is_terminated = 1;
          return -1;
        }
      }
      if (notify && send_pid_status_term(ps) < 0) {
        is_terminated = 1;
        return -1;
      }
      // Don't erase the child yet if group cleanup is in progress. The SIGKILL
      // escalation check in check_child() needs the CmdInfo to track the
      // cleanup deadline and escalate if necessary.
      if (!i->second.grp_clean_sigterm)
        erase_child(i);
    } else if ((j = transient_pids.find(it->first)) != transient_pids.end()) {
      // the pid is one of the custom 'kill' commands started by us.
      // If the cmd that was intended to be killed by this pid still exists
      // clear its kill_cmd_pid value
      auto cmd_pid = j->second.first;
      i = children.find(cmd_pid);
      if (i != children.end()) {
        i->second.kill_cmd_pid = 0;     // Since this command is no longer alive
        i->second.sigterm      = true;  // Since we already made an attempt to kill
      }
      // Erase the kill command's pid entry
      transient_pids.erase(j);
    }

    it = exited_children.erase(it);
  }

  return fire_due_child_timers(now, is_terminated);
}

//-----------------------------------------------------------------------------
// Reap a pid via wait4() (capturing rusage when the caller wants stats) if
// available on this platform, else fall back to plain waitpid(). Only wraps the
// *syscall itself*; the WNOHANG/EINTR retry loop and all status-interpretation
// logic stays at each call site.
//-----------------------------------------------------------------------------
static pid_t reap_pid(
  pid_t pid, int& status,
  [[maybe_unused]] bool want_stats,
  [[maybe_unused]] rusage& ru_out, bool& have_rusage)
{
  pid_t ret;
#ifdef HAVE_WAIT4
  rusage ru{};
  while ((ret = wait4(pid, &status, WNOHANG, &ru)) < 0 && errno == EINTR);
  if (ret > 0 && want_stats) {
    ru_out = ru;
    have_rusage = true;
  }
#else
  have_rusage = false;
  while ((ret = waitpid(pid, &status, WNOHANG)) < 0 && errno == EINTR);
#endif
  return ret;
}

//-----------------------------------------------------------------------------
// Escalate pending group cleanup to SIGKILL once its deadline has passed.
//
// Kill individual processes in a group if the group-wide kill fails.
// This handles cases where the process group survives SIGKILL (e.g., on some
// Linux environments with specific cgroup configurations).
// Kill individual processes in a process group as a fallback when group-wide
// kill fails (e.g., some cgroup configurations).
// Linux: enumerate via /proc filesystem
// macOS: enumerate via ps command
//-----------------------------------------------------------------------------
static void kill_group_members(pid_t pgid)
{
#ifdef __linux__
  // Try to kill processes in /proc based on their process group
  DIR* proc_dir = opendir("/proc");
  if (!proc_dir) {
    DEBUG(debug, "Could not open /proc to enumerate group members");
    return;
  }

  struct dirent* entry;
  int killed_count = 0;

  while ((entry = readdir(proc_dir)) != nullptr) {
    // Skip non-numeric entries
    if (!isdigit(entry->d_name[0]))
      continue;

    pid_t pid = atoi(entry->d_name);
    if (pid <= 0 || pid == self_pid)
      continue;

    // Check if this process is in the target group
    pid_t proc_pgid = getpgid(pid);
    if (proc_pgid == pgid) {
      DEBUG(debug, "Killing individual process %d in group %d", pid, pgid);
      kill(pid, SIGKILL);
      killed_count++;
    }
  }

  closedir(proc_dir);

  if (killed_count > 0)
    DEBUG(debug, "Killed %d individual processes in group %d", killed_count, pgid);

#elif defined(__APPLE__)
  // macOS: use libproc API to enumerate processes by group id
  pid_t pids[2048];
  // proc_listpids() returns a byte count, not a PID count
  int count = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof(pids)) / (int)sizeof(pid_t);
  if (count <= 0) {
    DEBUG(debug, "Could not enumerate processes via libproc");
    return;
  } else {
    DEBUG(debug, "Attempting to kill %d individual processes for group %d", count, pgid);
  }

  int killed_count = 0;
  for (int i = 0; i < count; i++) {
    pid_t pid = pids[i];
    if (pid <= 0 || pid == self_pid)
      continue;

    // Check if this process is in the target group
    pid_t proc_pgid = getpgid(pid);
    if (proc_pgid == pgid) {
      DEBUG(debug, "Killing individual process %d in group %d", pid, pgid);
      kill(pid, SIGKILL);
      killed_count++;
    }
  }

  if (killed_count > 0)
    DEBUG(debug, "Killed %d individual processes in group %d", killed_count, pgid);

#else
  DEBUG(debug, "Individual process group member killing not available on this platform (pgid=%d)", pgid);
#endif
}

//-----------------------------------------------------------------------------
// This must run regardless of whether the group leader is still alive: by the
// time group cleanup is pending the leader has normally been reaped, so a
// liveness probe on its pid returns ESRCH, but group members may still be
// ignoring SIGTERM (see issue #215).
//-----------------------------------------------------------------------------
static void check_group_cleanup_escalation(const TimeVal& now, pid_t pid, CmdInfo& cmd)
{
  if (cmd.grp_clean_sigterm && !cmd.grp_clean_sigkill &&
      !cmd.grp_clean_deadline.zero() && cmd.grp_clean_deadline.diff(now) <= 0) {
    DEBUG(debug, "PID %d: escalating group cleanup to SIGKILL (gid=%d)",
        pid, cmd.cmd_gid);
    erl_exec_kill(-(cmd.cmd_gid), SIGKILL, SRCLOC);
    cmd.grp_clean_sigkill = true;
    // Extend deadline to allow SIGKILL to take effect
    cmd.grp_clean_deadline.set(now, 1);
  }
}

//-----------------------------------------------------------------------------
void check_child(const TimeVal& now, pid_t pid, CmdInfo& cmd)
{
  if (pid == self_pid)    // Safety check. Never kill itself
    return;

  check_group_cleanup_escalation(now, pid, cmd);

  // Hardening against the dual-reap race: if a SIGCHLD-driven
  // check_child_exit() already recorded this pid's exit earlier in this same
  // event-loop tick (or an earlier one not yet drained from exited_children),
  // don't re-probe/re-waitpid it here. Without this guard, this
  // liveness-probe-then-waitpid path and check_child_exit()'s
  // EOF/SIGCHLD-driven path could both attempt waitpid(2) for the same pid; the
  // loser gets ECHILD and (depending on timing) could silently drop the exit
  // notification. check_child_exit() already has an equivalent guard; mirror it
  // here so neither call site needs to "win" a race that's cheap to avoid
  // entirely.
  if (exited_children.find(pid) != exited_children.end())
    return;

  int n = erl_exec_kill(pid, 0, SRCLOC);

  if (n == 0) { // process is alive
    /* If a deadline has been set, and we're over it, wack it. */
    if (!cmd.deadline.zero() && cmd.deadline.diff(now) <= 0) {
      stop_child(cmd, 0, now, false);
      cmd.deadline.clear();
    }

    // Wall-clock watchdog: kill the process if it has run longer than its
    // {timeout, Ms} option allowed. Independent of the post-stop deadline
    // above. This one is set once at spawn time and fires on its own, reusing
    // stop_child's SIGTERM->SIGKILL escalation once triggered. Only trigger
    // once (!cmd.sigterm guards against re-issuing stop_child every tick once
    // the kill is in flight).
    if (!cmd.run_deadline.zero() && cmd.run_deadline.diff(now) <= 0 && !cmd.sigterm) {
      DEBUG(debug, "Pid %d exceeded timeout, stopping", pid);
      cmd.timed_out = true;
      stop_child(cmd, 0, now, false);
    }

    rusage ru{};
    bool   have_rusage = false;
    int    status      = ECHILD;
    n = reap_pid(pid, status, cmd.want_stats, ru, have_rusage);
    if (cmd.want_stats && have_rusage) {
      cmd.last_rusage = ru;
      cmd.have_rusage = true;
    }

    if (n > 0) {
      if (WIFEXITED(status) || WIFSIGNALED(status)) {
        add_exited_child(pid <= 0 ? n : pid, status);
      } else if (WIFSTOPPED(status)) {
        DEBUG(debug, "Pid %d %swas stopped by delivery of a signal %d",
            pid, cmd.managed ? "(managed) " : "", WSTOPSIG(status));
      } else if (WIFCONTINUED(status)) {
        DEBUG(debug, "Pid %d %swas resumed by delivery of SIGCONT",
            pid, cmd.managed ? "(managed) " : "");
      }
    } else if (n < 0 && is_orphan_zombie(pid)) {
      // Managed process reparented to PID 1 and left unreaped: it has exited,
      // but kill(pid, 0) above still succeeds on it.
      add_exited_child(pid, -1);
    }
  } else if (n < 0 && errno == ESRCH) {
    // A leader retained for pending group cleanup has already had its exit reported
    // (grp_clean_sigterm is set on the exit path), so don't report it again on every tick.
    if (!cmd.grp_clean_sigterm)
      add_exited_child(pid, -1);
  }
}

//-----------------------------------------------------------------------------
// Advances group cleanup for one child whose leader has exited: checks group
// liveness, reports the outcome, and erases the entry once it is final. Returns
// 1 when the entry was erased, 0 while cleanup is still pending, and -1 when the
// Erlang side is gone and the port must terminate.
static int service_group_cleanup(const TimeVal& now, MapChildrenT::iterator& it)
{
  // The leader's pid is also the pgid, so it cannot be reused while the
  // group exists. Must clear errno before kill() to avoid stale values.
  errno = 0;
  int r = erl_exec_kill(-(it->second.cmd_gid), 0, SRCLOC);
  int check_errno = errno;
  bool group_alive = r == 0 || (r == -1 && check_errno != ESRCH);
  if (group_alive && !group_has_live_members(it->second.cmd_gid))
    group_alive = false;
  if (!group_alive && group_has_unreaped_child(it->second.cmd_gid))
    group_alive = true;
  if (r == -1 && check_errno == EPERM)
    log_group_members(it->second.cmd_gid, "kill EPERM");
  DEBUG(debug, "PID %d: Group liveness check: pgid=%d, kill_result=%d, errno=%d(%s), "
               "alive=%s, sigterm_sent=%s, sigkill_sent=%s, notify=%s",
        it->first, it->second.cmd_gid, r, check_errno, strerror(check_errno),
        group_alive ? "yes" : "no",
        it->second.grp_clean_sigterm ? "yes" : "no",
        it->second.grp_clean_sigkill ? "yes" : "no",
        it->second.notify_grp_exit ? "yes" : "no");

  // Check deadline status
  int deadline_remaining = it->second.grp_clean_deadline.zero() ? -1 :
                           (int)it->second.grp_clean_deadline.diff(now);
  bool sigkill_expired_tmp = it->second.grp_clean_sigkill &&
                             !it->second.grp_clean_deadline.zero() &&
                             deadline_remaining <= 0;
  // Also trigger notification if SIGTERM deadline expires without needing SIGKILL,
  // but only if group_alive reports false (detection broken - can't tell if truly dead).
  // If group_alive is true, wait for SIGKILL to report timeout properly (zombie handling).
  bool sigterm_timeout = it->second.grp_clean_sigterm && !it->second.grp_clean_sigkill &&
                         !it->second.grp_clean_deadline.zero() &&
                         deadline_remaining <= 0 && !group_alive;
  DEBUG(debug, "  → deadline_ms=%d, sigkill_expired=%s, sigterm_timeout=%s, will_send_notification=%s",
        deadline_remaining,
        sigkill_expired_tmp ? "yes" : "no",
        sigterm_timeout ? "yes" : "no",
        (!group_alive || sigkill_expired_tmp || (sigterm_timeout && it->second.notify_grp_exit)) && it->second.notify_grp_exit ? "yes" : "no");
  // Once SIGKILL was sent and its grace period has elapsed, stop tracking
  // the leader even if the group still exists (e.g. a member stuck in
  // uninterruptible sleep), so that its CmdInfo cannot leak.
  bool sigkill_expired = it->second.grp_clean_sigkill &&
                         !it->second.grp_clean_deadline.zero() &&
                         it->second.grp_clean_deadline.diff(now) <= 0;
  if (!group_alive || sigkill_expired || (sigterm_timeout && it->second.notify_grp_exit)) {
    // If SIGKILL deadline expired but group is still alive, try killing
    // individual processes as a fallback (handles cgroup/environment issues)
    if (sigkill_expired && group_alive) {
      DEBUG(debug, "PID %d: Group %d still alive after SIGKILL deadline, "
                   "killing individual processes", it->first, it->second.cmd_gid);
      kill_group_members(it->second.cmd_gid);

      // Re-check if the group is now dead after killing individual processes.
      // Use the same rules as the probe above: EPERM counts as alive, and an
      // unreaped zombie with a live parent keeps the group alive on macOS,
      // where kill(-pgid, 0) can report ESRCH for it.
      errno = 0;
      int recheck_result = erl_exec_kill(-(it->second.cmd_gid), 0, SRCLOC);
      int recheck_errno = errno;
      group_alive = recheck_result == 0 || (recheck_result == -1 && recheck_errno != ESRCH);
      if (group_alive && !group_has_live_members(it->second.cmd_gid))
        group_alive = false;
      if (!group_alive && group_has_unreaped_child(it->second.cmd_gid))
        group_alive = true;
      DEBUG(debug, "PID %d: After individual kills, group %d alive=%s",
            it->first, it->second.cmd_gid, group_alive ? "yes" : "no");
      log_group_members(it->second.cmd_gid, "after individual kills");
    }

    if (it->second.notify_grp_exit) {
      // Report timeout only if SIGKILL was sent AND group is still alive (zombie).
      // If group appears dead (even after SIGKILL), report ok - detection may be broken.
      // If SIGKILL was never sent (clean SIGTERM), report ok.
      bool report_timeout = group_alive && it->second.grp_clean_sigkill;
      if (send_group_exit_term(it->first, it->second.cmd_gid, report_timeout) < 0) {
        return -1;
      }
    }
    erase_child(it);
    return 1;
  }
  return 0;
}

//-----------------------------------------------------------------------------
// Timers replace the per-tick scan of every child. A timer is armed when a
// deadline is set, and it is only a hint: when it fires, the CmdInfo field it
// was armed for is re-checked, so a deadline that was cleared or moved later
// makes the timer a no-op. A timer for a child that has been erased is dropped.
struct ChildTimerEntry {
  int64_t    due_us;
  pid_t      pid;
  ChildTimer kind;
};

struct ChildTimerLater {
  bool operator()(const ChildTimerEntry& a, const ChildTimerEntry& b) const {
    return a.due_us > b.due_us;
  }
};

static std::priority_queue<ChildTimerEntry, std::vector<ChildTimerEntry>, ChildTimerLater>
  g_child_timers;

void arm_child_timer(pid_t pid, ChildTimer kind, const TimeVal& when)
{
  g_child_timers.push(ChildTimerEntry{when.microsec(), pid, kind});
}

void arm_run_deadline(pid_t pid, CmdInfo& ci)
{
  if (!ci.run_deadline.zero())
    arm_child_timer(pid, ChildTimer::RUN_DEADLINE, ci.run_deadline);
}

//-----------------------------------------------------------------------------
static void arm_managed_poll(pid_t pid)
{
  TimeVal now(TimeVal::NOW);
  arm_child_timer(pid, ChildTimer::MANAGED_POLL,
      TimeVal(now, 0, CHECK_CHILDREN_INTERVAL_USEC));
}

void watch_managed_exit(pid_t pid, CmdInfo& ci)
{
  if (ci.m_pidfd >= 0)
    return;
#if defined(__linux__) && defined(SYS_pidfd_open)
  // A pidfd is close-on-exec, and it becomes readable when the process exits.
  int fd = int(syscall(SYS_pidfd_open, pid, 0));
  if (fd >= 0) {
    ci.m_pidfd = fd;
    g_fd_owner[fd] = pid;
    g_event_fds.watch(fd, WATCH_READ);
    return;
  }
  DEBUG(debug, "Pid %d: pidfd_open failed (%s), polling for its exit",
      pid, strerror(errno));
#endif
  arm_managed_poll(pid);
}

// Unwatches and closes the pidfd of a managed process, if it has one.
static void close_managed_pidfd(CmdInfo& ci)
{
  if (ci.m_pidfd < 0)
    return;
  g_event_fds.unwatch(ci.m_pidfd);
  g_fd_owner.erase(ci.m_pidfd);
  close(ci.m_pidfd);
  ci.m_pidfd = -1;
}

// The pidfd of a managed process became readable: the process has exited.
static void on_managed_exit(pid_t pid, CmdInfo& ci)
{
  // The pidfd stays readable from now on, so stop watching it.
  close_managed_pidfd(ci);
  TimeVal now(TimeVal::NOW);
  check_child(now, pid, ci);
  // A zombie that its parent has not reaped yet still answers kill(pid, 0), so
  // poll it until it is gone.
  if (exited_children.find(pid) == exited_children.end())
    arm_managed_poll(pid);
}

double next_child_timer_wait(const TimeVal& now)
{
  if (g_child_timers.empty())
    return -1.0;
  return double(g_child_timers.top().due_us - now.microsec()) / 1000000.0;
}

// Runs every timer that is due. Returns -1 when the port must terminate.
static int fire_due_child_timers(const TimeVal& now, bool& is_terminated)
{
  int64_t now_us = now.microsec();

  while (!g_child_timers.empty() && g_child_timers.top().due_us <= now_us) {
    ChildTimerEntry e = g_child_timers.top();
    g_child_timers.pop();

    auto it = children.find(e.pid);
    if (it == children.end())
      continue;
    CmdInfo& cmd = it->second;

    switch (e.kind) {
      case ChildTimer::DEADLINE:
        if (!cmd.deadline.zero() && cmd.deadline.diff(now) <= 0) {
          stop_child(cmd, 0, now, false);
          cmd.deadline.clear();
        }
        break;
      case ChildTimer::RUN_DEADLINE:
        if (!cmd.run_deadline.zero() && cmd.run_deadline.diff(now) <= 0 && !cmd.sigterm) {
          DEBUG(debug, "Pid %d exceeded timeout, stopping", e.pid);
          cmd.timed_out = true;
          stop_child(cmd, 0, now, false);
        }
        break;
      case ChildTimer::GROUP_POLL:
        if (cmd.grp_clean_sigterm && cmd.kill_group) {
          check_group_cleanup_escalation(now, e.pid, cmd);
          int r = service_group_cleanup(now, it);
          if (r < 0) {
            is_terminated = true;
            return -1;
          }
          // Group members that are not our children produce no SIGCHLD, so
          // their exit is only seen by polling while cleanup is pending.
          if (r == 0)
            arm_child_timer(e.pid, ChildTimer::GROUP_POLL,
                TimeVal(now, 0, CHECK_CHILDREN_INTERVAL_USEC));
        }
        break;
      case ChildTimer::MANAGED_POLL:
        // Stop polling once the exit is recorded or already reported (a leader
        // kept for group cleanup has grp_clean_sigterm set).
        if (cmd.managed && !cmd.grp_clean_sigterm &&
            exited_children.find(e.pid) == exited_children.end()) {
          check_child(now, e.pid, cmd);
          if (exited_children.find(e.pid) == exited_children.end())
            arm_child_timer(e.pid, ChildTimer::MANAGED_POLL,
                TimeVal(now, 0, CHECK_CHILDREN_INTERVAL_USEC));
        }
        break;
    }
  }
  return 0;
}

// Checks every child once. Used only when the SIGCHLD pipe overflowed and a
// child's exit may have been lost; otherwise SIGCHLD reports exits.
void sweep_children(const TimeVal& now)
{
  std::vector<pid_t> pids;
  pids.reserve(children.size());
  for (const auto& it : children)
    pids.push_back(it.first);

  for (pid_t pid : pids) {
    auto it = children.find(pid);
    if (it != children.end())
      check_child(now, pid, it->second);
  }
}

//-----------------------------------------------------------------------------
void check_child_exit(pid_t pid)
{
  int status = 0;
  pid_t ret;

  if (pid == self_pid)    // Safety check. Never kill itself
    return;

  if (exited_children.find(pid) != exited_children.end())
    return;

  // Look up CmdInfo (if still tracked) so we can capture rusage/wall-time for
  // the stats message, and so the eventual stats message can be sent before
  // erase_child() runs.
  auto   it_ci       = children.find(pid);
  bool   want_stats  = (it_ci != children.end()) && it_ci->second.want_stats;
  rusage ru{};
  bool   have_rusage = false;

  // Read process's exit status
  ret = reap_pid(pid, status, want_stats, ru, have_rusage);
  if (want_stats && have_rusage) {
    it_ci->second.last_rusage = ru;
    it_ci->second.have_rusage = true;
  }

  DEBUG(debug, "* Process %d (ret=%d, status=%d, exited_count=%ld%s%s)",
      pid, ret, status, exited_children.size(),
      ret > 0 && WIFEXITED(status)   ? " [exited]"   : "",
      ret > 0 && WIFSIGNALED(status) ? " [signaled]" : "");

  if (ret < 0 && errno == ECHILD) {
    if (erl_exec_kill(pid, 0, SRCLOC) == 0) // process likely forked and is alive
      status = 0;
    if (status != 0)
      exited_children.insert(std::make_pair(pid <= 0 ? ret : pid, status));
  } else if (pid <= 0 && ret > 0) {
    exited_children.insert(std::make_pair(ret, status == 0 ? 1 : status));
  } else if (ret == pid || WIFEXITED(status) || WIFSIGNALED(status)) {
    if (ret > 0)
      exited_children.insert(std::make_pair(pid, status));
  }
}

//-----------------------------------------------------------------------------
int send_pid_list(int transId, const MapChildrenT& _children)
{
  // Reply: {TransId, [OsPid::integer()]}, in ascending order: the map is
  // unordered, and which_children() has always returned a sorted list.
  std::vector<pid_t> pids;
  pids.reserve(_children.size());
  for (const auto& it : _children)
    pids.push_back(it.first);
  std::sort(pids.begin(), pids.end());

  eis.reset();
  eis.encodeTupleSize(2);
  eis.encode(transId);
  eis.encodeListSize(int(pids.size()));
  for (pid_t pid : pids)
    eis.encode(pid);
  eis.encodeListEnd();
  return eis.write();
}

//-----------------------------------------------------------------------------
int send_error_str(int transId, bool asAtom, const char* fmt, ...)
{
  char str[MAXATOMLEN];
  va_list vargs;
  va_start (vargs, fmt);
  vsnprintf(str, sizeof(str), fmt, vargs);
  va_end   (vargs);

  eis.reset();
  eis.encodeTupleSize(2);
  eis.encode(transId);
  eis.encodeTupleSize(2);
  eis.encode(atom_t("error"));
  (asAtom) ? eis.encode(atom_t(str)) : eis.encode(str);
  return eis.write();
}

//-----------------------------------------------------------------------------
int send_pid(int transId, pid_t pid, bool group_failed)
{
  eis.reset();
  eis.encodeTupleSize(2);
  eis.encode(transId);
  eis.encodeTupleSize(2);
  // pid_group_failed: the child could not join its {group, _}; see issue #218.
  eis.encode(atom_t(group_failed ? "pid_group_failed" : "pid"));
  eis.encode(pid);
  return eis.write();
}

//-----------------------------------------------------------------------------
int send_ok(int transId, long value)
{
  eis.reset();
  eis.encodeTupleSize(2);
  eis.encode(transId);
  if (value < 0)
    eis.encode(atom_t("ok"));
  else {
    eis.encodeTupleSize(2);
    eis.encode(atom_t("ok"));
    eis.encode(value);
  }
  return eis.write();
}

//-----------------------------------------------------------------------------
int send_pid_status_term(const PidStatusT& stat)
{
  eis.reset();
  eis.encodeTupleSize(2);
  eis.encode(0);
  eis.encodeTupleSize(3);
  eis.encode(atom_t("exit_status"));
  eis.encode(stat.first);
  eis.encode(stat.second);
  return eis.write();
}

//-----------------------------------------------------------------------------
// {0, {pid_stats, OsPid, WallMs, HaveRusage, UtimeUs, StimeUs, MaxrssKb}}
// Written to the port immediately before send_pid_status_term for the same pid
// (same check_children reap-loop iteration), so Erlang always receives stats
// before the final exit notification -- ordering guaranteed by port FIFO
// semantics. UtimeUs/StimeUs/MaxrssKb are only meaningful when HaveRusage is
// true (platforms without wait4(), see HAVE_WAIT4, still get WallMs via this
// message but zero/absent rusage fields).
//-----------------------------------------------------------------------------
int send_pid_stats_term(pid_t pid, int64_t wall_ms, bool have_rusage, const struct rusage& ru)
{
  eis.reset();
  eis.encodeTupleSize(2);
  eis.encode(0);
  eis.encodeTupleSize(7);
  eis.encode(atom_t("pid_stats"));
  eis.encode(pid);
  eis.encode((long)wall_ms);
  eis.encode(have_rusage);
  if (have_rusage) {
    int64_t utime_us = (int64_t)ru.ru_utime.tv_sec * 1000000ll + ru.ru_utime.tv_usec;
    int64_t stime_us = (int64_t)ru.ru_stime.tv_sec * 1000000ll + ru.ru_stime.tv_usec;
    eis.encode((long)utime_us);
    eis.encode((long)stime_us);
    eis.encode((long)ru.ru_maxrss);
  } else {
    eis.encode(0L);
    eis.encode(0L);
    eis.encode(0L);
  }
  return eis.write();
}

//-----------------------------------------------------------------------------
// {0, {group_exit, OsPid, GroupPgid, ok | timeout}} Sent once the process group
// of a kill_group command has emptied (ok), or when a member is still alive
// after the SIGKILL grace period (timeout). Erlang forwards it to the owner
// when the command was started with notify_group_exit. See issue #217.
//-----------------------------------------------------------------------------
int send_group_exit_term(pid_t os_pid, pid_t gid, bool timed_out)
{
  DEBUG(debug, "Sending group_exit notification: os_pid=%d, gid=%d, result=%s",
        os_pid, gid, timed_out ? "timeout" : "ok");
  eis.reset();
  eis.encodeTupleSize(2);
  eis.encode(0);
  eis.encodeTupleSize(4);
  eis.encode(atom_t("group_exit"));
  eis.encode(os_pid);
  eis.encode(gid);
  eis.encode(atom_t(timed_out ? "timeout" : "ok"));
  int result = eis.write();
  DEBUG(debug, "  → notification %s", result < 0 ? "FAILED" : "sent");
  return result;
}

//-----------------------------------------------------------------------------
// Child output is sent as a raw frame, not as an encoded term, so that neither
// side copies the data: <<Tag:8, OsPid:32, Data/binary>>, with Tag 1 for stdout
// and 2 for stderr. An encoded term always starts with 131, so the Erlang side
// tells the two apart by the first byte. The header and the data are written
// with one writev(), straight from the read buffer.
//-----------------------------------------------------------------------------
int send_ospid_output(int pid, int stream_id, const char* data, int len)
{
  const size_t body = 1 + 4 + size_t(len);
  if (body > 0xFFFF)  // Cannot happen: len <= MAX_OUTPUT_CHUNK
    return -1;

  const uint32_t upid = uint32_t(pid);
  uint8_t hdr[7] = {
    uint8_t(body >> 8), uint8_t(body),                 // {packet, 2} length
    uint8_t(stream_id == STDOUT_FILENO ? 1 : 2),
    uint8_t(upid >> 24), uint8_t(upid >> 16), uint8_t(upid >> 8), uint8_t(upid)
  };
  struct iovec iov[2] = {
    { hdr, sizeof(hdr) },
    { const_cast<char*>(data), size_t(len) }
  };

  struct iovec* v      = iov;
  int           iovcnt = 2;
  while (iovcnt > 0) {
    ssize_t n = writev(eis.write_handle(), v, iovcnt);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    // Skip what was written, and resume a partly written entry.
    for (; iovcnt > 0 && size_t(n) >= v->iov_len; ++v, --iovcnt)
      n -= ssize_t(v->iov_len);
    if (iovcnt > 0) {
      v->iov_base = static_cast<char*>(v->iov_base) + n;
      v->iov_len -= size_t(n);
    }
  }
  return int(sizeof(hdr) + size_t(len));
}

//-----------------------------------------------------------------------------
bool set_cloexec_flag(int fd, bool value)
{
  int oldflags = fcntl(fd, F_GETFD, 0);
  // If reading the flags failed, return error indication now
  if (oldflags < 0)
  return oldflags;
  // Set just the flag we want to set
  oldflags = value ? (oldflags |  FD_CLOEXEC)
           : (oldflags & ~FD_CLOEXEC);
  // Store modified flag word in the descriptor
  auto res = fcntl(fd, F_SETFD, oldflags) != -1;
  DEBUG(debug && !res, "Failed to %s FD_CLOEXEC on fd=%d", value ? "set":"clear", fd);
  return res;
}

//-----------------------------------------------------------------------------
int open_file(const char* file, FileOpenFlag flag, const char* stream,
        ei::StringBuffer<128>& err, int mode)
{
  int flags = O_RDWR | (flag == READ ? 0 : O_CREAT) | int(flag) | O_CLOEXEC;
  int fd    = open(file, flags, mode);
  if (fd < 0) {
    err.write("Failed to redirect %s to file: %s", stream, strerror(errno));
    return -1;
  }
  DEBUG(debug, "  Redirecting [%s -> {file:%s, fd:%d}%s]",
      stream, file, fd, flag == TRUNCATE ? " (truncate)" :
              flag == APPEND   ? " (append)"   : "");

  return fd;
}

//-----------------------------------------------------------------------------
int open_pipe(int fds[2], const char* stream, ei::StringBuffer<128>& err)
{
#ifdef HAVE_PIPE2
  auto res = pipe2(fds, O_CLOEXEC);
#else
  auto res = pipe(fds);
#endif
  if (res < 0) {
    err.write("Failed to create a pipe for %s: %s", stream, strerror(errno));
    return -1;
  }
  if (fds[1] > max_fds) {
    close_fd_if_open(fds[0]);
    close_fd_if_open(fds[1]);
    err.write("Exceeded number of available file descriptors (fd=%d)", fds[1]);
    return -1;
  }
  DEBUG(debug, "  Redirecting [%s -> pipe:{r=%d,w=%d}]", stream, fds[0], fds[1]);

#ifndef HAVE_PIPE2
  if (!set_cloexec_flag(fds[0], true) || !set_cloexec_flag(fds[1], true)) {
    err.write("Failed to set CLOEXEC on pipe fds for %s: %s", stream, strerror(errno));
    return -1;
  }
#endif
  return 0;
}

//-----------------------------------------------------------------------------
// This exists just to make sure that we don't inadvertently do a kill(-1,
// SIGKILL), which will cause all kinds of bad things to happen.
//-----------------------------------------------------------------------------
int erl_exec_kill(pid_t pid, int signal, const char* srcloc) {
  if (pid == -1 || pid == 0) {
    DEBUG(debug, "kill(%d, %d) attempt prohibited!%s", pid, signal, srcloc);
    return -1;
  }

  int r = kill(pid, signal);

  if (signal > 0)
    DEBUG(debug, "Called kill(pid=%d, sig=%d) -> %d%s", pid, signal, r, srcloc);

  return r;
}

//-----------------------------------------------------------------------------
int set_nonblock_flag(pid_t pid, int fd, bool value)
{
  int oldflags = fcntl(fd, F_GETFL, 0);
  if (oldflags < 0)
    return oldflags;
  if (value != 0)
    oldflags |= O_NONBLOCK;
  else
    oldflags &= ~O_NONBLOCK;

  int ret = fcntl(fd, F_SETFL, oldflags);
  if (debug > 3) {
    oldflags = fcntl(fd, F_GETFL, 0);
    DEBUG(true, "  Set pid %d's fd=%d to non-blocking mode (flags=%x)",
        pid, fd, oldflags);
  }

  return ret;
}

//-----------------------------------------------------------------------------
int CmdOptions::ei_decode(bool getcmd)
{
  // {Cmd::string()|binary()|[string()|binary()], [Option]}
  //      Option = {env, Strings::[string()]} | {cd, Dir::string()|binary()}
  //                                          | {kill, Cmd::string()|binary()}
  int sz;
  std::string op, val;

  m_err.str("");
  m_cmd.clear();
  m_kill_cmd.clear();
  m_env.clear();

  m_nice = std::numeric_limits<int>::max();

  if (getcmd) {
    std::string s;

    if (eis.decodeStringOrBinary(s) == 0) {
      m_cmd.push_front(s);
      m_shell=true;
    } else if ((sz = eis.decodeListSize()) > 0) {
      for (int i=0; i < sz; i++) {
        if (eis.decodeStringOrBinary(s) < 0) {
          m_err << "badarg: invalid command argument #" << i;
          return -1;
        }
        m_cmd.push_back(s);
      }
      eis.decodeListEnd();
      m_shell = false;
    } else {
      int n;
      m_err << "badarg: cmd string, binary, or non-empty list is expected (type="
          << eis.decodeType(n) << ')';
      return -1;
    }
  }

  if ((sz = eis.decodeListSize()) < 0) {
    m_err << "option list expected";
    return -1;
  }

  // Note: The STDIN, STDOUT, STDERR enums must occupy positions 0, 1, 2!!!
  enum OptionT {
    STDIN,      STDOUT,            STDERR,
    PTY,        SUCCESS_EXIT_CODE, CD,     ENV,
    EXECUTABLE, KILL,              KILL_TIMEOUT,
    KILL_GROUP, NICE,              USER,    GROUP,
    DEBUG_OPT,  PTY_ECHO,          WINSZ,   CAPABILITIES,
    CGROUP,     GRAPH_PLAN,        GRAPH_GROUP,
    STDOUT_FILES, STDERR_FILES,
    STDOUT_SIBLING_PIPES, STDERR_SIBLING_PIPES, STDIN_FROM_SIBLING,
    TIMEOUT, STATS, NOTIFY_GROUP_EXIT
  } opt;
  const char* opts[] = {
    "stdin",      "stdout",            "stderr",
    "pty",        "success_exit_code", "cd", "env",
    "executable", "kill",              "kill_timeout",
    "kill_group", "nice",              "user",  "group",
    "debug",      "pty_echo",          "winsz", "capabilities",
    "cgroup",     "graph_plan",        "graph_group",
    "stdout_files", "stderr_files",
    "stdout_sibling_pipes", "stderr_sibling_pipes", "stdin_from_sibling",
    "timeout", "stats", "notify_group_exit"
  };

  bool seen_opt[sizeof(opts) / sizeof(char*)] = {false};

  for(int i=0; i < sz; i++) {
    int arity, type = eis.decodeType(arity);

    if (type == etAtom && (int)(opt = (OptionT)eis.decodeAtomIndex(opts, op)) >= 0)
      arity = 1;
    else if (type != etTuple || ((arity = eis.decodeTupleSize()) != 2 && arity != 3)) {
      m_err << "badarg: option must be {Cmd, Opt} or {Cmd, Opt, Args} or atom "
           "(got tp=" << (char)type << ", arity=" << arity << ')';
      return -1;
    } else if ((int)(opt = (OptionT)eis.decodeAtomIndex(opts, op)) < 0) {
      m_err << "badarg: invalid cmd option tuple";
      return -1;
    }

    if (seen_opt[opt]) {
      m_err << "duplicate " << op << " option specified";
      return -1;
    }
    seen_opt[opt] = true;

    switch (opt) {
      case EXECUTABLE:
        if (eis.decodeStringOrBinary(m_executable) < 0) {
          m_err << op << " - bad option value"; return -1;
        }
        break;

      case CD:
        // {cd, Dir::string()}
        if (eis.decodeStringOrBinary(m_cd) < 0) {
          m_err << op << " - bad option value"; return -1;
        }
        break;

      case DEBUG_OPT:
        if (eis.decodeInt(m_debug) < 0) {
          m_err << op << " - bad option value"; return -1;
        }
        break;

      case KILL:
        // {kill, Cmd::string()}
        if (eis.decodeStringOrBinary(m_kill_cmd) < 0) {
          m_err << op << " - bad option value"; return -1;
        }
        break;

      case GROUP: {
        // {group, integer() | string()}
        type = eis.decodeType(arity);
        if (type == etString || type == etBinary) {
          if (eis.decodeStringOrBinary(val) < 0) {
            m_err << op << " - bad group value"; return -1;
          }
          struct group g;
          char buf[1024];
          struct group* res;
          if (getgrnam_r(val.c_str(), &g, buf, sizeof(buf), &res) < 0) {
            m_err << op << " - invalid group name: " << val;
            return -1;
          }
          m_group = g.gr_gid;
        } else if (eis.decodeInt(m_group) < 0) {
          m_err << op << " - bad group value type (expected int or string)";
          return -1;
        }
        break;
      }
      case CGROUP: {
        int type = eis.decodeType(arity);
        if (type == etString || type == etBinary) {
          if (eis.decodeStringOrBinary(m_cgroup) < 0) {
            m_err << op << " - bad option value";
            return -1;
          }
          break;
        }
        if (type != etMap) {
          m_err << op << " - expected cgroup path or map value";
          return -1;
        }

        int map_arity = 0;
        if (ei_decode_map_header(eis.read_buffer(), eis.read_index(), &map_arity) < 0) {
          m_err << op << " - bad cgroup map value";
          return -1;
        }

        for (int i = 0; i < map_arity; ++i) {
          std::string key;
          int key_type = eis.decodeType(arity);
          if ((key_type == etAtom && eis.decodeAtom(key) < 0) ||
              ((key_type == etString || key_type == etBinary) && eis.decodeStringOrBinary(key) < 0)) {
            m_err << op << " - bad cgroup map key";
            return -1;
          }

          std::string value_s;
          int value_type = eis.decodeType(arity);
          if (value_type == etAtom) {
            std::string value_atom;
            if (eis.decodeAtom(value_atom) < 0) {
              m_err << op << " - bad cgroup map value";
              return -1;
            }
            value_s = value_atom;
          } else if (value_type == etString || value_type == etBinary) {
            if (eis.decodeStringOrBinary(value_s) < 0) {
              m_err << op << " - bad cgroup map value";
              return -1;
            }
          } else if (value_type == etInt || value_type == etSmallInt) {
            long n = 0;
            if (eis.decodeInt(n) < 0) {
              m_err << op << " - bad cgroup numeric value";
              return -1;
            }
            value_s = std::to_string(n);
          } else if (value_type == etMap && key == "limits") {
            std::string limits_key;
            int limit_arity = 0;
            if (ei_decode_map_header(eis.read_buffer(), eis.read_index(), &limit_arity) < 0) {
              m_err << op << " - bad cgroup limits map";
              return -1;
            }
            for (int j = 0; j < limit_arity; ++j) {
              std::string limit_key;
              int limit_key_type = eis.decodeType(arity);
              if ((limit_key_type == etAtom && eis.decodeAtom(limit_key) < 0) ||
                  ((limit_key_type == etString || limit_key_type == etBinary) && eis.decodeStringOrBinary(limit_key) < 0)) {
                m_err << op << " - bad cgroup limits key";
                return -1;
              }
              std::string limit_value;
              int limit_value_type = eis.decodeType(arity);
              if (limit_value_type == etString || limit_value_type == etBinary) {
                if (eis.decodeStringOrBinary(limit_value) < 0) {
                  m_err << op << " - bad cgroup limit value";
                  return -1;
                }
              } else if (limit_value_type == etAtom) {
                std::string val_atom;
                if (eis.decodeAtom(val_atom) < 0) {
                  m_err << op << " - bad cgroup limit value";
                  return -1;
                }
                limit_value = val_atom;
              } else if (limit_value_type == etInt || limit_value_type == etSmallInt) {
                long n = 0;
                if (eis.decodeInt(n) < 0) {
                  m_err << op << " - bad cgroup limit numeric value";
                  return -1;
                }
                limit_value = std::to_string(n);
              } else {
                m_err << op << " - unsupported cgroup limit value type";
                return -1;
              }
              m_cgroup_limits[limit_key] = limit_value;
            }
          } else {
            m_err << op << " - unsupported cgroup value type (key=" << key << ", value_type=" << value_type << ")";
            return -1;
          }

          if (key == "path" || key == "cgroup")
            m_cgroup = value_s;
          else if (key == "create")
            m_cgroup_create = (value_s == "true");
          else if (key == "clear")
            m_cgroup_clear = (value_s == "true");
          else if (key == "controllers") {
            m_err << op << " - unsupported cgroup option 'controllers'; use limits => #{Controller => Value}";
            return -1;
          } else if (key != "limits") {
            m_err << op << " - invalid cgroup option '" << key << "'; use: path, create, clear, limits";
            return -1;
          }
        }

        if (m_cgroup.empty() && (!m_cgroup_limits.empty() || m_cgroup_create || m_cgroup_clear))
          m_cgroup = "/erlexec";
        break;
      }
      case USER:
        // {user, Dir::string()|binary()} | {kill, Cmd::string()|binary()}
        if (eis.decodeStringOrBinary(val) < 0) {
          m_err << op << " - bad option value"; return -1;
        }
        if      (opt == CD)     m_cd        = val;
        else if (opt == KILL)   m_kill_cmd  = val;
        else if (opt == USER) {
          struct passwd *pw = getpwnam(val.c_str());
          if (pw == NULL) {
            m_err << "Invalid user " << val << ": " << ::strerror(errno);
            return -1;
          }
          m_user = pw->pw_uid;
        }
        break;

      case KILL_TIMEOUT:
        // {kill_timeout, Timeout::int()}
        if (eis.decodeInt(m_kill_timeout) < 0) {
          m_err << op << " - invalid value";
          return -1;
        }
        break;

      case KILL_GROUP:
        m_kill_grp = true;
        break;

      case GRAPH_GROUP:
        // Marks this task as part of a graph's process group: on *abnormal* exit only
        // (signaled, or non-zero exit code), kill the rest of the group. See CmdInfo::graph_group.
        m_graph_grp = true;
        break;

      case NICE:
        // {nice, Level::int()}
        if (eis.decodeInt(m_nice) < 0 || m_nice < -20 || m_nice > 20) {
          m_err << "nice option must be an integer between -20 and 20";
          return -1;
        }
        break;

      case ENV: {
        // {env, [clear | NameEqualsValue::string()]}
        // passed in env variables are appended to the existing ones
        // obtained from environ global var
        int opt_env_sz = eis.decodeListSize();
        if (opt_env_sz < 0) {
          m_err << op << " - list expected";
          return -1;
        }

        for (int i=0; i < opt_env_sz; i++) {
          int sz, type = eis.decodeType(sz);
          bool res = false, unset = false;
          std::string s, key;

          if (type == etString || type == etBinary) {
            res = !eis.decodeStringOrBinary(s);
            if (res) {
              size_t pos = s.find_first_of('=');
              if (pos == std::string::npos)
                res = false;
              else
                key = s.substr(0, pos);
            }
          } else if (type == etAtom && !eis.decodeAtom(s)) {
            if (s != "clear") {
              m_err << op << " - invalid env option " << s;
              return -1;
            }
            // Request to clear environment
            m_env_clear = true;
            continue;
          } else if (type == etTuple && sz == 2) {
            eis.decodeTupleSize();
            std::string val;
            if (!eis.decodeStringOrBinary(key) && !key.empty()) {
              bool bval;
              if (!eis.decodeStringOrBinary(val)) {
                res = true;
                s   = val;
              } else if (!eis.decodeBool(bval) && !bval) {
                // {"VAR", false}  - this means to unset the variable
                res   = true;
                unset = true;
              } else {
                res = false;
              }
            }
          }

          if (!res) {
            m_err << op << " - invalid env argument #" << i;
            return -1;
          }
          m_env[key] = unset ? std::nullopt : std::optional<std::string>(s);
        }
        eis.decodeListEnd();
        break;
      }

      case PTY: {
        m_pty = true;
        // pty | {pty, [{echo, 1}, ...]}
        // see https://www.erlang.org/doc/man/ssh_connection.html#type-term_mode
        int opt_env_sz = eis.decodeListSize();
        if (opt_env_sz < 0) {
          // this is ok, we've got just the atom pty
          break;
        }
        for (int i=0; i < opt_env_sz; i++) {
          std::string key;
          int         val;

          if (eis.decodeTupleSize() != 2 || eis.decodeAtom(key) < 0 || key.empty() ||
            !eis.decodeIntOrBool(val))
          {
            m_err << op << " - invalid pty argument or value ";
            if (!key.empty()) m_err << "'" << key << "'";
            else              m_err << "#" << i;
            return -1;
          }

          m_pty_opts[key] = val;
        }
        eis.decodeListEnd();
        break;
      }

      case PTY_ECHO:
        m_pty_echo = true;
        break;

      case WINSZ:
        if (eis.decodeType(arity) != etTuple ||
          eis.decodeTupleSize() != 2       ||
		    eis.decodeInt(m_winsz_rows) < 0  ||
		    eis.decodeInt(m_winsz_cols) < 0)
		{
          m_err << op << " - invalid winsz";
          return -1;
        }
        break;

      #ifdef HAVE_CAP
      case CAPABILITIES: {
        std::string all;
        int caps_list_size = -1;
        if ((eis.decodeAtom(all) > -1) && (all == "all"))
          m_caps_all = true;
        else if ((caps_list_size = eis.decodeListSize()) < 0) {
          m_err << op << " must be a list of atoms or 'all'";
          return -1;
        }

        if (caps_list_size > -1) {
          for (int i=0; i < caps_list_size; i++) {
            std::string s;
            if (eis.decodeAtom(s) < 0) {
              m_err << "badarg: capability#" << i << " name not an atom";
              return -1;
            }
            auto cap = Caps::string_to_value(s);
            if (cap < 0) {
              m_err << "badarg: capability '" << s << "' is invalid";
              return -1;
            }
            m_caps.insert(cap);
          }
          eis.decodeListEnd();
        }
        break;
      }
      #endif

      case SUCCESS_EXIT_CODE:
        if (eis.decodeInt(m_success_exit_code) < 0 ||
          m_success_exit_code < 0 ||
          m_success_exit_code > 255)
        {
          m_err << "success exit code must be an integer between 0 and 255";
          return -1;
        }
        break;

      case STDIN:
      case STDOUT:
      case STDERR: {
        int& fdr = stream_fd(opt);

        if (arity == 1)
          stream_redirect(opt, REDIRECT_ERL);
        else if (arity == 2) {
          int type = 0, sz;
          std::string s, fop;
          type = eis.decodeType(sz);

          if (type == ERL_ATOM_EXT)
            eis.decodeAtom(s);
          else if (type == ERL_STRING_EXT || type == ERL_BINARY_EXT)
            eis.decodeStringOrBinary(s);
          else {
            m_err << op << " - atom or string value in tuple required";
            return -1;
          }

          if (s == "null") {
            stream_null(opt);
            fdr = REDIRECT_NULL;
          } else if (s == "close") {
            stream_redirect(opt, REDIRECT_CLOSE);
          } else if (s == "stderr" && opt == STDOUT) // Redirect STDOUT to STDERR
            stream_redirect(opt, REDIRECT_STDERR);
          else if (s == "stdout" && opt == STDERR)   // Redirect STDERR to STDOUT
            stream_redirect(opt, REDIRECT_STDOUT);
          else if (s.length() > 0) {
            stream_file(opt, s);                   // Redirect to file
          }
        } else if (arity == 3) {
          int n, sz, mode = DEF_MODE;
          bool append = false;
          std::string s, a, fop;
          if (eis.decodeStringOrBinary(s) < 0) {
            m_err << "filename must be a string for option " << op;
            return -1;
          }
          if ((n = eis.decodeListSize()) < 0) {
            m_err << "option " << op << " requires a list of file options" << op;
            return -1;
          }
          for(int i=0; i < n; i++) {
            int tp = eis.decodeType(sz);
            if (eis.decodeAtom(a) >= 0) {
              if (a == "append")
                append = true;
              else {
                m_err << "option " << op << ": unsupported file option '" << a << "'";
                return -1;
              }
            }
            else if (tp != etTuple || eis.decodeTupleSize() != 2 ||
                 eis.decodeAtom(a) < 0 || a != "mode" || eis.decodeInt(mode) < 0) {
              m_err << "option " << op << ": unsupported file option '" << a << "'";
              return -1;

            }
          }
          eis.decodeListEnd();

          stream_file(opt, s, append, mode);
        }

        if (opt == STDIN &&
          !(fdr == REDIRECT_NONE  || fdr == REDIRECT_ERL ||
            fdr == REDIRECT_CLOSE || fdr == REDIRECT_NULL || fdr == REDIRECT_FILE)) {
          m_err << "invalid " << op << " redirection option: '" << op << "'";
          return -1;
        }
        break;
      }

      case GRAPH_PLAN: {
        // TODO: Implement graph plan decoder For now, just acknowledge the
        // option exists (placeholder) Full implementation needed in Phase 2
        // Erlang-side plan carries #{tasks := [...], sinks := #{...},
        // run_options := [...]}, but C++ only needs to decode the "tasks" key:
        //   - sinks: SinkId => delivery_target (self/Pid/{'fun',Fun}) resolution is a pure
        //     Erlang-side concern (exec_graph:deliver_sink/5) and is never decoded here.
        //   - run_options: already consumed on the Erlang side when building spawn options.
        //
        // This is a stub for Phase 2 C++ implementation:
        // - Parse map structure, look up "tasks" key
        // - Decode tasks array (each with id, stdout, stderr redirects)
        // - Store in m_graph_plan

        // For now, skip the map without error to allow compilation
        int map_arity = 0;
        if (ei_decode_map_header(eis.read_buffer(), eis.read_index(), &map_arity) < 0) {
          m_err << op << " - bad graph_plan map";
          return -1;
        }

        // Skip all map entries for now
        for (int i = 0; i < map_arity; ++i) {
          // Skip key
          int key_type = eis.decodeType(arity);
          if (key_type == etAtom) {
            std::string key;
            eis.decodeAtom(key);
          } else {
            std::string key;
            eis.decodeStringOrBinary(key);
          }

          // Skip value (recursively if needed)
          [[maybe_unused]] int val_type = eis.decodeType(arity);
          // This is a simplified skip - full implementation would properly
          // decode.
          // TODO: Implement proper value skipping or full graph plan
          // decoding
        }

        break;
      }

      case STDOUT_FILES:
      case STDERR_FILES: {
        // {stdout_files, [{Path::string(), [Options]} | Path::string(), ...]}
        // Multi-destination file fanout: in addition to the primary {stdout,
        // ...} redirect (if any), fan out every chunk to all of these files too
        // (native, no Erlang round-trip). Per-file Options grammar is identical
        // to the arity-3 {stdout, Path, [Options]} form above: append atom |
        // {mode, Int} tuple.
        int stream_idx = (opt == STDOUT_FILES) ? STDOUT_FILENO : STDERR_FILENO;
        int n = eis.decodeListSize();
        if (n < 0) {
          m_err << op << " requires a list of {Path, [Options]} or Path entries";
          return -1;
        }
        for (int i = 0; i < n; i++) {
          int elem_sz, elem_type = eis.decodeType(elem_sz);
          std::string path;
          bool append = false;
          int mode = DEF_MODE;

          if (elem_type == etTuple) {
            if (eis.decodeTupleSize() != 2 || eis.decodeStringOrBinary(path) < 0) {
              m_err << op << ": each entry must be {Path, [Options]}";
              return -1;
            }
            int opt_n = eis.decodeListSize();
            if (opt_n < 0) {
              m_err << op << ": entry options must be a list";
              return -1;
            }
            for (int j = 0; j < opt_n; j++) {
              int osz;
              eis.decodeType(osz);
              std::string a;
              if (eis.decodeAtom(a) >= 0) {
                if (a == "append")
                  append = true;
                else {
                  m_err << op << ": unsupported file option '" << a << "'";
                  return -1;
                }
              } else if (eis.decodeTupleSize() != 2 ||
                   eis.decodeAtom(a) < 0 || a != "mode" || eis.decodeInt(mode) < 0) {
                m_err << op << ": unsupported file option";
                return -1;
              }
            }
            eis.decodeListEnd();
          } else if (eis.decodeStringOrBinary(path) < 0) {
            m_err << op << ": each entry must be a string/binary path or {Path, [Options]}";
            return -1;
          }

          if (path.empty()) {
            m_err << op << ": path must not be empty";
            return -1;
          }
          add_stream_extra_file(stream_idx, path, append, mode);
        }
        eis.decodeListEnd();
        break;
      }

      case STDOUT_SIBLING_PIPES:
      case STDERR_SIBLING_PIPES: {
        // {stdout_sibling_pipes, [{ConsumerId::atom(), WriteFd::integer()}, ...]}
        // {stderr_sibling_pipes, [{ConsumerId::atom(), WriteFd::integer()}, ...]}
        // Graph-only: write-ends of sibling tasks' stdin pipes, pre-allocated
        // by Erlang (exec_graph:allocate_sibling_pipes/1). These fds get
        // appended to this task's stdout/stderr fanout list at spawn time
        // (start_child), so every chunk this task produces is natively copied
        // to each downstream sibling's stdin -- no Erlang round-trip.
        // ConsumerId is accepted but not retained here (only the fd matters for
        // fanout); it's informational for debug logging only.
        int stream_idx = (opt == STDOUT_SIBLING_PIPES) ? STDOUT_FILENO : STDERR_FILENO;
        int n = eis.decodeListSize();
        if (n < 0) {
          m_err << op << " requires a list of {ConsumerId, WriteFd} tuples";
          return -1;
        }
        for (int i = 0; i < n; i++) {
          if (eis.decodeTupleSize() != 2) {
            m_err << op << ": each entry must be {ConsumerId, WriteFd}";
            return -1;
          }
          std::string consumer_id;
          int sz, elem_type = eis.decodeType(sz);
          if (elem_type == etAtom)
            eis.decodeAtom(consumer_id);
          else
            eis.decodeStringOrBinary(consumer_id);
          long write_fd;
          if (eis.decodeInt(write_fd) < 0 || write_fd < 0) {
            m_err << op << ": WriteFd must be a non-negative integer";
            return -1;
          }
          add_sibling_stdin_write(stream_idx, consumer_id, (int)write_fd);
        }
        eis.decodeListEnd();
        break;
      }

      case STDIN_FROM_SIBLING: {
        // {stdin_from_sibling, ReadFd::integer()}
        // Graph-only: read-end of this task's stdin pipe, pre-allocated by
        // Erlang and already connected to an upstream sibling's stdout fanout
        // list. start_child uses this fd directly for stdin instead of creating
        // a new REDIRECT_ERL pipe.
        long read_fd;
        if (eis.decodeInt(read_fd) < 0 || read_fd < 0) {
          m_err << op << " requires a non-negative integer fd";
          return -1;
        }
        stdin_from_sibling((int)read_fd);
        break;
      }

      case TIMEOUT:
        // {timeout, Ms::int()} -- wall-clock watchdog: kill the process (via
        // the same SIGTERM->SIGKILL escalation used by exec:stop/1) if it's
        // still running Ms milliseconds after spawn. Distinct from
        // kill_timeout, which only governs the escalation window *after* a
        // stop/kill has already been requested.
        if (eis.decodeInt(m_timeout_ms) < 0 || m_timeout_ms < 0) {
          m_err << op << " - invalid value";
          return -1;
        }
        break;

      case STATS:
        // stats -- deliver {stats, OsPid, StatsMap} (rusage + wall-clock
        // duration) to the owner just before the final exit notification. See
        // CmdInfo::want_stats.
        m_want_stats = true;
        break;

      case NOTIFY_GROUP_EXIT:
        // Report the outcome of the process-group cleanup to the owner. See
        // CmdInfo.
        m_notify_grp_exit = true;
        break;

      default:
        m_err << "bad option: " << op; return -1;
    }
  }

  eis.decodeListEnd();

  for (int i=STDOUT_FILENO; i <= STDERR_FILENO; i++)
    if (stream_fd(i) == (i == STDOUT_FILENO ? REDIRECT_STDOUT : REDIRECT_STDERR)) {
      m_err << "self-reference of " << stream_fd_type(i);
      return -1;
    }

  if (stream_fd(STDOUT_FILENO) == REDIRECT_STDERR &&
    stream_fd(STDERR_FILENO) == REDIRECT_STDOUT)
  {
    m_err << "circular reference of stdout and stderr";
    return -1;
  }

  //if (cmd_is_list && m_shell)
  //    m_shell = false;

  DEBUG(debug > 1, "Parsed cmd '%s' options\r\n  (stdin=%s, stdout=%s, stderr=%s)",
      m_cmd.empty() ? "" : m_cmd.front().c_str(),
      stream_fd_type(0).c_str(), stream_fd_type(1).c_str(), stream_fd_type(2).c_str());

  return 0;
}


//-----------------------------------------------------------------------------
#ifdef HAVE_CAP
std::string CmdOptions::caps_to_string() const {
  std::string s = "[";
  for (auto c : m_caps) {
    if (s.length() > 1) s += "|";
    s += Caps::value_to_string(c);
  }
  s += "]";
  return s;
}
#endif

int CmdOptions::init_cenv()
{
  if (m_env.empty()) {
    m_cenv = m_env_clear ? NULL : (const char**)environ;
    return 0;
  }

  // Copy environment of the caller process
  if (!m_env_clear)
    for (char **env_ptr = environ; *env_ptr; env_ptr++) {
      std::string s(*env_ptr);
      auto pos = s.find_first_of('=');
      std::string key(s.substr(0, pos));
      auto it = m_env.find(key);
      if (it == m_env.end())
        m_env[key] = s.substr(pos+1);
    }

  if ((m_cenv = (const char**) calloc(m_env.size() + 1, sizeof(*m_cenv))) == NULL) {
    m_err << "Cannot allocate memory for " << m_env.size()+1 << " environment entries";
    return -1;
  }

  int i = 0;
  for (auto it = m_env.begin(), end = m_env.end(); it != end; ++it) {
    if (!it->second) continue; // unset variable
    // Reformat the environment in the form: KEY=VALUE
    it->second = it->first + "=" + *it->second;
    m_cenv[i++] = it->second->c_str();
  }

  m_cenv[i] = NULL;

  return 0;
}

} // namespace ei
