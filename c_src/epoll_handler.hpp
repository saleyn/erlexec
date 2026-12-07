// vim:ts=2:sw=2:et
//-----------------------------------------------------------------------------
// epoll(7)-based FdHandler for Linux. Same interface as poll_handler.hpp.
//-----------------------------------------------------------------------------
// Copyright (c) 2006-2026 Serge Aleynikov. All rights reserved.
//-----------------------------------------------------------------------------
#pragma once

#ifndef __linux__
#error "epoll_handler.hpp requires Linux; use poll_handler.hpp or select_handler.hpp"
#endif

#include <assert.h>
#include <sys/epoll.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "ei++.hpp"

// Drop-in replacement for PollHandler. Callers identify a descriptor by its position in
// the list built by append_*_fd(), exactly as with poll(2).
//
// The main loop rebuilds its fd list on every iteration (clear() + append_*_fd()).
// Each iteration:
//   * every listed fd gets EPOLL_CTL_MOD (ADD if the kernel doesn't know it yet);
//   * every fd that was NOT listed in this iteration is removed with EPOLL_CTL_DEL.
//
// Re-issuing MOD on every iteration is deliberate. When a fd is closed, the kernel silently
// drops its epoll registration, and the same fd number can be reused by a new pipe before the
// next iteration. A cached registration would then leave that new pipe unmonitored.
struct EpollHandler {
  EpollHandler()
    : m_epfd{epoll_create1(EPOLL_CLOEXEC)}
    , m_create_errno{m_epfd < 0 ? errno : 0}
    , m_command_index{-1}
    , m_sigchild_index{-1}
  {}

  ~EpollHandler() {
    if (m_epfd >= 0)
        ::close(m_epfd);
  }

  EpollHandler(const EpollHandler&) = delete;
  EpollHandler& operator=(const EpollHandler&) = delete;

  void append_read_fd(int fd, FdType type = FdType::CHILD_PROC, bool /*error*/ = false) {
    append(fd, EPOLLIN, type);
  }

  void append_write_fd(int fd) {
    append(fd, EPOLLOUT, FdType::CHILD_PROC);
  }

  void clear() {
    m_entries.clear();
    m_command_index  = -1;
    m_sigchild_index = -1;
    ++m_generation;
  }

  size_t size() { return m_entries.size(); }

  int wait_for_event(const ei::TimeVal& timeout) {
    if (m_epfd < 0) {
      errno = m_create_errno;
      return -1;
    }

    int timeout_ms = (int) timeout.millisec();
    bool immediate = false;

    for (auto it = m_interests.begin(); it != m_interests.end(); ) {
      if (it->second.gen != m_generation) {
        // No longer listed: stop watching it. Errors are ignored because the fd may
        // already be closed, in which case the kernel has dropped the registration.
        epoll_ctl(m_epfd, EPOLL_CTL_DEL, it->first, nullptr);
        it = m_interests.erase(it);
        continue;
      }
      Interest& in = it->second;
      in.revents = 0;
      sync(it->first, in);
      if (in.always_ready || in.forced)
          immediate = true;
      ++it;
    }

    // Like poll(2) on a regular file, an fd that is always ready must not make us sleep.
    if (immediate)
      timeout_ms = 0;

    std::vector<epoll_event> out(m_interests.empty() ? 1 : m_interests.size());
    int n = epoll_wait(m_epfd, out.data(), (int) out.size(), timeout_ms);
    if (n < 0)
      return -1;   // errno is set by epoll_wait; EINTR is retried by the caller

    for (int i = 0; i < n; ++i) {
      auto it = m_interests.find(out[i].data.fd);
      if (it != m_interests.end())
          it->second.revents |= out[i].events;
    }

    int ready = 0;
    for (auto& kv : m_interests) {
      kv.second.revents |= kv.second.forced;
      if (kv.second.revents)
        ++ready;
    }
    return ready;
  }

  bool is_readable(FdType type, int index = -1) {
    switch (type) {
      case FdType::CHILD_PROC: return is_readable(index);
      case FdType::COMMAND:    return is_readable(m_command_index);
      case FdType::SIGCHILD:   return is_readable(m_sigchild_index);
      default:                 return false;
    }
  }

  bool is_error(FdType type, int index = -1) {
    switch (type) {
      case FdType::CHILD_PROC: return is_error(index);
      case FdType::COMMAND:    return is_error(m_command_index);
      case FdType::SIGCHILD:   return is_error(m_sigchild_index);
      default:                 return false;
    }
  }

  bool is_readable(int index) {
    assert(index < int(m_entries.size()));
    return index >= 0 && (revents_of(index) & (EPOLLIN | EPOLLHUP));
  }
  bool is_writable(int index) {
    assert(index < int(m_entries.size()));
    return index >= 0 && (revents_of(index) & EPOLLOUT);
  }
  bool is_error(int index) {
    assert(index < int(m_entries.size()));
    return index >= 0 && (revents_of(index) & EPOLLHUP);
  }

private:
  // Per-fd state for the current iteration. A fd listed more than once in one iteration
  // has its event masks merged.
  struct Interest {
    uint64_t gen          = 0;      // iteration in which the fd was last listed
    uint32_t events       = 0;      // requested EPOLL* events
    uint32_t revents      = 0;      // events reported by the last wait
    uint32_t forced       = 0;      // reported without the kernel (fd could not be watched)
    bool     always_ready = false;  // epoll cannot watch this fd (EPERM): ready, like poll(2)
  };

  using InterestsMap = std::unordered_map<int, Interest>;

  int              m_epfd;
  int              m_create_errno;
  std::vector<int> m_entries;         // fd for each position in the current list
  InterestsMap     m_interests;       // fd -> state, kept across iterations
  uint64_t         m_generation = 1;
  ssize_t          m_command_index;
  ssize_t          m_sigchild_index;

  void append(int fd, uint32_t events, FdType type) {
    Interest& in = m_interests[fd];
    if (in.gen != m_generation)
      in = Interest{.gen = m_generation};
    in.events |= events;

    m_entries.push_back(fd);
    switch (type) {
      case FdType::COMMAND:
        m_command_index = m_entries.size() - 1;
        break;
      case FdType::SIGCHILD:
        m_sigchild_index = m_entries.size() - 1;
        break;
      case FdType::CHILD_PROC:
        break;
    }
  }

  // Make the kernel's interest set for fd match `in`.
  void sync(int fd, Interest& in) {
    in.forced       = 0;
    in.always_ready = false;

    epoll_event ev{};
    ev.events  = in.events;
    ev.data.fd = fd;

    int rc = epoll_ctl(m_epfd, EPOLL_CTL_MOD, fd, &ev);
    if (rc < 0 && errno == ENOENT)
      rc = epoll_ctl(m_epfd, EPOLL_CTL_ADD, fd, &ev);

    if (rc == 0)
      return;

    if (errno == EPERM) {
      // epoll does not accept regular files. poll(2) reports them as always ready.
      in.always_ready = true;
      in.revents     |= in.events;
    } else {
      // Unusable fd. Report it as an error, the way poll(2) reports POLLNVAL.
      in.forced = EPOLLHUP;
    }
  }

  uint32_t revents_of(int index) const {
    auto it = m_interests.find(m_entries[index]);
    return it == m_interests.end() ? 0 : it->second.revents;
  }
};

using FdHandler = EpollHandler;
