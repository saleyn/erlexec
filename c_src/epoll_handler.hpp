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

// epoll set that persists across event-loop passes. watch() registers a
// descriptor, or changes its interest, with epoll_ctl(2). It is called only when
// the interest actually changes, so a pass makes no system calls per descriptor.
// unwatch() deregisters it. The caller must unwatch() a descriptor before
// closing it, since a closed fd would otherwise stay in the bookkeeping.
struct EpollHandler {
  EpollHandler()
    : m_epfd{epoll_create1(EPOLL_CLOEXEC)}
    , m_create_errno{m_epfd < 0 ? errno : 0}
  {}

  ~EpollHandler() {
    if (m_epfd >= 0)
      ::close(m_epfd);
  }

  EpollHandler(const EpollHandler&) = delete;
  EpollHandler& operator=(const EpollHandler&) = delete;

  void watch(int fd, int events) {
    uint32_t ev = ((events & WATCH_READ)  ? EPOLLIN  : 0) |
                  ((events & WATCH_WRITE) ? EPOLLOUT : 0);

    auto it = m_interests.find(fd);
    if (it != m_interests.end() && it->second.events == ev)
      return;

    if (it == m_interests.end())
      it = m_interests.emplace(fd, Interest{}).first;
    Interest& in = it->second;

    if (m_epfd < 0) {
      errno = m_create_errno;
      in.forced = EPOLLHUP;
      in.events = ev;
      return;
    }

    epoll_event e{};
    e.events  = ev;
    e.data.fd = fd;
    int rc = epoll_ctl(m_epfd, in.registered ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, fd, &e);

    in.events       = ev;
    in.registered   = rc == 0;
    in.forced       = 0;
    in.always_ready = false;
    if (rc < 0) {
      if (errno == EPERM) {
        // epoll does not accept regular files. poll(2) reports them as always ready.
        in.always_ready = true;
      } else {
        // Unusable fd. Report it as an error, the way poll(2) reports POLLNVAL.
        in.forced = EPOLLHUP;
      }
    }
  }

  void unwatch(int fd) {
    auto it = m_interests.find(fd);
    if (it == m_interests.end())
      return;
    // Errors are ignored: the fd may already be closed, and then the kernel has
    // dropped the registration.
    if (it->second.registered && m_epfd >= 0)
      epoll_ctl(m_epfd, EPOLL_CTL_DEL, fd, nullptr);
    m_interests.erase(it);
  }

  bool   watching(int fd) const { return m_interests.count(fd) > 0; }
  size_t size()           const { return m_interests.size();        }

  int wait_for_event(const ei::TimeVal& timeout) {
    if (m_epfd < 0) {
      errno = m_create_errno;
      return -1;
    }

    ++m_epoch;
    m_ready.clear();

    int timeout_ms = (int) timeout.millisec();

    // Like poll(2) on a regular file, an fd that is always ready must not make
    // us sleep. The same holds for an fd that could not be watched.
    for (auto& kv : m_interests) {
      if (kv.second.always_ready || kv.second.forced) {
        timeout_ms = 0;
        kv.second.epoch   = m_epoch;
        kv.second.revents = kv.second.always_ready
            ? kv.second.events : kv.second.forced;
        m_ready.push_back(kv.first);
      }
    }

    if (m_events.size() < m_interests.size() + 1)
      m_events.resize(m_interests.size() + 1);

    int n = epoll_wait(m_epfd, m_events.data(), (int) m_events.size(), timeout_ms);
    if (n < 0)
      return -1;   // errno is set by epoll_wait; EINTR is retried by the caller

    for (int i = 0; i < n; ++i) {
      auto it = m_interests.find(m_events[i].data.fd);
      if (it == m_interests.end())
        continue;
      Interest& in = it->second;
      if (in.epoch != m_epoch) {
        in.epoch   = m_epoch;
        in.revents = 0;
        m_ready.push_back(m_events[i].data.fd);
      }
      in.revents |= m_events[i].events;
    }
    return int(m_ready.size());
  }

  // Descriptors reported by the last wait_for_event().
  void ready_fds(std::vector<int>& out) const {
    out = m_ready;
  }

  bool is_readable(int fd) const { return revents(fd) & (EPOLLIN | EPOLLHUP); }
  bool is_writable(int fd) const { return revents(fd) & EPOLLOUT; }
  bool is_error(int fd)    const { return revents(fd) & EPOLLHUP; }

private:
  // Per-fd state. `revents` is valid only when `epoch` matches the last wait, so
  // a pass does not have to clear every entry.
  struct Interest {
    uint32_t events       = 0;      // requested EPOLL* events
    uint32_t revents      = 0;      // events reported by the wait with `epoch`
    uint64_t epoch        = 0;
    uint32_t forced       = 0;      // reported without the kernel (fd could not be watched)
    bool     registered   = false;  // epoll_ctl(2) currently knows this fd
    bool     always_ready = false;  // epoll cannot watch this fd (EPERM)
  };

  uint32_t revents(int fd) const {
    auto it = m_interests.find(fd);
    if (it == m_interests.end() || it->second.epoch != m_epoch)
      return 0;
    return it->second.revents;
  }

  int                                       m_epfd;
  int                                       m_create_errno;
  uint64_t                                  m_epoch = 0;
  std::unordered_map<int, Interest>         m_interests;
  std::vector<int>                          m_ready;
  std::vector<epoll_event>                  m_events;
};

using FdHandler = EpollHandler;
