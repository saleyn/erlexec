// vim:ts=2:sw=2:et
//-----------------------------------------------------------------------------
// Copyright (c) 2006 Christian Taedcke, Serge Aleynikov. All rights reserved.
//-----------------------------------------------------------------------------
/*
Author: Christian Taedcke
Date:   2020-01-06
*/
#pragma once

#ifndef _WIN32
#include <sys/poll.h>
#else
// Windows doesn't have poll.h; provide a minimal stub for compilation
// The actual implementation will need to use select() or WSAPoll() on Windows
#define POLLIN    1
#define POLLOUT   2
#define POLLERR   4
#define POLLHUP   8
#define POLLNVAL 16
struct pollfd {
  int fd;
  short events;
  short revents;
};
#endif
#include <unordered_map>
#include <vector>

#include "ei++.hpp"

// poll(2) set that persists across event-loop passes. watch() adds a descriptor
// or changes its interest; unwatch() removes it. Nothing is rebuilt per pass.
//
// A removed descriptor is swapped with the last entry, so both operations are
// O(1). The caller must unwatch() a descriptor before closing it: poll(2)
// reports POLLNVAL for a closed fd, and that would wake the loop forever.
struct PollHandler {
  PollHandler() {}

  void watch(int fd, int events) {
    short ev = static_cast<short>(
        ((events & WATCH_READ)  ? POLLIN  : 0) |
        ((events & WATCH_WRITE) ? POLLOUT : 0));

    auto it = m_slot.find(fd);
    if (it != m_slot.end()) {
      m_fds[it->second].events = ev;
      return;
    }
    m_slot.emplace(fd, m_fds.size());
    m_fds.push_back(pollfd{fd, ev, 0});
  }

  void unwatch(int fd) {
    auto it = m_slot.find(fd);
    if (it == m_slot.end())
      return;

    size_t idx  = it->second;
    size_t last = m_fds.size() - 1;
    m_slot.erase(it);
    if (idx != last) {
      m_fds[idx] = m_fds[last];
      m_slot[m_fds[idx].fd] = idx;
    }
    m_fds.pop_back();
  }

  bool watching(int fd) const { return m_slot.count(fd) > 0; }
  size_t size() const { return m_fds.size(); }

  int wait_for_event(const ei::TimeVal& timeout) {
    return poll(m_fds.data(), m_fds.size(), timeout.millisec());
  }

  // Descriptors reported by the last wait_for_event().
  void ready_fds(std::vector<int>& out) const {
    out.clear();
    for (const auto& p : m_fds)
      if (p.revents)
        out.push_back(p.fd);
  }

  bool is_readable(int fd) const { return revents(fd) & (POLLIN | POLLHUP | POLLNVAL); }
  bool is_writable(int fd) const { return revents(fd) & POLLOUT; }
  // POLLNVAL is reported as an error too, so the owner of a bad fd handles it
  // (its read fails and it is closed) instead of the loop waking forever.
  bool is_error(int fd)    const { return revents(fd) & (POLLHUP | POLLNVAL); }

private:
  short revents(int fd) const {
    auto it = m_slot.find(fd);
    return it == m_slot.end() ? 0 : m_fds[it->second].revents;
  }

  std::vector<pollfd>             m_fds;
  std::unordered_map<int, size_t> m_slot;   // fd -> index in m_fds
};

using FdHandler = PollHandler;
