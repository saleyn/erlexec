// vim:ts=2:sw=2:et
//-----------------------------------------------------------------------------
// Copyright (c) 2006 Christian Taedcke, Serge Aleynikov. All rights reserved.
//-----------------------------------------------------------------------------
/*
Author: Christian Taedcke
Date:   2020-01-06
*/
#pragma once

#include <set>
#include <vector>

#include "ei++.hpp"

// select(2) sets that persist across event-loop passes. The master sets are
// updated by watch() and unwatch(). Each wait copies them, since select(2)
// overwrites its arguments with the ready descriptors.
struct SelectHandler {
  SelectHandler() : m_maxfd{0} {
    FD_ZERO(&m_readfds);
    FD_ZERO(&m_writefds);
    FD_ZERO(&m_errfds);
    FD_ZERO(&m_ready_readfds);
    FD_ZERO(&m_ready_writefds);
    FD_ZERO(&m_ready_errfds);
  }

  void watch(int fd, int events) {
    set_bit(&m_readfds,  fd, (events & WATCH_READ)  != 0);
    set_bit(&m_writefds, fd, (events & WATCH_WRITE) != 0);
    set_bit(&m_errfds,   fd, (events & WATCH_ERROR) != 0);
    m_fds.insert(fd);
    if (fd > m_maxfd)
      m_maxfd = fd;
  }

  void unwatch(int fd) {
    FD_CLR(fd, &m_readfds);
    FD_CLR(fd, &m_writefds);
    FD_CLR(fd, &m_errfds);
    m_fds.erase(fd);
  }

  bool watching(int fd) const { return m_fds.count(fd) > 0; }
  size_t size() const { return m_fds.size(); }

  int wait_for_event(const ei::TimeVal& timeout) {
    m_ready_readfds  = m_readfds;
    m_ready_writefds = m_writefds;
    m_ready_errfds   = m_errfds;
    ei::TimeVal tv(timeout);
    return select(m_maxfd + 1, &m_ready_readfds, &m_ready_writefds,
                  &m_ready_errfds, &tv.timeval());
  }

  // Descriptors reported by the last wait_for_event().
  void ready_fds(std::vector<int>& out) const {
    out.clear();
    for (int fd : m_fds)
      if (is_readable(fd) || is_writable(fd) || is_error(fd))
        out.push_back(fd);
  }

  bool is_readable(int fd) const { return fd >= 0 && FD_ISSET(fd, &m_ready_readfds); }
  bool is_writable(int fd) const { return fd >= 0 && FD_ISSET(fd, &m_ready_writefds); }
  bool is_error(int fd)    const { return fd >= 0 && FD_ISSET(fd, &m_ready_errfds); }

private:
  static void set_bit(fd_set* set, int fd, bool on) {
    if (on)
      FD_SET(fd, set);
    else
      FD_CLR(fd, set);
  }

  fd_set m_readfds, m_writefds, m_errfds;
  fd_set m_ready_readfds, m_ready_writefds, m_ready_errfds;
  int    m_maxfd;
  std::set<int> m_fds;
};

using FdHandler = SelectHandler;
