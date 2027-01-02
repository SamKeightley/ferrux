// SPDX-License-Identifier: GPL-2.0-only
//! Unified poll/epoll readiness traits shared by producers and multiplexers.

use ferrux_types::{Fd, PollFlags};

/// Implemented by any pollable kernel object (pipe, socket, eventfd, signalfd, timerfd, tty).
pub trait ReadinessSource {
    fn poll_readiness(&self) -> PollFlags;
}

/// Implemented by kernel/process FD tables to supply readiness to `epoll`/`poll`/`select`.
pub trait ReadinessProvider {
    fn poll_fd_readiness(&self, fd: Fd) -> PollFlags;
}
