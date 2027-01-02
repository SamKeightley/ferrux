//! Deterministic `poll(2)` and `select(2)` helpers (`fs/select.c` fidelity).
//!
//! Built directly on [`ReadinessProvider`] and [`EpollFlags`] with zero heap
//! allocation, `#![no_std]`, and `#![forbid(unsafe_code)]`.

use ferrux_types::{Errno, Fd};

use crate::{EpollFlags, ReadinessProvider};

/// Linux `FD_SETSIZE` (`include/uapi/linux/posix_types.h`).
pub const FD_SETSIZE: usize = 1024;
const FD_SET_WORDS: usize = FD_SETSIZE / 64;

/// Linux UAPI `poll(2)` event / revents bitflags (`include/uapi/asm-generic/poll.h`).
pub const POLLIN: i16 = 0x0001;
pub const POLLPRI: i16 = 0x0002;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;
pub const POLLRDHUP: i16 = 0x2000;

/// Linux ABI `struct pollfd` representation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

impl PollFd {
    #[must_use]
    pub const fn new(fd: i32, events: i16) -> Self {
        Self {
            fd,
            events,
            revents: 0,
        }
    }
}

/// Converts [`EpollFlags`] readiness bits to Linux `POLL*` bits.
#[must_use]
pub const fn epoll_to_poll_bits(flags: EpollFlags) -> i16 {
    let raw = flags.bits();
    let mut out = 0i16;
    if (raw & EpollFlags::EPOLLIN.bits()) != 0 {
        out |= POLLIN;
    }
    if (raw & EpollFlags::EPOLLPRI.bits()) != 0 {
        out |= POLLPRI;
    }
    if (raw & EpollFlags::EPOLLOUT.bits()) != 0 {
        out |= POLLOUT;
    }
    if (raw & EpollFlags::EPOLLERR.bits()) != 0 {
        out |= POLLERR;
    }
    if (raw & EpollFlags::EPOLLHUP.bits()) != 0 {
        out |= POLLHUP;
    }
    if (raw & EpollFlags::EPOLLRDHUP.bits()) != 0 {
        out |= POLLRDHUP;
    }
    out
}

/// Evaluates `fds` against `provider`, populating `revents` in place and
/// returning the number of descriptors with non-zero `revents`.
///
/// Mirrors Linux `do_poll()` rules:
/// - Negative `fd` entries are ignored (`revents = 0`).
/// - Always reports `POLLERR` and `POLLHUP` even when not requested in `events`.
/// - `POLLNVAL` is reported when `is_valid(Fd)` returns `false`.
pub fn do_poll<P, V>(fds: &mut [PollFd], provider: &P, is_valid: V) -> usize
where
    P: ReadinessProvider,
    V: Fn(Fd) -> bool,
{
    let mut ready_count = 0usize;
    for entry in fds {
        entry.revents = 0;
        if entry.fd < 0 {
            continue;
        }
        let Ok(fd_u32) = u32::try_from(entry.fd) else {
            entry.revents = POLLNVAL;
            ready_count = ready_count.saturating_add(1);
            continue;
        };
        let fd = Fd(fd_u32);
        if !is_valid(fd) {
            entry.revents = POLLNVAL;
            ready_count = ready_count.saturating_add(1);
            continue;
        }
        let bits = epoll_to_poll_bits(provider.poll_fd_readiness(fd));
        let always = POLLERR | POLLHUP;
        let masked = bits & (entry.events | always);
        if masked != 0 {
            entry.revents = masked;
            ready_count = ready_count.saturating_add(1);
        }
    }
    ready_count
}

/// Fixed-capacity POSIX `fd_set` supporting descriptors `0..FD_SETSIZE`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FdSet {
    words: [u64; FD_SET_WORDS],
}

impl Default for FdSet {
    fn default() -> Self {
        Self::new()
    }
}

impl FdSet {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            words: [0u64; FD_SET_WORDS],
        }
    }

    pub const fn zero(&mut self) {
        self.words = [0u64; FD_SET_WORDS];
    }

    /// Sets `fd` in the bitset (`EINVAL` if `fd >= FD_SETSIZE`).
    pub fn set(&mut self, fd: Fd) -> Result<(), Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Einval)?;
        if idx >= FD_SETSIZE {
            return Err(Errno::Einval);
        }
        let word_idx = idx / 64;
        let bit_idx = idx % 64;
        if let Some(word) = self.words.get_mut(word_idx) {
            *word |= 1u64 << bit_idx;
        }
        Ok(())
    }

    /// Clears `fd` from the bitset (`EINVAL` if `fd >= FD_SETSIZE`).
    pub fn clear(&mut self, fd: Fd) -> Result<(), Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Einval)?;
        if idx >= FD_SETSIZE {
            return Err(Errno::Einval);
        }
        let word_idx = idx / 64;
        let bit_idx = idx % 64;
        if let Some(word) = self.words.get_mut(word_idx) {
            *word &= !(1u64 << bit_idx);
        }
        Ok(())
    }

    /// Returns `true` if `fd` is present in the bitset.
    #[must_use]
    pub fn is_set(&self, fd: Fd) -> bool {
        let Ok(idx) = usize::try_from(fd.0) else {
            return false;
        };
        if idx >= FD_SETSIZE {
            return false;
        }
        let word_idx = idx / 64;
        let bit_idx = idx % 64;
        self.words
            .get(word_idx)
            .is_some_and(|word| (*word & (1u64 << bit_idx)) != 0)
    }
}

/// Evaluates `nfds` descriptors (`0..nfds`) across optional `readfds`, `writefds`,
/// and `exceptfds`, clearing non-ready bits in place and returning the total
/// number of ready bits set across all three output sets (`select(2)` semantics).
///
/// Mirrors Linux `do_select()`:
/// - `readfds` becomes ready on `EPOLLIN | EPOLLHUP | EPOLLERR`.
/// - `writefds` becomes ready on `EPOLLOUT | EPOLLERR`.
/// - `exceptfds` becomes ready on `EPOLLPRI`.
pub fn do_select<P, V>(
    nfds: usize,
    readfds: Option<&mut FdSet>,
    writefds: Option<&mut FdSet>,
    exceptfds: Option<&mut FdSet>,
    provider: &P,
    is_valid: V,
) -> Result<usize, Errno>
where
    P: ReadinessProvider,
    V: Fn(Fd) -> bool,
{
    if nfds > FD_SETSIZE {
        return Err(Errno::Einval);
    }

    let mut out_r = FdSet::new();
    let mut out_w = FdSet::new();
    let mut out_e = FdSet::new();
    let mut total_ready = 0usize;

    for idx in 0..nfds {
        let fd_u32 = u32::try_from(idx).map_err(|_| Errno::Einval)?;
        let fd = Fd(fd_u32);
        let want_r = readfds.as_ref().is_some_and(|s| s.is_set(fd));
        let want_w = writefds.as_ref().is_some_and(|s| s.is_set(fd));
        let want_e = exceptfds.as_ref().is_some_and(|s| s.is_set(fd));
        if !(want_r || want_w || want_e) {
            continue;
        }
        if !is_valid(fd) {
            return Err(Errno::Ebadf);
        }
        let flags = provider.poll_fd_readiness(fd);
        let raw = flags.bits();
        if want_r
            && (raw
                & (EpollFlags::EPOLLIN.bits()
                    | EpollFlags::EPOLLHUP.bits()
                    | EpollFlags::EPOLLERR.bits()))
                != 0
        {
            out_r.set(fd)?;
            total_ready = total_ready.saturating_add(1);
        }
        if want_w && (raw & (EpollFlags::EPOLLOUT.bits() | EpollFlags::EPOLLERR.bits())) != 0 {
            out_w.set(fd)?;
            total_ready = total_ready.saturating_add(1);
        }
        if want_e && (raw & EpollFlags::EPOLLPRI.bits()) != 0 {
            out_e.set(fd)?;
            total_ready = total_ready.saturating_add(1);
        }
    }

    if let Some(r) = readfds {
        *r = out_r;
    }
    if let Some(w) = writefds {
        *w = out_w;
    }
    if let Some(e) = exceptfds {
        *e = out_e;
    }
    Ok(total_ready)
}
