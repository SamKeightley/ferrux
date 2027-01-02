//! Unified readiness-notification helpers and traits for `epoll`-watchable
//! kernel objects (pipes, sockets, `eventfd`, and TTYs).
//!
//! All types and helpers are `no_std`, zero-allocation, and deterministic so
//! subsystems can report Linux-compatible [`EpollFlags`] readiness without
//! coupling directly to `ferrux-epoll` internals.

use crate::{EpollEvent, EpollFlags, EpollId};
use ferrux_types::{Fd, PollFlags};

/// Kernel object class reporting readiness through `epoll`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum ReadinessSourceKind {
    /// Anonymous or named pipe (`fs/pipe.c`).
    Pipe,
    /// Network or Unix domain socket (`net/`).
    Socket,
    /// Event counter descriptor (`fs/eventfd.c`).
    EventFd,
    /// Terminal / PTY line discipline (`drivers/tty/`).
    Tty,
    /// Generic or caller-defined readiness source.
    Unknown,
}

/// Snapshot of a descriptor's current readiness bits and source classification.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ReadinessSnapshot {
    pub kind: ReadinessSourceKind,
    pub flags: EpollFlags,
}

impl ReadinessSnapshot {
    /// Constructs a snapshot, stripping any modifier bits (`EPOLLET`, `EPOLLONESHOT`).
    #[must_use]
    pub const fn new(kind: ReadinessSourceKind, flags: EpollFlags) -> Self {
        Self {
            kind,
            flags: flags.readiness_bits(),
        }
    }

    /// Constructs an empty (not-ready) snapshot for `kind`.
    #[must_use]
    pub const fn empty(kind: ReadinessSourceKind) -> Self {
        Self {
            kind,
            flags: EpollFlags::empty(),
        }
    }

    /// Builds a readiness snapshot for a pipe endpoint.
    #[must_use]
    pub const fn pipe(readable: bool, writable: bool, peer_closed: bool, has_error: bool) -> Self {
        Self::new(
            ReadinessSourceKind::Pipe,
            pipe_readiness(readable, writable, peer_closed, has_error),
        )
    }

    /// Builds a readiness snapshot specifically for a pipe write-end, emitting `EPOLLERR`
    /// when all readers are closed (broken pipe).
    #[must_use]
    pub const fn pipe_write_end(has_space: bool, readers_closed: bool, has_error: bool) -> Self {
        Self::new(
            ReadinessSourceKind::Pipe,
            pipe_write_end_readiness(has_space, readers_closed, has_error),
        )
    }

    /// Builds a readiness snapshot for a socket descriptor.
    #[must_use]
    pub const fn socket(
        readable: bool,
        writable: bool,
        peer_shutdown: bool,
        urgent: bool,
        hangup: bool,
        has_error: bool,
    ) -> Self {
        Self::new(
            ReadinessSourceKind::Socket,
            socket_readiness(readable, writable, peer_shutdown, urgent, hangup, has_error),
        )
    }

    /// Builds a readiness snapshot for an `eventfd` counter.
    #[must_use]
    pub const fn eventfd(counter_nonzero: bool, below_max: bool, has_error: bool) -> Self {
        Self::new(
            ReadinessSourceKind::EventFd,
            eventfd_readiness(counter_nonzero, below_max, has_error),
        )
    }

    /// Builds a readiness snapshot for a TTY / PTY endpoint.
    #[must_use]
    pub const fn tty(
        input_available: bool,
        output_space: bool,
        hangup: bool,
        has_error: bool,
    ) -> Self {
        Self::new(
            ReadinessSourceKind::Tty,
            tty_readiness(input_available, output_space, hangup, has_error),
        )
    }
}

/// Computes canonical `epoll` readiness bits for a pipe endpoint.
///
/// Matches Linux `fs/pipe.c` (`pipe_poll`): a broken pipe write-end (`writable && !readable`
/// with `peer_closed`) emits `EPOLLERR`, while a read-end whose writers closed emits `EPOLLHUP`.
#[must_use]
pub const fn pipe_readiness(
    readable: bool,
    writable: bool,
    peer_closed: bool,
    has_error: bool,
) -> EpollFlags {
    let mut bits = 0u32;
    if readable {
        bits |= EpollFlags::EPOLLIN.bits();
    }
    if writable {
        bits |= EpollFlags::EPOLLOUT.bits();
    }
    if peer_closed {
        if writable && !readable {
            bits |= EpollFlags::EPOLLERR.bits();
        } else {
            bits |= EpollFlags::EPOLLHUP.bits();
        }
    }
    if has_error {
        bits |= EpollFlags::EPOLLERR.bits();
    }
    EpollFlags::from_bits_truncate(bits)
}

/// Computes canonical `epoll` readiness bits specifically for a pipe write-end (`fs/pipe.c`).
///
/// Always emits `EPOLLERR` when all readers are closed (`readers_closed`), even when the pipe
/// buffer is full (`!has_space`).
#[must_use]
pub const fn pipe_write_end_readiness(
    has_space: bool,
    readers_closed: bool,
    has_error: bool,
) -> EpollFlags {
    let mut bits = 0u32;
    if has_space {
        bits |= EpollFlags::EPOLLOUT.bits();
    }
    if readers_closed || has_error {
        bits |= EpollFlags::EPOLLERR.bits();
    }
    EpollFlags::from_bits_truncate(bits)
}

/// Computes canonical `epoll` readiness bits for a socket.
#[must_use]
pub const fn socket_readiness(
    readable: bool,
    writable: bool,
    peer_shutdown: bool,
    urgent: bool,
    hangup: bool,
    has_error: bool,
) -> EpollFlags {
    let mut bits = 0u32;
    if readable {
        bits |= EpollFlags::EPOLLIN.bits();
    }
    if urgent {
        bits |= EpollFlags::EPOLLPRI.bits();
    }
    if writable {
        bits |= EpollFlags::EPOLLOUT.bits();
    }
    if peer_shutdown {
        bits |= EpollFlags::EPOLLRDHUP.bits();
    }
    if hangup {
        bits |= EpollFlags::EPOLLHUP.bits();
    }
    if has_error {
        bits |= EpollFlags::EPOLLERR.bits();
    }
    EpollFlags::from_bits_truncate(bits)
}

/// Computes canonical `epoll` readiness bits for an `eventfd`.
///
/// Matches Linux `eventfd_poll`: readable when the counter is non-zero,
/// writable when the counter is below `u64::MAX - 1` (`below_max`).
#[must_use]
pub const fn eventfd_readiness(
    counter_nonzero: bool,
    below_max: bool,
    has_error: bool,
) -> EpollFlags {
    let mut bits = 0u32;
    if counter_nonzero {
        bits |= EpollFlags::EPOLLIN.bits();
    }
    if below_max {
        bits |= EpollFlags::EPOLLOUT.bits();
    }
    if has_error {
        bits |= EpollFlags::EPOLLERR.bits();
    }
    EpollFlags::from_bits_truncate(bits)
}

/// Computes canonical `epoll` readiness bits for a TTY or PTY endpoint.
#[must_use]
pub const fn tty_readiness(
    input_available: bool,
    output_space: bool,
    hangup: bool,
    has_error: bool,
) -> EpollFlags {
    let mut bits = 0u32;
    if input_available {
        bits |= EpollFlags::EPOLLIN.bits();
    }
    if output_space {
        bits |= EpollFlags::EPOLLOUT.bits();
    }
    if hangup {
        bits |= EpollFlags::EPOLLHUP.bits();
    }
    if has_error {
        bits |= EpollFlags::EPOLLERR.bits();
    }
    EpollFlags::from_bits_truncate(bits)
}

/// Trait implemented by kernel objects (pipes, sockets, `eventfd`, TTYs) that
/// expose `epoll` readiness.
pub trait ReadinessSource {
    /// Returns the object class for diagnostics and dispatch.
    fn readiness_kind(&self) -> ReadinessSourceKind;

    /// Returns the object's current readiness bits (modifiers are stripped by callers).
    fn readiness_flags(&self) -> EpollFlags;

    /// Returns a classified [`ReadinessSnapshot`] for this object.
    fn readiness_snapshot(&self) -> ReadinessSnapshot {
        ReadinessSnapshot::new(self.readiness_kind(), self.readiness_flags())
    }
}

/// Trait implemented by a kernel FD table or subsystem router that can query
/// readiness for an arbitrary [`Fd`].
pub trait ReadinessProvider {
    /// Queries current readiness bits for `fd`.
    ///
    /// Implementors should return [`EpollFlags::empty`] for unknown or
    /// non-pollable descriptors (or [`EpollFlags::EPOLLHUP`] / [`EpollFlags::EPOLLERR`]
    /// if the descriptor has hung up or faulted).
    fn poll_fd_readiness(&self, fd: Fd) -> EpollFlags;
}

impl ferrux_traits::ReadinessSource for ReadinessSnapshot {
    fn poll_readiness(&self) -> PollFlags {
        self.flags.to_poll_flags()
    }
}

/// Zero-cost adapter exposing any local [`ReadinessSource`] or [`ReadinessProvider`]
/// through the shared [`ferrux_traits`] readiness contracts.
#[derive(Debug, Copy, Clone)]
pub struct ReadinessBridge<'a, T: ?Sized>(pub &'a T);

impl<T: ReadinessSource + ?Sized> ferrux_traits::ReadinessSource for ReadinessBridge<'_, T> {
    fn poll_readiness(&self) -> PollFlags {
        self.0.readiness_flags().to_poll_flags()
    }
}

impl<T: ReadinessProvider + ?Sized> ferrux_traits::ReadinessProvider for ReadinessBridge<'_, T> {
    fn poll_fd_readiness(&self, fd: Fd) -> PollFlags {
        self.0.poll_fd_readiness(fd).to_poll_flags()
    }
}

/// Zero-cost adapter exposing any [`ferrux_traits::ReadinessProvider`] to local
/// `ferrux-epoll` helpers (`poll_with_provider`, `do_poll`, `do_select`).
#[derive(Debug, Copy, Clone)]
pub struct TraitProviderAdapter<'a, T: ?Sized>(pub &'a T);

impl<T: ferrux_traits::ReadinessProvider + ?Sized> ReadinessProvider
    for TraitProviderAdapter<'_, T>
{
    fn poll_fd_readiness(&self, fd: Fd) -> EpollFlags {
        EpollFlags::from_poll_flags(self.0.poll_fd_readiness(fd))
    }
}

/// Dispatched notification emitted when a readiness push matches an epoll watch.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct EpollNotification {
    pub epoll_id: EpollId,
    pub event: EpollEvent,
}

impl EpollNotification {
    /// Creates a new [`EpollNotification`].
    #[must_use]
    pub const fn new(epoll_id: EpollId, event: EpollEvent) -> Self {
        Self { epoll_id, event }
    }
}
