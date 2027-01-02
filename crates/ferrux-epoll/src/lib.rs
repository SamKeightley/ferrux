#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
use ferrux_types::{Arena, DeterministicHasher, Errno, Fd, GenId, PollFlags};

pub mod readiness;
pub mod select;
pub use select::*;

pub use readiness::{
    EpollNotification, ReadinessBridge, ReadinessProvider, ReadinessSnapshot, ReadinessSource,
    ReadinessSourceKind, TraitProviderAdapter, eventfd_readiness, pipe_readiness,
    pipe_write_end_readiness, socket_readiness, tty_readiness,
};

/// Maximum number of watched file descriptors per [`EpollInstance`].
pub const MAX_EPOLL_WATCHES: usize = 64;

/// Maximum number of concurrent [`EpollInstance`] objects managed by [`EpollTable`].
pub const MAX_EPOLL_INSTANCES: usize = 16;

/// Opaque generational handle to an [`EpollInstance`] in an [`EpollTable`].
pub type EpollId = GenId<EpollInstance>;

/// Linux UAPI `epoll` event flags (`include/uapi/linux/eventpoll.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct EpollFlags(u32);

impl EpollFlags {
    /// File descriptor is ready for read operations.
    pub const EPOLLIN: Self = Self(0x0000_0001);
    /// Urgent / out-of-band data available for read.
    pub const EPOLLPRI: Self = Self(0x0000_0002);
    /// File descriptor is ready for write operations.
    pub const EPOLLOUT: Self = Self(0x0000_0004);
    /// Error condition happened on the associated file descriptor.
    pub const EPOLLERR: Self = Self(0x0000_0008);
    /// Hang up happened on the associated file descriptor.
    pub const EPOLLHUP: Self = Self(0x0000_0010);
    /// Stream socket peer closed connection or shut down writing half.
    pub const EPOLLRDHUP: Self = Self(0x0000_2000);
    /// Disables automatic re-arming after an event is reported.
    pub const EPOLLONESHOT: Self = Self(1 << 30);
    /// Requests edge-triggered notification instead of level-triggered.
    pub const EPOLLET: Self = Self(1 << 31);

    /// Bitmask of all readiness (non-modifier) event flags.
    pub const READINESS_MASK: u32 = Self::EPOLLIN.0
        | Self::EPOLLPRI.0
        | Self::EPOLLOUT.0
        | Self::EPOLLERR.0
        | Self::EPOLLHUP.0
        | Self::EPOLLRDHUP.0;

    /// Bitmask of all supported modifier flags.
    pub const MODIFIER_MASK: u32 = Self::EPOLLONESHOT.0 | Self::EPOLLET.0;

    /// Bitmask of all recognized flags.
    pub const ALL_MASK: u32 = Self::READINESS_MASK | Self::MODIFIER_MASK;

    /// Returns an empty flag set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns the raw `u32` bit representation.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs flags from raw bits, truncating unknown bits.
    #[must_use]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_MASK)
    }

    /// Constructs flags from raw bits, returning `None` if unknown bits are set.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL_MASK) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns `true` if no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any bit in `other` is set in `self`.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns `true` if edge-triggered mode (`EPOLLET`) is enabled.
    #[must_use]
    pub const fn is_edge_triggered(self) -> bool {
        (self.0 & Self::EPOLLET.0) != 0
    }

    /// Returns `true` if one-shot mode (`EPOLLONESHOT`) is enabled.
    #[must_use]
    pub const fn is_oneshot(self) -> bool {
        (self.0 & Self::EPOLLONESHOT.0) != 0
    }

    /// Returns only the readiness bits, stripping modifier flags.
    #[must_use]
    pub const fn readiness_bits(self) -> Self {
        Self(self.0 & Self::READINESS_MASK)
    }

    /// Returns the effective interest mask including always-reported `EPOLLERR | EPOLLHUP`.
    #[must_use]
    pub const fn effective_interest(self) -> Self {
        Self((self.0 & Self::READINESS_MASK) | Self::EPOLLERR.0 | Self::EPOLLHUP.0)
    }

    /// Converts shared [`PollFlags`] readiness bits into [`EpollFlags`].
    #[must_use]
    pub const fn from_poll_flags(flags: PollFlags) -> Self {
        Self(flags.bits() & Self::READINESS_MASK)
    }

    /// Converts the readiness bits of this [`EpollFlags`] into shared [`PollFlags`].
    #[must_use]
    pub const fn to_poll_flags(self) -> PollFlags {
        PollFlags::from_bits_truncate(self.readiness_bits().bits())
    }
}

impl From<PollFlags> for EpollFlags {
    fn from(flags: PollFlags) -> Self {
        Self::from_poll_flags(flags)
    }
}

impl From<EpollFlags> for PollFlags {
    fn from(flags: EpollFlags) -> Self {
        flags.to_poll_flags()
    }
}

impl ferrux_traits::ReadinessSource for EpollFlags {
    fn poll_readiness(&self) -> PollFlags {
        self.to_poll_flags()
    }
}

impl BitOr for EpollFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for EpollFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for EpollFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for EpollFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Linux UAPI `struct epoll_event` representation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct EpollEvent {
    pub events: EpollFlags,
    pub data: u64,
}

impl EpollEvent {
    /// Creates a new [`EpollEvent`].
    #[must_use]
    pub const fn new(events: EpollFlags, data: u64) -> Self {
        Self { events, data }
    }

    /// Returns an empty [`EpollEvent`] with no flags and zero user data.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            events: EpollFlags::empty(),
            data: 0,
        }
    }
}

/// Internal entry in an [`EpollInstance`] interest list.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct WatchEntry {
    fd: Fd,
    events: EpollFlags,
    data: u64,
    last_ready: EpollFlags,
    armed: bool,
}

/// Deterministic, fixed-capacity `epoll` instance and interest list.
///
/// Entries are kept in strictly ascending [`Fd`] order so iteration,
/// `poll_ready` output, and `hash_state` are completely deterministic.
#[derive(Debug, Clone)]
pub struct EpollInstance {
    entries: [Option<WatchEntry>; MAX_EPOLL_WATCHES],
    len: usize,
    self_fd: Option<Fd>,
}

impl Default for EpollInstance {
    fn default() -> Self {
        Self::new()
    }
}

impl EpollInstance {
    /// Creates an empty [`EpollInstance`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_EPOLL_WATCHES],
            len: 0,
            self_fd: None,
        }
    }

    /// Creates an empty [`EpollInstance`] bound to its own descriptor `self_fd` so attempts
    /// to watch itself via [`Self::ctl_add`] are rejected with `Errno::Einval`.
    #[must_use]
    pub const fn with_self_fd(self_fd: Fd) -> Self {
        Self {
            entries: [None; MAX_EPOLL_WATCHES],
            len: 0,
            self_fd: Some(self_fd),
        }
    }

    /// Associates this instance with its own file descriptor for self-watch rejection.
    pub fn set_self_fd(&mut self, self_fd: Fd) {
        self.self_fd = Some(self_fd);
    }

    /// Returns the descriptor associated with this epoll instance, if set.
    #[must_use]
    pub const fn self_fd(&self) -> Option<Fd> {
        self.self_fd
    }

    /// Returns the number of registered file descriptors.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no file descriptors are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum number of watched file descriptors.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_EPOLL_WATCHES
    }

    /// Looks up the registered [`EpollEvent`] for `fd`, if present.
    #[must_use]
    pub fn get(&self, fd: Fd) -> Option<EpollEvent> {
        let idx = self.find_index(fd)?;
        let entry = self.entries.get(idx)?.as_ref()?;
        Some(EpollEvent::new(entry.events, entry.data))
    }

    /// Returns `true` if `fd` is currently armed (false only after an `EPOLLONESHOT` delivery).
    #[must_use]
    pub fn is_armed(&self, fd: Fd) -> Option<bool> {
        let idx = self.find_index(fd)?;
        let entry = self.entries.get(idx)?.as_ref()?;
        Some(entry.armed)
    }

    /// Implements `EPOLL_CTL_ADD`: registers `fd` with `event`.
    ///
    /// Returns `Err(Errno::Einval)` if `fd` matches this instance's own `self_fd`
    /// (self-watch), `Err(Errno::Eexist)` if `fd` is already registered, or
    /// `Err(Errno::Enospc)` if the interest list is at capacity.
    pub fn ctl_add(&mut self, fd: Fd, event: EpollEvent) -> Result<(), Errno> {
        if self.self_fd == Some(fd) {
            return Err(Errno::Einval);
        }
        if self.find_index(fd).is_some() {
            return Err(Errno::Eexist);
        }
        if self.len >= MAX_EPOLL_WATCHES {
            return Err(Errno::Enospc);
        }

        let new_entry = WatchEntry {
            fd,
            events: event.events,
            data: event.data,
            last_ready: EpollFlags::empty(),
            armed: true,
        };

        // Insert while keeping occupied entries packed in ascending `Fd` order.
        let insert_pos = self.insertion_index(fd);
        let mut idx = self.len;
        while idx > insert_pos {
            let prev_idx = idx.saturating_sub(1);
            let prev = self.entries.get(prev_idx).copied().flatten();
            if let Some(slot) = self.entries.get_mut(idx) {
                *slot = prev;
            }
            idx = prev_idx;
        }
        if let Some(slot) = self.entries.get_mut(insert_pos) {
            *slot = Some(new_entry);
        }
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Implements `EPOLL_CTL_MOD`: modifies the event mask and data for `fd`.
    ///
    /// Re-arms `EPOLLONESHOT` entries and resets edge-tracking state so a
    /// currently-ready `EPOLLET` descriptor reports on the next poll, matching
    /// Linux `epoll_ctl(EPOLL_CTL_MOD)`.
    ///
    /// Returns `Err(Errno::Enoent)` if `fd` is not registered.
    pub fn ctl_mod(&mut self, fd: Fd, event: EpollEvent) -> Result<(), Errno> {
        let idx = self.find_index(fd).ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        entry.events = event.events;
        entry.data = event.data;
        entry.last_ready = EpollFlags::empty();
        entry.armed = true;
        Ok(())
    }

    /// Implements `EPOLL_CTL_DEL`: removes `fd` from the interest list.
    ///
    /// Returns `Err(Errno::Enoent)` if `fd` is not registered.
    pub fn ctl_del(&mut self, fd: Fd) -> Result<(), Errno> {
        let remove_pos = self.find_index(fd).ok_or(Errno::Enoent)?;
        let last_idx = self.len.saturating_sub(1);
        let mut idx = remove_pos;
        while idx < last_idx {
            let next_idx = idx.saturating_add(1);
            let next = self.entries.get(next_idx).copied().flatten();
            if let Some(slot) = self.entries.get_mut(idx) {
                *slot = next;
            }
            idx = next_idx;
        }
        if let Some(slot) = self.entries.get_mut(last_idx) {
            *slot = None;
        }
        self.len = last_idx;
        Ok(())
    }

    /// Evaluates readiness for all registered file descriptors in ascending `Fd`
    /// order and writes up to `out.len()` triggered events into `out`.
    ///
    /// Semantics:
    /// - `EPOLLERR` and `EPOLLHUP` are always monitored even when omitted from
    ///   the registered interest mask.
    /// - **Level-triggered** (default): fires on every poll while any monitored
    ///   bit remains set.
    /// - **Edge-triggered** (`EPOLLET`): fires only when at least one monitored
    ///   bit transitions from 0 to 1 since the last observed poll. If `out` is
    ///   already full, the pending edge is preserved for a subsequent poll.
    /// - **One-shot** (`EPOLLONESHOT`): disarms the entry upon delivery until
    ///   re-armed via [`Self::ctl_mod`].
    ///
    /// Returns the number of events written into `out`.
    pub fn poll_ready(
        &mut self,
        mut readiness: impl FnMut(Fd) -> EpollFlags,
        out: &mut [EpollEvent],
    ) -> usize {
        if out.is_empty() {
            return 0;
        }

        let mut written = 0usize;
        let count = self.len;

        for idx in 0..count {
            let Some(entry) = self.entries.get_mut(idx).and_then(Option::as_mut) else {
                continue;
            };

            let current = readiness(entry.fd).readiness_bits();
            let matched = current & entry.events.effective_interest();

            if !entry.armed {
                entry.last_ready = current;
                continue;
            }

            let should_fire = if entry.events.is_edge_triggered() {
                let rising = matched.bits() & !entry.last_ready.bits();
                rising != 0
            } else {
                !matched.is_empty()
            };

            if should_fire {
                if let Some(slot) = out.get_mut(written) {
                    *slot = EpollEvent::new(matched, entry.data);
                    written = written.saturating_add(1);
                    entry.last_ready = current;
                    if entry.events.is_oneshot() {
                        entry.armed = false;
                    }
                }
                // If `out` is full, do NOT update `entry.last_ready` so the
                // edge/level remains pending for the next `poll_ready` call.
            } else {
                // Record cleared bits so future 0->1 transitions trigger ET.
                entry.last_ready = current;
            }
        }

        written
    }

    /// Evaluates readiness using a [`ReadinessProvider`] in ascending `Fd` order.
    pub fn poll_with_provider(
        &mut self,
        provider: &impl ReadinessProvider,
        out: &mut [EpollEvent],
    ) -> usize {
        self.poll_ready(|fd| provider.poll_fd_readiness(fd), out)
    }

    /// Evaluates readiness using a [`ferrux_traits::ReadinessProvider`] in ascending `Fd` order.
    pub fn poll_with_trait_provider(
        &mut self,
        provider: &(impl ferrux_traits::ReadinessProvider + ?Sized),
        out: &mut [EpollEvent],
    ) -> usize {
        self.poll_ready(
            |fd| EpollFlags::from_poll_flags(provider.poll_fd_readiness(fd)),
            out,
        )
    }

    /// Returns `true` if reporting `ready` for `fd` would trigger an event right now
    /// without mutating edge-tracking or one-shot state.
    #[must_use]
    pub fn would_trigger(&self, fd: Fd, ready: EpollFlags) -> bool {
        let Some(idx) = self.find_index(fd) else {
            return false;
        };
        let Some(entry) = self.entries.get(idx).and_then(Option::as_ref) else {
            return false;
        };
        if !entry.armed {
            return false;
        }
        let current = ready.readiness_bits();
        let matched = current & entry.events.effective_interest();
        if entry.events.is_edge_triggered() {
            (matched.bits() & !entry.last_ready.bits()) != 0
        } else {
            !matched.is_empty()
        }
    }

    /// Delivers a single readiness notification for `fd` (e.g. from a pipe, socket,
    /// `eventfd`, or TTY wakeup).
    ///
    /// Returns `Some(EpollEvent)` and updates edge/one-shot state if `fd` is watched,
    /// armed, and triggered by `ready`; otherwise updates `last_ready` for watched
    /// descriptors so subsequent rising edges are detected and returns `None`.
    pub fn notify_fd(&mut self, fd: Fd, ready: EpollFlags) -> Option<EpollEvent> {
        let idx = self.find_index(fd)?;
        let entry = self.entries.get_mut(idx).and_then(Option::as_mut)?;
        let current = ready.readiness_bits();
        let matched = current & entry.events.effective_interest();

        if !entry.armed {
            entry.last_ready = current;
            return None;
        }

        let should_fire = if entry.events.is_edge_triggered() {
            (matched.bits() & !entry.last_ready.bits()) != 0
        } else {
            !matched.is_empty()
        };

        entry.last_ready = current;
        if should_fire {
            if entry.events.is_oneshot() {
                entry.armed = false;
            }
            Some(EpollEvent::new(matched, entry.data))
        } else {
            None
        }
    }

    /// Checks structural invariants of the interest list.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > MAX_EPOLL_WATCHES {
            return Err(Errno::Einval);
        }

        let mut prev_fd: Option<Fd> = None;
        for idx in 0..MAX_EPOLL_WATCHES {
            let Some(slot) = self.entries.get(idx) else {
                return Err(Errno::Einval);
            };
            if idx < self.len {
                let entry = slot.as_ref().ok_or(Errno::Einval)?;
                if self.self_fd == Some(entry.fd) {
                    return Err(Errno::Einval);
                }
                if let Some(p) = prev_fd
                    && entry.fd <= p
                {
                    return Err(Errno::Einval);
                }
                // `last_ready` must never retain modifier bits.
                if (entry.last_ready.bits() & EpollFlags::MODIFIER_MASK) != 0 {
                    return Err(Errno::Einval);
                }
                prev_fd = Some(entry.fd);
            } else if slot.is_some() {
                // Unused tail slots must remain empty.
                return Err(Errno::Einval);
            }
        }

        Ok(())
    }

    /// Feeds the canonical state of this instance into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        if let Some(sfd) = self.self_fd {
            hasher.write_u32(1);
            hasher.write_u32(sfd.0);
        } else {
            hasher.write_u32(0);
        }
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        for idx in 0..self.len {
            if let Some(entry) = self.entries.get(idx).and_then(Option::as_ref) {
                hasher.write_u32(entry.fd.0);
                hasher.write_u32(entry.events.bits());
                hasher.write_u64(entry.data);
                hasher.write_u32(entry.last_ready.bits());
                hasher.write_u32(u32::from(entry.armed));
            }
        }
    }

    fn find_index(&self, fd: Fd) -> Option<usize> {
        let mut low = 0usize;
        let mut high = self.len;
        while low < high {
            let mid = low.saturating_add(high.saturating_sub(low) / 2);
            let entry = self.entries.get(mid)?.as_ref()?;
            if entry.fd == fd {
                return Some(mid);
            } else if entry.fd < fd {
                low = mid.saturating_add(1);
            } else {
                high = mid;
            }
        }
        None
    }

    fn insertion_index(&self, fd: Fd) -> usize {
        let mut low = 0usize;
        let mut high = self.len;
        while low < high {
            let mid = low.saturating_add(high.saturating_sub(low) / 2);
            let Some(entry) = self.entries.get(mid).and_then(Option::as_ref) else {
                break;
            };
            if entry.fd < fd {
                low = mid.saturating_add(1);
            } else {
                high = mid;
            }
        }
        low
    }
}

/// Fixed-capacity table of generational [`EpollInstance`] handles.
#[derive(Debug)]
pub struct EpollTable {
    instances: Arena<EpollInstance, MAX_EPOLL_INSTANCES>,
}

impl Default for EpollTable {
    fn default() -> Self {
        Self::new()
    }
}

impl EpollTable {
    /// Creates an empty [`EpollTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            instances: Arena::new(),
        }
    }

    /// Returns the number of active epoll instances.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.instances.len()
    }

    /// Returns `true` if no epoll instances exist.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    /// Allocates a new [`EpollInstance`] and returns its generational [`EpollId`].
    pub fn create(&mut self) -> Result<EpollId, Errno> {
        self.instances.insert(EpollInstance::new())
    }

    /// Allocates a new [`EpollInstance`] bound to `self_fd` for self-watch protection.
    pub fn create_with_fd(&mut self, self_fd: Fd) -> Result<EpollId, Errno> {
        self.instances.insert(EpollInstance::with_self_fd(self_fd))
    }

    /// Returns a shared reference to the instance identified by `id`.
    #[must_use]
    pub fn get(&self, id: EpollId) -> Option<&EpollInstance> {
        self.instances.get(id)
    }

    /// Returns a mutable reference to the instance identified by `id`.
    #[must_use]
    pub fn get_mut(&mut self, id: EpollId) -> Option<&mut EpollInstance> {
        self.instances.get_mut(id)
    }

    /// Destroys the instance identified by `id`, invalidating stale handles.
    pub fn remove(&mut self, id: EpollId) -> Option<EpollInstance> {
        self.instances.remove(id)
    }

    /// Delegates `EPOLL_CTL_ADD` to the instance identified by `id`.
    pub fn ctl_add(&mut self, id: EpollId, fd: Fd, event: EpollEvent) -> Result<(), Errno> {
        let inst = self.instances.get_mut(id).ok_or(Errno::Ebadf)?;
        inst.ctl_add(fd, event)
    }

    /// Delegates `EPOLL_CTL_ADD` while explicitly rejecting self-watch (`epfd == fd`) with `EINVAL`.
    pub fn ctl_add_checked(
        &mut self,
        id: EpollId,
        epfd: Fd,
        fd: Fd,
        event: EpollEvent,
    ) -> Result<(), Errno> {
        if epfd == fd {
            return Err(Errno::Einval);
        }
        self.ctl_add(id, fd, event)
    }

    /// Delegates `EPOLL_CTL_MOD` to the instance identified by `id`.
    pub fn ctl_mod(&mut self, id: EpollId, fd: Fd, event: EpollEvent) -> Result<(), Errno> {
        let inst = self.instances.get_mut(id).ok_or(Errno::Ebadf)?;
        inst.ctl_mod(fd, event)
    }

    /// Delegates `EPOLL_CTL_DEL` to the instance identified by `id`.
    pub fn ctl_del(&mut self, id: EpollId, fd: Fd) -> Result<(), Errno> {
        let inst = self.instances.get_mut(id).ok_or(Errno::Ebadf)?;
        inst.ctl_del(fd)
    }

    /// Delegates `poll_ready` to the instance identified by `id`.
    pub fn poll_ready(
        &mut self,
        id: EpollId,
        readiness: impl FnMut(Fd) -> EpollFlags,
        out: &mut [EpollEvent],
    ) -> Result<usize, Errno> {
        let inst = self.instances.get_mut(id).ok_or(Errno::Ebadf)?;
        Ok(inst.poll_ready(readiness, out))
    }

    /// Evaluates readiness on instance `id` via a [`ReadinessProvider`].
    pub fn poll_with_provider(
        &mut self,
        id: EpollId,
        provider: &impl ReadinessProvider,
        out: &mut [EpollEvent],
    ) -> Result<usize, Errno> {
        let inst = self.instances.get_mut(id).ok_or(Errno::Ebadf)?;
        Ok(inst.poll_with_provider(provider, out))
    }

    /// Evaluates readiness on instance `id` via a [`ferrux_traits::ReadinessProvider`].
    pub fn poll_with_trait_provider(
        &mut self,
        id: EpollId,
        provider: &(impl ferrux_traits::ReadinessProvider + ?Sized),
        out: &mut [EpollEvent],
    ) -> Result<usize, Errno> {
        let inst = self.instances.get_mut(id).ok_or(Errno::Ebadf)?;
        Ok(inst.poll_with_trait_provider(provider, out))
    }

    /// Broadcasts a readiness notification for `fd` across all live epoll instances
    /// in deterministic arena slot order, writing triggered notifications into `out`.
    ///
    /// If `out` fills up before all instances are visited, remaining instances keep
    /// their edge/one-shot state untouched so no edge is lost.
    pub fn notify_fd(&mut self, fd: Fd, ready: EpollFlags, out: &mut [EpollNotification]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let mut written = 0usize;
        for (id, inst) in self.instances.iter_mut() {
            if written >= out.len() {
                break;
            }
            if !inst.would_trigger(fd, ready) {
                // Keep `last_ready` tracking accurate for cleared bits when we still
                // have buffer headroom, without emitting an event.
                let _ = inst.notify_fd(fd, ready);
                continue;
            }
            if let Some(slot) = out.get_mut(written)
                && let Some(event) = inst.notify_fd(fd, ready)
            {
                *slot = EpollNotification::new(id, event);
                written = written.saturating_add(1);
            }
        }
        written
    }

    /// Checks structural invariants across all live epoll instances.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (_id, inst) in self.instances.iter() {
            inst.verify_invariants()?;
        }
        Ok(())
    }

    /// Feeds the canonical state of all live instances into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.instances.len()).unwrap_or(0));
        for (id, inst) in self.instances.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            inst.hash_state(hasher);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_instance(inst: &EpollInstance) -> u64 {
        let mut h = DeterministicHasher::new();
        inst.hash_state(&mut h);
        h.finish()
    }

    #[test]
    fn ctl_add_mod_del_and_errors() -> Result<(), Errno> {
        let mut ep = EpollInstance::new();
        let ev_in = EpollEvent::new(EpollFlags::EPOLLIN, 100);
        let ev_out = EpollEvent::new(EpollFlags::EPOLLOUT, 200);

        ep.ctl_add(Fd(5), ev_in)?;
        ep.ctl_add(Fd(2), ev_in)?;
        assert_eq!(ep.len(), 2);
        assert_eq!(ep.ctl_add(Fd(5), ev_in), Err(Errno::Eexist));
        assert_eq!(ep.get(Fd(2)), Some(ev_in));

        ep.ctl_mod(Fd(2), ev_out)?;
        assert_eq!(ep.get(Fd(2)), Some(ev_out));
        assert_eq!(ep.ctl_mod(Fd(9), ev_out), Err(Errno::Enoent));

        ep.ctl_del(Fd(2))?;
        assert_eq!(ep.len(), 1);
        assert_eq!(ep.get(Fd(2)), None);
        assert_eq!(ep.ctl_del(Fd(2)), Err(Errno::Enoent));
        ep.verify_invariants()?;
        Ok(())
    }

    #[test]
    fn ctl_add_respects_capacity() -> Result<(), Errno> {
        let mut ep = EpollInstance::new();
        for i in 0..MAX_EPOLL_WATCHES {
            let fd = Fd(u32::try_from(i).map_err(|_| Errno::Einval)?);
            ep.ctl_add(fd, EpollEvent::new(EpollFlags::EPOLLIN, u64::from(fd.0)))?;
        }
        assert_eq!(
            ep.ctl_add(Fd(999), EpollEvent::new(EpollFlags::EPOLLIN, 999)),
            Err(Errno::Enospc)
        );
        ep.verify_invariants()?;
        Ok(())
    }

    #[test]
    fn level_triggered_fires_repeatedly_in_sorted_fd_order() -> Result<(), Errno> {
        let mut ep = EpollInstance::new();
        ep.ctl_add(Fd(10), EpollEvent::new(EpollFlags::EPOLLIN, 10))?;
        ep.ctl_add(
            Fd(3),
            EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLOUT, 3),
        )?;
        ep.ctl_add(Fd(7), EpollEvent::new(EpollFlags::EPOLLOUT, 7))?;

        let mut out = [EpollEvent::empty(); 4];
        let n1 = ep.poll_ready(
            |fd| match fd.0 {
                3 => EpollFlags::EPOLLIN,
                7 => EpollFlags::EPOLLIN, // not interested in EPOLLIN
                10 => EpollFlags::EPOLLIN,
                _ => EpollFlags::empty(),
            },
            &mut out,
        );
        assert_eq!(n1, 2);
        assert_eq!(
            out.first().copied(),
            Some(EpollEvent::new(EpollFlags::EPOLLIN, 3))
        );
        assert_eq!(
            out.get(1).copied(),
            Some(EpollEvent::new(EpollFlags::EPOLLIN, 10))
        );

        // Level-triggered must fire again on next poll while still ready.
        let n2 = ep.poll_ready(
            |fd| match fd.0 {
                3 | 10 => EpollFlags::EPOLLIN,
                _ => EpollFlags::empty(),
            },
            &mut out,
        );
        assert_eq!(n2, 2);
        ep.verify_invariants()?;
        Ok(())
    }

    #[test]
    fn edge_triggered_fires_only_on_rising_edge() -> Result<(), Errno> {
        let mut ep = EpollInstance::new();
        ep.ctl_add(
            Fd(4),
            EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLET, 42),
        )?;

        let mut out = [EpollEvent::empty(); 2];
        // Initial 0 -> 1 transition fires.
        let n1 = ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out);
        assert_eq!(n1, 1);
        assert_eq!(
            out.first().copied(),
            Some(EpollEvent::new(EpollFlags::EPOLLIN, 42))
        );

        // Staying ready (1 -> 1) does NOT fire again.
        let n2 = ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out);
        assert_eq!(n2, 0);

        // Drop to not-ready (1 -> 0).
        let n3 = ep.poll_ready(|_| EpollFlags::empty(), &mut out);
        assert_eq!(n3, 0);

        // New rising edge (0 -> 1) fires again.
        let n4 = ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out);
        assert_eq!(n4, 1);
        ep.verify_invariants()?;
        Ok(())
    }

    #[test]
    fn edge_triggered_preserves_event_when_out_buffer_full() -> Result<(), Errno> {
        let mut ep = EpollInstance::new();
        ep.ctl_add(
            Fd(1),
            EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLET, 1),
        )?;
        ep.ctl_add(
            Fd(2),
            EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLET, 2),
        )?;

        let mut out = [EpollEvent::empty(); 1];
        let n1 = ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out);
        assert_eq!(n1, 1);
        assert_eq!(out.first().map(|e| e.data), Some(1));

        // Fd(2)'s rising edge must NOT have been lost.
        let n2 = ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out);
        assert_eq!(n2, 1);
        assert_eq!(out.first().map(|e| e.data), Some(2));
        ep.verify_invariants()?;
        Ok(())
    }

    #[test]
    fn err_and_hup_are_always_reported() -> Result<(), Errno> {
        let mut ep = EpollInstance::new();
        ep.ctl_add(Fd(8), EpollEvent::new(EpollFlags::EPOLLIN, 88))?;

        let mut out = [EpollEvent::empty(); 2];
        let n = ep.poll_ready(|_| EpollFlags::EPOLLERR | EpollFlags::EPOLLHUP, &mut out);
        assert_eq!(n, 1);
        assert_eq!(
            out.first().copied(),
            Some(EpollEvent::new(
                EpollFlags::EPOLLERR | EpollFlags::EPOLLHUP,
                88
            ))
        );
        Ok(())
    }

    #[test]
    fn oneshot_disarms_and_ctl_mod_rearms() -> Result<(), Errno> {
        let mut ep = EpollInstance::new();
        ep.ctl_add(
            Fd(6),
            EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLONESHOT, 66),
        )?;

        let mut out = [EpollEvent::empty(); 2];
        assert_eq!(ep.is_armed(Fd(6)), Some(true));
        let n1 = ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out);
        assert_eq!(n1, 1);
        assert_eq!(ep.is_armed(Fd(6)), Some(false));

        // Disarmed entry must not fire.
        let n2 = ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out);
        assert_eq!(n2, 0);

        // `ctl_mod` re-arms the entry.
        ep.ctl_mod(
            Fd(6),
            EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLONESHOT, 77),
        )?;
        assert_eq!(ep.is_armed(Fd(6)), Some(true));
        let n3 = ep.poll_ready(|_| EpollFlags::EPOLLIN, &mut out);
        assert_eq!(n3, 1);
        assert_eq!(out.first().map(|e| e.data), Some(77));
        ep.verify_invariants()?;
        Ok(())
    }

    #[test]
    fn hash_state_is_order_independent_and_sensitive() -> Result<(), Errno> {
        let mut a = EpollInstance::new();
        a.ctl_add(Fd(1), EpollEvent::new(EpollFlags::EPOLLIN, 10))?;
        a.ctl_add(Fd(5), EpollEvent::new(EpollFlags::EPOLLOUT, 50))?;

        let mut b = EpollInstance::new();
        b.ctl_add(Fd(5), EpollEvent::new(EpollFlags::EPOLLOUT, 50))?;
        b.ctl_add(Fd(1), EpollEvent::new(EpollFlags::EPOLLIN, 10))?;

        assert_eq!(hash_instance(&a), hash_instance(&b));

        b.ctl_mod(Fd(5), EpollEvent::new(EpollFlags::EPOLLOUT, 51))?;
        assert_ne!(hash_instance(&a), hash_instance(&b));
        Ok(())
    }

    #[test]
    fn epoll_table_rejects_stale_handles() -> Result<(), Errno> {
        let mut table = EpollTable::new();
        let id1 = table.create()?;
        table.ctl_add(id1, Fd(3), EpollEvent::new(EpollFlags::EPOLLIN, 30))?;
        table.verify_invariants()?;

        let mut h1 = DeterministicHasher::new();
        table.hash_state(&mut h1);
        let digest1 = h1.finish();

        assert!(table.remove(id1).is_some());
        assert_eq!(
            table.ctl_add(id1, Fd(4), EpollEvent::new(EpollFlags::EPOLLIN, 40)),
            Err(Errno::Ebadf)
        );

        let id2 = table.create()?;
        assert_eq!(id1.index(), id2.index());
        assert_ne!(id1.generation(), id2.generation());
        assert_eq!(
            table.ctl_add(id1, Fd(4), EpollEvent::new(EpollFlags::EPOLLIN, 40)),
            Err(Errno::Ebadf)
        );

        let mut h2 = DeterministicHasher::new();
        table.hash_state(&mut h2);
        assert_ne!(digest1, h2.finish());
        table.verify_invariants()?;
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_epoll_flags_masks_and_readiness_invariants() {
        let raw: u32 = kani::any();
        let truncated = EpollFlags::from_bits_truncate(raw);
        assert_eq!(truncated.bits() & !EpollFlags::ALL_MASK, 0);

        match EpollFlags::from_bits(raw) {
            Some(exact) => {
                assert_eq!(exact.bits(), raw);
                assert_eq!(exact.bits() & !EpollFlags::ALL_MASK, 0);
            }
            None => {
                assert_ne!(raw & !EpollFlags::ALL_MASK, 0);
            }
        }

        let readiness = truncated.readiness_bits();
        assert_eq!(readiness.bits() & EpollFlags::MODIFIER_MASK, 0);

        let effective = truncated.effective_interest();
        assert_eq!(effective.bits() & EpollFlags::MODIFIER_MASK, 0);
        assert!(effective.contains(EpollFlags::EPOLLERR));
        assert!(effective.contains(EpollFlags::EPOLLHUP));
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_interest_slot_conservation_and_ordering() {
        let mut ep = EpollInstance::new();
        let fd1 = Fd(kani::any());
        let fd2 = Fd(kani::any());
        let raw1: u32 = kani::any();
        let raw2: u32 = kani::any();
        let data1: u64 = kani::any();
        let data2: u64 = kani::any();

        let ev1 = EpollEvent::new(EpollFlags::from_bits_truncate(raw1), data1);
        let ev2 = EpollEvent::new(EpollFlags::from_bits_truncate(raw2), data2);

        assert_eq!(ep.ctl_add(fd1, ev1), Ok(()));
        assert_eq!(ep.len(), 1);
        assert_eq!(ep.get(fd1), Some(ev1));
        assert_eq!(ep.is_armed(fd1), Some(true));

        let add2 = ep.ctl_add(fd2, ev2);
        if fd2 == fd1 {
            assert_eq!(add2, Err(Errno::Eexist));
            assert_eq!(ep.len(), 1);
        } else {
            assert_eq!(add2, Ok(()));
            assert_eq!(ep.len(), 2);
            assert_eq!(ep.get(fd2), Some(ev2));
        }

        let mod_target = Fd(kani::any());
        let mod_ev = EpollEvent::new(EpollFlags::from_bits_truncate(kani::any()), kani::any());
        let mod_res = ep.ctl_mod(mod_target, mod_ev);
        if mod_target == fd1 || mod_target == fd2 {
            assert_eq!(mod_res, Ok(()));
            assert_eq!(ep.get(mod_target), Some(mod_ev));
            assert_eq!(ep.is_armed(mod_target), Some(true));
        } else {
            assert_eq!(mod_res, Err(Errno::Enoent));
        }

        let len_before_del = ep.len();
        let del_target = Fd(kani::any());
        let del_res = ep.ctl_del(del_target);
        if del_target == fd1 || del_target == fd2 {
            assert_eq!(del_res, Ok(()));
            assert_eq!(ep.len().saturating_add(1), len_before_del);
            assert_eq!(ep.get(del_target), None);
            assert_eq!(ep.ctl_del(del_target), Err(Errno::Enoent));
        } else {
            assert_eq!(del_res, Err(Errno::Enoent));
            assert_eq!(ep.len(), len_before_del);
        }

        assert!(ep.len() <= ep.capacity());
        assert!(ep.verify_invariants().is_ok());
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_poll_ready_bounds_edge_and_oneshot_invariants() {
        let mut ep = EpollInstance::new();
        let fd1 = Fd(kani::any());
        let fd2 = Fd(kani::any());
        kani::assume(fd1 != fd2);

        let flags1 = EpollFlags::from_bits_truncate(kani::any());
        let flags2 = EpollFlags::from_bits_truncate(kani::any());
        assert_eq!(
            ep.ctl_add(fd1, EpollEvent::new(flags1, u64::from(fd1.0))),
            Ok(())
        );
        assert_eq!(
            ep.ctl_add(fd2, EpollEvent::new(flags2, u64::from(fd2.0))),
            Ok(())
        );

        let ready1 = EpollFlags::from_bits_truncate(kani::any());
        let ready2 = EpollFlags::from_bits_truncate(kani::any());
        let mut out = [EpollEvent::empty(); 2];
        let n1 = ep.poll_ready(|fd| if fd == fd1 { ready1 } else { ready2 }, &mut out);

        assert!(n1 <= out.len().min(ep.len()));
        for idx in 0..n1 {
            if let Some(ev) = out.get(idx) {
                assert_eq!(ev.events.bits() & EpollFlags::MODIFIER_MASK, 0);
            }
        }
        if n1 == 2
            && let (Some(first), Some(second)) = (out.first(), out.get(1))
        {
            assert!(first.data < second.data);
        }

        // Verify oneshot disarm invariant when reported on first poll.
        if flags1.is_oneshot() {
            let reported1 = (n1 >= 1 && out.first().is_some_and(|e| e.data == u64::from(fd1.0)))
                || (n1 >= 2 && out.get(1).is_some_and(|e| e.data == u64::from(fd1.0)));
            if reported1 {
                assert_eq!(ep.is_armed(fd1), Some(false));
            }
        }

        // A second poll with identical readiness must never re-fire an edge-triggered fd.
        let mut out2 = [EpollEvent::empty(); 2];
        let n2 = ep.poll_ready(|fd| if fd == fd1 { ready1 } else { ready2 }, &mut out2);
        assert!(n2 <= out2.len().min(ep.len()));
        if flags1.is_edge_triggered() && flags2.is_edge_triggered() && n1 == 2 {
            assert_eq!(n2, 0);
        }

        assert!(ep.verify_invariants().is_ok());
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_epoll_table_generational_handle_invariants() {
        let mut table = EpollTable::new();
        let Ok(id1) = table.create() else {
            return;
        };
        assert_eq!(table.len(), 1);
        assert!(table.get(id1).is_some());

        let fd = Fd(kani::any());
        let ev = EpollEvent::new(EpollFlags::from_bits_truncate(kani::any()), kani::any());
        assert_eq!(table.ctl_add(id1, fd, ev), Ok(()));
        assert!(table.verify_invariants().is_ok());

        // Removing invalidates the handle and returns the slot to the table.
        assert!(table.remove(id1).is_some());
        assert_eq!(table.len(), 0);
        assert!(table.get(id1).is_none());
        assert_eq!(table.ctl_add(id1, fd, ev), Err(Errno::Ebadf));
        assert_eq!(table.ctl_mod(id1, fd, ev), Err(Errno::Ebadf));
        assert_eq!(table.ctl_del(id1, fd), Err(Errno::Ebadf));

        // Reallocating reuses the slot with a strictly bumped generation.
        let Ok(id2) = table.create() else {
            return;
        };
        assert_eq!(table.len(), 1);
        assert_eq!(id1.index(), id2.index());
        assert_ne!(id1.generation(), id2.generation());
        assert!(table.get(id1).is_none());
        assert!(table.get(id2).is_some());
        assert_eq!(table.ctl_add(id1, fd, ev), Err(Errno::Ebadf));
        assert_eq!(table.ctl_add(id2, fd, ev), Ok(()));
        assert!(table.verify_invariants().is_ok());
    }
}
