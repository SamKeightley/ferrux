//! Deterministic Ring-A `inotify` watch and event-queue state machine for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap, fixed-capacity
//! model of Linux `inotify(7)`:
//! - Watch descriptor management (`add_watch`, update / `IN_MASK_ADD`, `remove_watch`,
//!   `IN_ONESHOT` auto-removal, and `IN_IGNORED` emission).
//! - Linux UAPI event mask constants (`IN_ACCESS`, `IN_MODIFY`, `IN_ATTRIB`,
//!   `IN_CLOSE_WRITE`, `IN_CLOSE_NOWRITE`, `IN_OPEN`, `IN_MOVED_FROM`, `IN_MOVED_TO`,
//!   `IN_CREATE`, `IN_DELETE`, `IN_DELETE_SELF`, `IN_MOVE_SELF`, `IN_Q_OVERFLOW`,
//!   `IN_IGNORED`, `IN_ONESHOT`, `IN_MASK_ADD`, `IN_MASK_CREATE`).
//! - Bounded FIFO event ring with adjacent duplicate coalescing and explicit
//!   `IN_Q_OVERFLOW` generation when full (reserving one slot when `QUEUE_CAP >= 2`
//!   so previously queued events are never silently clobbered).
//! - Deterministic `hash_state` helper over all canonical watch and queue state.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Default fixed watch-table capacity.
pub const DEFAULT_MAX_WATCHES: usize = 32;

/// Default bounded FIFO event-queue capacity.
pub const DEFAULT_QUEUE_CAP: usize = 32;

/// Maximum inline byte length for an [`EventName`].
pub const MAX_EVENT_NAME_LEN: usize = 64;

/// File was accessed (`include/uapi/linux/inotify.h`).
pub const IN_ACCESS: u32 = 0x0000_0001;
/// File was modified.
pub const IN_MODIFY: u32 = 0x0000_0002;
/// Metadata changed.
pub const IN_ATTRIB: u32 = 0x0000_0004;
/// Writable file was closed.
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
/// Unwritable file was closed.
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
/// File was opened.
pub const IN_OPEN: u32 = 0x0000_0020;
/// File was moved from X.
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
/// File was moved to Y.
pub const IN_MOVED_TO: u32 = 0x0000_0080;
/// Subfile was created.
pub const IN_CREATE: u32 = 0x0000_0100;
/// Subfile was deleted.
pub const IN_DELETE: u32 = 0x0000_0200;
/// Self was deleted.
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
/// Self was moved.
pub const IN_MOVE_SELF: u32 = 0x0000_0800;

/// Backing filesystem was unmounted.
pub const IN_UNMOUNT: u32 = 0x0000_2000;
/// Event queue overflowed.
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
/// Watch was removed (explicitly or automatically).
pub const IN_IGNORED: u32 = 0x0000_8000;

/// Convenience mask matching both close events.
pub const IN_CLOSE: u32 = IN_CLOSE_WRITE | IN_CLOSE_NOWRITE;
/// Convenience mask matching both move events.
pub const IN_MOVE: u32 = IN_MOVED_FROM | IN_MOVED_TO;

/// Only watch pathname if it is a directory.
pub const IN_ONLYDIR: u32 = 0x0100_0000;
/// Do not dereference pathname if it is a symlink.
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
/// Exclude events on unlinked objects.
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
/// Fail with `EEXIST` if a watch already exists for the inode.
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
/// OR events into existing watch mask rather than replacing it.
pub const IN_MASK_ADD: u32 = 0x2000_0000;
/// Subject of event is a directory.
pub const IN_ISDIR: u32 = 0x4000_0000;
/// Only send event once, then remove watch and emit `IN_IGNORED`.
pub const IN_ONESHOT: u32 = 0x8000_0000;

/// All subscribable filesystem event bits.
pub const IN_ALL_EVENTS: u32 = IN_ACCESS
    | IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE_WRITE
    | IN_CLOSE_NOWRITE
    | IN_OPEN
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF;

/// Persistent watch-modifier flags retained on an [`InotifyWatch`].
const WATCH_PERSISTENT_FLAGS: u32 = IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK | IN_ONESHOT;

/// One-shot watch-update flags consumed by [`Inotify::add_watch`].
const WATCH_ADD_ONLY_FLAGS: u32 = IN_MASK_CREATE | IN_MASK_ADD;

/// All valid bits accepted by [`Inotify::add_watch`].
const VALID_WATCH_MASK: u32 = IN_ALL_EVENTS | WATCH_PERSISTENT_FLAGS | WATCH_ADD_ONLY_FLAGS;

/// Opaque watch descriptor returned by [`Inotify::add_watch`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatchDescriptor(pub i32);

impl WatchDescriptor {
    /// Sentinel watch descriptor attached to [`IN_Q_OVERFLOW`] events.
    pub const OVERFLOW: Self = Self(-1);

    /// Returns the raw integer descriptor value.
    #[must_use]
    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

/// Typed wrapper around a raw Linux `IN_*` bitmask.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, Hash)]
pub struct InotifyMask(u32);

impl InotifyMask {
    /// Empty mask with no bits set.
    pub const EMPTY: Self = Self(0);

    /// Wraps raw `IN_*` bits without filtering.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw `u32` representation.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: u32) -> bool {
        (self.0 & other) == other
    }

    /// Returns `true` if any bit in `other` is set in `self`.
    #[must_use]
    pub const fn intersects(self, other: u32) -> bool {
        (self.0 & other) != 0
    }

    /// Returns the union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns only subscribable event bits (`IN_ALL_EVENTS`).
    #[must_use]
    pub const fn event_bits(self) -> u32 {
        self.0 & IN_ALL_EVENTS
    }

    /// Returns `true` if [`IN_ONESHOT`] is set.
    #[must_use]
    pub const fn is_oneshot(self) -> bool {
        (self.0 & IN_ONESHOT) != 0
    }

    /// Returns `true` if [`IN_MASK_ADD`] is set.
    #[must_use]
    pub const fn is_mask_add(self) -> bool {
        (self.0 & IN_MASK_ADD) != 0
    }

    /// Returns `true` if [`IN_MASK_CREATE`] is set.
    #[must_use]
    pub const fn is_mask_create(self) -> bool {
        (self.0 & IN_MASK_CREATE) != 0
    }
}

/// Fixed-capacity inline filename attached to an [`InotifyEvent`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct EventName {
    bytes: [u8; MAX_EVENT_NAME_LEN],
    len: usize,
}

impl Default for EventName {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl EventName {
    /// Empty event name (used for watch-self, `IN_IGNORED`, and `IN_Q_OVERFLOW`).
    pub const EMPTY: Self = Self {
        bytes: [0; MAX_EVENT_NAME_LEN],
        len: 0,
    };

    /// Constructs an [`EventName`] from a byte slice, rejecting lengths above
    /// [`MAX_EVENT_NAME_LEN`] with [`Errno::Einval`].
    pub fn from_bytes(src: &[u8]) -> Result<Self, Errno> {
        if src.len() > MAX_EVENT_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; MAX_EVENT_NAME_LEN];
        if let Some(dst) = bytes.get_mut(..src.len()) {
            dst.copy_from_slice(src);
        } else {
            return Err(Errno::Einval);
        }
        Ok(Self {
            bytes,
            len: src.len(),
        })
    }

    /// Returns the valid name bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// Returns the byte length of the name.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the name is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Feeds the canonical name length and bytes into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        hasher.write_bytes(self.as_bytes());
    }
}

/// Active watch entry registered inside an [`Inotify`] instance.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct InotifyWatch {
    /// Watch descriptor assigned to this watch.
    pub wd: WatchDescriptor,
    /// Watched inode identifier.
    pub inode: u64,
    /// Active event mask and persistent watch modifiers (excludes `IN_MASK_ADD`/`IN_MASK_CREATE`).
    pub mask: u32,
}

impl InotifyWatch {
    /// Returns `true` if this watch has [`IN_ONESHOT`] enabled.
    #[must_use]
    pub const fn is_oneshot(&self) -> bool {
        (self.mask & IN_ONESHOT) != 0
    }

    /// Feeds the canonical representation of this watch into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.wd.0.to_le_bytes());
        hasher.write_u64(self.inode);
        hasher.write_u32(self.mask);
    }
}

/// Queued `inotify` event record.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct InotifyEvent {
    /// Watch descriptor associated with this event, or [`WatchDescriptor::OVERFLOW`].
    pub wd: WatchDescriptor,
    /// Bitmask describing the event.
    pub mask: u32,
    /// Move-correlation cookie (`0` for non-move events).
    pub cookie: u32,
    /// Optional child entry name relative to a watched directory.
    pub name: EventName,
    /// Deterministic logical timestamp when the event was recorded.
    pub tick: LogicalTick,
}

impl InotifyEvent {
    /// Constructs a new [`InotifyEvent`].
    #[must_use]
    pub const fn new(
        wd: WatchDescriptor,
        mask: u32,
        cookie: u32,
        name: EventName,
        tick: LogicalTick,
    ) -> Self {
        Self {
            wd,
            mask,
            cookie,
            name,
            tick,
        }
    }

    /// Constructs an [`IN_IGNORED`] event for `wd`.
    #[must_use]
    pub const fn ignored(wd: WatchDescriptor, tick: LogicalTick) -> Self {
        Self::new(wd, IN_IGNORED, 0, EventName::EMPTY, tick)
    }

    /// Constructs an [`IN_Q_OVERFLOW`] event.
    #[must_use]
    pub const fn overflow(tick: LogicalTick) -> Self {
        Self::new(
            WatchDescriptor::OVERFLOW,
            IN_Q_OVERFLOW,
            0,
            EventName::EMPTY,
            tick,
        )
    }

    /// Returns `true` if `self` and `other` are identical for Linux adjacent-event coalescing
    /// (same `wd`, `mask`, `cookie`, and `name`).
    #[must_use]
    pub fn same_coalesce_key(&self, other: &Self) -> bool {
        self.wd == other.wd
            && self.mask == other.mask
            && self.cookie == other.cookie
            && self.name == other.name
    }

    /// Feeds the canonical representation of this event into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.wd.0.to_le_bytes());
        hasher.write_u32(self.mask);
        hasher.write_u32(self.cookie);
        self.name.hash_state(hasher);
        hasher.write_u64(self.tick.0);
    }
}

/// Deterministic, fixed-capacity `inotify` instance with watch table and bounded FIFO ring.
///
/// When `QUEUE_CAP >= 2`, one slot is reserved for an explicit [`IN_Q_OVERFLOW`] event so
/// previously accepted events are never silently overwritten when the queue fills.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Inotify<
    const MAX_WATCHES: usize = DEFAULT_MAX_WATCHES,
    const QUEUE_CAP: usize = DEFAULT_QUEUE_CAP,
> {
    watches: [Option<InotifyWatch>; MAX_WATCHES],
    watch_count: usize,
    next_wd: i32,
    queue: [Option<InotifyEvent>; QUEUE_CAP],
    head: usize,
    len: usize,
    overflowed: bool,
    overflow_count: u64,
    coalesced_count: u64,
    ignored_count: u64,
    next_cookie: u32,
}

impl<const MAX_WATCHES: usize, const QUEUE_CAP: usize> Default
    for Inotify<MAX_WATCHES, QUEUE_CAP>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_WATCHES: usize, const QUEUE_CAP: usize> Inotify<MAX_WATCHES, QUEUE_CAP> {
    /// Creates an empty `inotify` instance.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            watches: [None; MAX_WATCHES],
            watch_count: 0,
            next_wd: 1,
            queue: [None; QUEUE_CAP],
            head: 0,
            len: 0,
            overflowed: false,
            overflow_count: 0,
            coalesced_count: 0,
            ignored_count: 0,
            next_cookie: 1,
        }
    }

    /// Maximum number of regular events that fit before [`IN_Q_OVERFLOW`] is emitted.
    #[must_use]
    pub const fn effective_event_cap() -> usize {
        if QUEUE_CAP >= 2 {
            QUEUE_CAP.saturating_sub(1)
        } else {
            0
        }
    }

    /// Returns the number of currently active watches.
    #[must_use]
    pub const fn watch_count(&self) -> usize {
        self.watch_count
    }

    /// Returns the number of queued events waiting to be read.
    #[must_use]
    pub const fn pending_len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no events are queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` while an unread [`IN_Q_OVERFLOW`] episode is active.
    #[must_use]
    pub const fn has_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Total number of events dropped due to queue overflow.
    #[must_use]
    pub const fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    /// Total number of adjacent duplicate events coalesced.
    #[must_use]
    pub const fn coalesced_count(&self) -> u64 {
        self.coalesced_count
    }

    /// Total number of watches removed (explicitly or automatically).
    #[must_use]
    pub const fn ignored_count(&self) -> u64 {
        self.ignored_count
    }

    /// Allocates a deterministic non-zero move-correlation cookie.
    pub fn alloc_cookie(&mut self) -> u32 {
        let cookie = self.next_cookie;
        let next = self.next_cookie.wrapping_add(1);
        self.next_cookie = if next == 0 { 1 } else { next };
        cookie
    }

    /// Adds a watch for `inode` or updates an existing watch's mask.
    ///
    /// - Rejects unknown bits, `IN_MASK_ADD | IN_MASK_CREATE`, or masks without any
    ///   subscribable event bit (`IN_ALL_EVENTS`) with [`Errno::Einval`].
    /// - If `inode` is already watched:
    ///   - returns [`Errno::Eexist`] when `IN_MASK_CREATE` is set;
    ///   - ORs the new bits into the existing mask when `IN_MASK_ADD` is set;
    ///   - otherwise replaces the existing mask.
    /// - Returns [`Errno::Enospc`] when the watch table is full or descriptors are exhausted.
    pub fn add_watch(&mut self, inode: u64, mask: u32) -> Result<WatchDescriptor, Errno> {
        if (mask & !VALID_WATCH_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if (mask & IN_MASK_ADD) != 0 && (mask & IN_MASK_CREATE) != 0 {
            return Err(Errno::Einval);
        }
        if (mask & IN_ALL_EVENTS) == 0 {
            return Err(Errno::Einval);
        }

        let stored_mask = mask & !WATCH_ADD_ONLY_FLAGS;
        if let Some(existing) = self
            .watches
            .iter_mut()
            .flatten()
            .find(|w| w.inode == inode)
        {
            if (mask & IN_MASK_CREATE) != 0 {
                return Err(Errno::Eexist);
            }
            if (mask & IN_MASK_ADD) != 0 {
                existing.mask |= stored_mask;
            } else {
                existing.mask = stored_mask;
            }
            return Ok(existing.wd);
        }

        if self.watch_count >= MAX_WATCHES {
            return Err(Errno::Enospc);
        }
        let next_wd = self.next_wd.checked_add(1).ok_or(Errno::Enospc)?;
        let slot = self
            .watches
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        let wd = WatchDescriptor(self.next_wd);
        self.next_wd = next_wd;
        *slot = Some(InotifyWatch {
            wd,
            inode,
            mask: stored_mask,
        });
        self.watch_count = self.watch_count.saturating_add(1);
        Ok(wd)
    }

    /// Looks up an active watch by descriptor.
    #[must_use]
    pub fn get_watch(&self, wd: WatchDescriptor) -> Option<&InotifyWatch> {
        self.watches.iter().flatten().find(|w| w.wd == wd)
    }

    /// Looks up an active watch by inode number.
    #[must_use]
    pub fn get_watch_by_inode(&self, inode: u64) -> Option<&InotifyWatch> {
        self.watches.iter().flatten().find(|w| w.inode == inode)
    }

    /// Explicitly removes watch `wd` and enqueues an [`IN_IGNORED`] event.
    ///
    /// Returns [`Errno::Einval`] if `wd` is not active.
    pub fn remove_watch(&mut self, wd: WatchDescriptor, tick: LogicalTick) -> Result<(), Errno> {
        let slot = self
            .watches
            .iter_mut()
            .find(|s| matches!(s, Some(w) if w.wd == wd))
            .ok_or(Errno::Einval)?;
        *slot = None;
        self.watch_count = self.watch_count.saturating_sub(1);
        self.ignored_count = self.ignored_count.saturating_add(1);
        self.push_event(InotifyEvent::ignored(wd, tick));
        Ok(())
    }

    /// Delivers a filesystem event for `inode` into the watch table and FIFO queue.
    ///
    /// - Returns `Ok(false)` if no active watch matches `inode` and `mask`.
    /// - Returns `Ok(true)` if an event was matched (queued, coalesced, or overflowed).
    /// - Automatically removes the watch and emits [`IN_IGNORED`] when [`IN_ONESHOT`],
    ///   [`IN_DELETE_SELF`], or [`IN_UNMOUNT`] triggers.
    pub fn notify(
        &mut self,
        inode: u64,
        mask: u32,
        cookie: u32,
        name: EventName,
        tick: LogicalTick,
    ) -> Result<bool, Errno> {
        let (wd, watch_mask) = match self.get_watch_by_inode(inode) {
            Some(w) => (w.wd, w.mask),
            None => return Ok(false),
        };

        let event_match = mask & watch_mask & IN_ALL_EVENTS;
        let unmounted = (mask & IN_UNMOUNT) != 0;
        if event_match == 0 && !unmounted {
            return Ok(false);
        }

        let delivered_mask = event_match | (mask & (IN_ISDIR | IN_UNMOUNT));
        self.push_event(InotifyEvent::new(wd, delivered_mask, cookie, name, tick));

        let auto_remove = (watch_mask & IN_ONESHOT) != 0
            || (event_match & IN_DELETE_SELF) != 0
            || unmounted;
        if auto_remove {
            let _ = self.remove_watch(wd, tick);
        }

        Ok(true)
    }

    /// Pushes `event` into the bounded FIFO ring with adjacent duplicate coalescing
    /// and explicit [`IN_Q_OVERFLOW`] generation when the ring is full.
    fn push_event(&mut self, event: InotifyEvent) {
        if QUEUE_CAP == 0 {
            self.overflowed = true;
            self.overflow_count = self.overflow_count.saturating_add(1);
            return;
        }

        if let Some(tail_event) = self.tail_event()
            && tail_event.same_coalesce_key(&event)
        {
            self.coalesced_count = self.coalesced_count.saturating_add(1);
            return;
        }

        let effective_cap = Self::effective_event_cap();
        if self.len >= effective_cap {
            self.overflow_count = self.overflow_count.saturating_add(1);
            if !self.overflowed {
                self.overflowed = true;
                if self.len < QUEUE_CAP {
                    let _ = self.push_raw(InotifyEvent::overflow(event.tick));
                }
            }
            return;
        }

        let _ = self.push_raw(event);
    }

    fn tail_event(&self) -> Option<&InotifyEvent> {
        if self.len == 0 || QUEUE_CAP == 0 {
            return None;
        }
        let last_offset = self.len.checked_sub(1)?;
        let idx = self
            .head
            .checked_add(last_offset)
            .and_then(|s| s.checked_rem(QUEUE_CAP))?;
        self.queue.get(idx)?.as_ref()
    }

    fn push_raw(&mut self, event: InotifyEvent) -> Result<(), Errno> {
        if QUEUE_CAP == 0 || self.len >= QUEUE_CAP {
            return Err(Errno::Eoverflow);
        }
        let tail = self
            .head
            .checked_add(self.len)
            .and_then(|s| s.checked_rem(QUEUE_CAP))
            .ok_or(Errno::Eoverflow)?;
        let slot = self.queue.get_mut(tail).ok_or(Errno::Eoverflow)?;
        *slot = Some(event);
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Pops the oldest event from the FIFO queue, or returns [`Errno::Eagain`] if empty.
    ///
    /// Reading an [`IN_Q_OVERFLOW`] event clears the active overflow episode flag so a
    /// subsequent overflow can emit a fresh [`IN_Q_OVERFLOW`].
    pub fn read_event(&mut self) -> Result<InotifyEvent, Errno> {
        if self.len == 0 || QUEUE_CAP == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.queue.get_mut(self.head).ok_or(Errno::Eoverflow)?;
        let event = slot.take().ok_or(Errno::Eagain)?;
        self.head = self
            .head
            .checked_add(1)
            .and_then(|h| h.checked_rem(QUEUE_CAP))
            .ok_or(Errno::Eoverflow)?;
        self.len = self.len.saturating_sub(1);
        if (event.mask & IN_Q_OVERFLOW) != 0 {
            self.overflowed = false;
        }
        Ok(event)
    }

    /// Peeks at the oldest queued event without consuming it.
    #[must_use]
    pub fn peek_event(&self) -> Option<&InotifyEvent> {
        if self.len == 0 || QUEUE_CAP == 0 {
            return None;
        }
        self.queue.get(self.head)?.as_ref()
    }

    /// Checks all internal invariants of the watch table and event ring.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut active_watches: usize = 0;
        for watch in self.watches.iter().flatten() {
            if watch.wd.0 <= 0 || watch.wd.0 >= self.next_wd {
                return Err(Errno::Einval);
            }
            if (watch.mask & !(IN_ALL_EVENTS | WATCH_PERSISTENT_FLAGS)) != 0 {
                return Err(Errno::Einval);
            }
            active_watches = active_watches.saturating_add(1);
        }
        if active_watches != self.watch_count {
            return Err(Errno::Einval);
        }
        if self.len > QUEUE_CAP {
            return Err(Errno::Eoverflow);
        }
        if QUEUE_CAP == 0 {
            if self.head != 0 || self.len != 0 {
                return Err(Errno::Einval);
            }
            return Ok(());
        }
        if self.head >= QUEUE_CAP {
            return Err(Errno::Einval);
        }
        let mut active_events: usize = 0;
        for ev in self.queue.iter().flatten() {
            if ev.name.len > MAX_EVENT_NAME_LEN {
                return Err(Errno::Einval);
            }
            active_events = active_events.saturating_add(1);
        }
        if active_events != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical watch and event-queue state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.watch_count as u64);
        hasher.write_bytes(&self.next_wd.to_le_bytes());
        for watch in self.watches.iter().flatten() {
            watch.hash_state(hasher);
        }
        hasher.write_u64(self.len as u64);
        hasher.write_u32(u32::from(self.overflowed));
        hasher.write_u64(self.overflow_count);
        hasher.write_u64(self.coalesced_count);
        hasher.write_u64(self.ignored_count);
        hasher.write_u32(self.next_cookie);
        if QUEUE_CAP == 0 {
            return;
        }
        for offset in 0..self.len {
            let idx = self
                .head
                .checked_add(offset)
                .and_then(|s| s.checked_rem(QUEUE_CAP));
            if let Some(i) = idx
                && let Some(Some(ev)) = self.queue.get(i)
            {
                ev.hash_state(hasher);
            }
        }
    }
}
