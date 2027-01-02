// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic Ring-A file-descriptor notification primitives for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - [`Eventfd`]: counter and semaphore modes with `EFD_NONBLOCK` / `EFD_CLOEXEC` semantics.
//! - [`EventTable`]: fixed-capacity generational [`Arena`] table for managing `eventfd` descriptors.
//! - [`signalfd`]: canonical `signalfd4(2)` subsystem with 128-byte Linux ABI records.
//! - [`timerfd`]: canonical `timerfd_create(2)` / `timerfd_settime(2)` subsystem.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId};

pub mod signalfd;
pub mod timerfd;

/// Maximum representable `eventfd` counter value (`u64::MAX - 1`).
pub const EFD_COUNTER_MAX: u64 = u64::MAX - 1;

/// Linux `EFD_SEMAPHORE` flag (`include/uapi/linux/eventfd.h`).
pub const EFD_SEMAPHORE: u32 = 0x0000_0001;
/// Linux `EFD_NONBLOCK` flag (`O_NONBLOCK` on x86_64/asm-generic).
pub const EFD_NONBLOCK: u32 = 0x0000_0800;
/// Linux `EFD_CLOEXEC` flag (`O_CLOEXEC` on x86_64/asm-generic).
pub const EFD_CLOEXEC: u32 = 0x0008_0000;
const EFD_VALID_FLAGS: u32 = EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC;

/// Linux `POLLIN` readiness bit.
pub const POLLIN: u32 = 0x0001;
/// Linux `POLLOUT` readiness bit.
pub const POLLOUT: u32 = 0x0004;

/// Decoded `eventfd2(2)` creation flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct EventfdFlags(u32);

impl EventfdFlags {
    /// Decodes raw `EFD_*` flags, rejecting any unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !EFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_semaphore(self) -> bool {
        (self.0 & EFD_SEMAPHORE) != 0
    }

    #[must_use]
    pub const fn is_nonblock(self) -> bool {
        (self.0 & EFD_NONBLOCK) != 0
    }

    #[must_use]
    pub const fn is_cloexec(self) -> bool {
        (self.0 & EFD_CLOEXEC) != 0
    }
}

/// Deterministic `eventfd` counter state machine.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Eventfd {
    counter: u64,
    flags: EventfdFlags,
}

impl Eventfd {
    /// Creates a new `eventfd` with initial value `initval` and validated `EFD_*` flags.
    pub const fn new(initval: u32, flags: EventfdFlags) -> Self {
        Self {
            counter: initval as u64,
            flags,
        }
    }

    /// Creates a new `eventfd` from raw Linux flags.
    pub const fn from_raw_flags(initval: u32, raw_flags: u32) -> Result<Self, Errno> {
        match EventfdFlags::from_raw(raw_flags) {
            Ok(flags) => Ok(Self::new(initval, flags)),
            Err(e) => Err(e),
        }
    }

    #[must_use]
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    #[must_use]
    pub const fn flags(&self) -> EventfdFlags {
        self.flags
    }

    /// Reads the `eventfd` counter.
    ///
    /// - When `counter == 0`, returns [`Errno::Eagain`].
    /// - In `EFD_SEMAPHORE` mode, decrements `counter` by `1` and returns `1`.
    /// - In counter mode, resets `counter` to `0` and returns the previous value.
    pub fn read(&mut self) -> Result<u64, Errno> {
        if self.counter == 0 {
            return Err(Errno::Eagain);
        }
        if self.flags.is_semaphore() {
            self.counter = self.counter.saturating_sub(1);
            Ok(1)
        } else {
            let val = self.counter;
            self.counter = 0;
            Ok(val)
        }
    }

    /// Adds `val` to the `eventfd` counter.
    ///
    /// - Rejects `u64::MAX` with [`Errno::Einval`].
    /// - Returns [`Errno::Eagain`] if `counter + val > EFD_COUNTER_MAX`
    ///   (leaving `counter` unchanged so callers can block or retry deterministically).
    pub fn write(&mut self, val: u64) -> Result<(), Errno> {
        if val == u64::MAX {
            return Err(Errno::Einval);
        }
        let next = self.counter.checked_add(val).ok_or(Errno::Eagain)?;
        if next > EFD_COUNTER_MAX {
            return Err(Errno::Eagain);
        }
        self.counter = next;
        Ok(())
    }

    /// Returns readiness bits (`POLLIN` when `counter > 0`, `POLLOUT` when `< EFD_COUNTER_MAX`).
    #[must_use]
    pub const fn poll_events(&self) -> u32 {
        let mut mask = 0;
        if self.counter > 0 {
            mask |= POLLIN;
        }
        if self.counter < EFD_COUNTER_MAX {
            mask |= POLLOUT;
        }
        mask
    }

    /// Checks all internal invariants of this `eventfd`.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if self.counter > EFD_COUNTER_MAX {
            return Err(Errno::Eoverflow);
        }
        if (self.flags.bits() & !EFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.counter);
        hasher.write_u32(self.flags.bits());
    }
}

/// Generational handle referencing an [`Eventfd`] in an [`EventTable`].
pub type EventId = GenId<Eventfd>;

/// Fixed-capacity deterministic table managing `eventfd` descriptors.
#[derive(Debug)]
pub struct EventTable<const N: usize = 64> {
    objects: Arena<Eventfd, N>,
}

impl<const N: usize> Default for EventTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> EventTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            objects: Arena::new(),
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.objects.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Returns the maximum number of live `eventfd` descriptors.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.objects.capacity()
    }

    /// Allocates a new `eventfd` descriptor inside the arena.
    pub fn insert(&mut self, obj: Eventfd) -> Result<EventId, Errno> {
        self.objects.insert(obj)
    }

    /// Creates and inserts a new `eventfd` descriptor from raw Linux `EFD_*` flags.
    pub fn create_eventfd(&mut self, initval: u32, raw_flags: u32) -> Result<EventId, Errno> {
        let efd = Eventfd::from_raw_flags(initval, raw_flags)?;
        self.insert(efd)
    }

    /// Reads the counter of an `eventfd` entry (`Ebadf` if stale).
    pub fn eventfd_read(&mut self, id: EventId) -> Result<u64, Errno> {
        self.objects.get_mut(id).ok_or(Errno::Ebadf)?.read()
    }

    /// Writes `val` to an `eventfd` entry (`Ebadf` if stale).
    pub fn eventfd_write(&mut self, id: EventId, val: u64) -> Result<(), Errno> {
        self.objects.get_mut(id).ok_or(Errno::Ebadf)?.write(val)
    }

    /// Returns `POLLIN`/`POLLOUT` readiness bits for `id`, or `Errno::Ebadf` if stale.
    pub fn poll_events(&self, id: EventId) -> Result<u32, Errno> {
        Ok(self.objects.get(id).ok_or(Errno::Ebadf)?.poll_events())
    }

    /// Reads an 8-byte little-endian `u64` counter from an `eventfd`.
    ///
    /// Matches Linux `read(2)` ABI: returns `Errno::Einval` when `dst.len() < 8`.
    pub fn read_u64_bytes(&mut self, id: EventId, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < 8 {
            return Err(Errno::Einval);
        }
        let val = self.objects.get_mut(id).ok_or(Errno::Ebadf)?.read()?;
        let out = dst.get_mut(..8).ok_or(Errno::Einval)?;
        out.copy_from_slice(&val.to_le_bytes());
        Ok(8)
    }

    /// Writes an 8-byte little-endian `u64` delta to an `eventfd`.
    ///
    /// Matches Linux `write(2)` ABI: returns `Errno::Einval` when `src.len() != 8`.
    pub fn write_u64_bytes(&mut self, id: EventId, src: &[u8]) -> Result<usize, Errno> {
        if src.len() != 8 {
            return Err(Errno::Einval);
        }
        let slice = src.get(..8).ok_or(Errno::Einval)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(slice);
        let val = u64::from_le_bytes(raw);
        self.eventfd_write(id, val)?;
        Ok(8)
    }

    #[must_use]
    pub fn get(&self, id: EventId) -> Option<&Eventfd> {
        self.objects.get(id)
    }

    #[must_use]
    pub fn get_mut(&mut self, id: EventId) -> Option<&mut Eventfd> {
        self.objects.get_mut(id)
    }

    /// Removes a descriptor and bumps its arena slot generation.
    pub fn remove(&mut self, id: EventId) -> Option<Eventfd> {
        self.objects.remove(id)
    }

    /// Verifies invariants for every live descriptor in canonical slot order.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (_, obj) in self.objects.iter() {
            obj.verify_invariants()?;
        }
        Ok(())
    }

    /// Hashes every live descriptor in canonical slot order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.objects.len() as u64);
        for (id, obj) in self.objects.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            obj.hash_state(hasher);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_table_typed_dispatch_and_u64_abi() -> Result<(), Errno> {
        let mut tbl: EventTable<8> = EventTable::new();
        assert_eq!(tbl.capacity(), 8);

        let eid = tbl.create_eventfd(0, EFD_NONBLOCK)?;
        assert_eq!(tbl.poll_events(eid), Ok(POLLOUT));

        let mut small = [0u8; 4];
        assert_eq!(tbl.read_u64_bytes(eid, &mut small), Err(Errno::Einval));
        assert_eq!(tbl.write_u64_bytes(eid, &small), Err(Errno::Einval));

        let delta = 42u64.to_le_bytes();
        assert_eq!(tbl.write_u64_bytes(eid, &delta), Ok(8));
        assert_eq!(tbl.poll_events(eid), Ok(POLLIN | POLLOUT));

        let mut out = [0u8; 8];
        assert_eq!(tbl.read_u64_bytes(eid, &mut out), Ok(8));
        assert_eq!(u64::from_le_bytes(out), 42);
        assert_eq!(tbl.read_u64_bytes(eid, &mut out), Err(Errno::Eagain));

        assert!(tbl.remove(eid).is_some());
        assert_eq!(tbl.poll_events(eid), Err(Errno::Ebadf));
        assert_eq!(tbl.eventfd_read(eid), Err(Errno::Ebadf));
        assert_eq!(tbl.eventfd_write(eid, 1), Err(Errno::Ebadf));
        Ok(())
    }

    #[test]
    fn eventfd_overflow_preserves_counter() -> Result<(), Errno> {
        let mut efd = Eventfd::from_raw_flags(0, EFD_NONBLOCK)?;
        assert_eq!(efd.write(u64::MAX), Err(Errno::Einval));
        assert_eq!(efd.write(EFD_COUNTER_MAX), Ok(()));
        assert_eq!(efd.poll_events(), POLLIN);
        assert_eq!(efd.write(1), Err(Errno::Eagain));
        assert_eq!(efd.counter(), EFD_COUNTER_MAX);
        assert_eq!(efd.verify_invariants(), Ok(()));
        Ok(())
    }
}
