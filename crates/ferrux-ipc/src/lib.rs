// SPDX-License-Identifier: GPL-2.0-only
//! Bounded anonymous pipes (`fs/pipe.c`) for deterministic `no_std` IPC.
//!
//! Provides a fixed-capacity byte ring buffer ([`Pipe`]) and a generational
//! [`PipeArena`] built on [`ferrux_types::Arena`] with explicit reader/writer
//! reference counts, POSIX `EPIPE` / `EAGAIN` / EOF semantics, deterministic
//! state hashing, and formal invariant verification.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::slice;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId};

pub mod splice;

/// Fixed per-pipe ring buffer capacity in bytes (must be a power of two).
pub const PIPE_BUF_SIZE: usize = 256;

/// POSIX atomic pipe write threshold: writes of `<= PIPE_BUF` bytes are atomic
/// (either all bytes are written or `Errno::Eagain` is returned with no partial write).
pub const PIPE_BUF: usize = PIPE_BUF_SIZE;

/// Bitmask used for wrap-around indexing without modulo arithmetic.
const PIPE_BUF_MASK: usize = PIPE_BUF_SIZE.saturating_sub(1);

/// Default maximum number of concurrent anonymous pipes in a [`PipeArena`].
pub const MAX_PIPES: usize = 32;

const _: () = assert!(PIPE_BUF_SIZE.is_power_of_two());

/// One anonymous pipe backed by a fixed byte ring buffer.
#[derive(Clone, Debug)]
pub struct Pipe {
    data: [u8; PIPE_BUF_SIZE],
    read_pos: usize,
    write_pos: usize,
    len: usize,
    readers: u32,
    writers: u32,
}

impl Default for Pipe {
    fn default() -> Self {
        Self::new()
    }
}

impl Pipe {
    /// Creates an open anonymous pipe with 1 reader and 1 writer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            data: [0u8; PIPE_BUF_SIZE],
            read_pos: 0,
            write_pos: 0,
            len: 0,
            readers: 1,
            writers: 1,
        }
    }

    /// Number of buffered unread bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no unread bytes are buffered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when the ring buffer is completely full.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == PIPE_BUF_SIZE
    }

    /// Number of free bytes available for writing.
    #[must_use]
    pub const fn available(&self) -> usize {
        PIPE_BUF_SIZE.saturating_sub(self.len)
    }

    /// Active reader reference count.
    #[must_use]
    pub const fn readers(&self) -> u32 {
        self.readers
    }

    /// Active writer reference count.
    #[must_use]
    pub const fn writers(&self) -> u32 {
        self.writers
    }

    /// Returns `true` when both reader and writer reference counts are zero.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.readers == 0 && self.writers == 0
    }

    /// Increments the reader reference count (e.g. on `dup` / `fork`).
    pub fn open_read(&mut self) {
        self.readers = self.readers.saturating_add(1);
    }

    /// Increments the writer reference count (e.g. on `dup` / `fork`).
    pub fn open_write(&mut self) {
        self.writers = self.writers.saturating_add(1);
    }

    /// Decrements the reader reference count (saturating at 0).
    pub fn close_read(&mut self) {
        self.readers = self.readers.saturating_sub(1);
    }

    /// Decrements the writer reference count (saturating at 0).
    pub fn close_write(&mut self) {
        self.writers = self.writers.saturating_sub(1);
    }

    /// Writes bytes into the pipe ring buffer.
    ///
    /// Matches POSIX / Linux `fs/pipe.c` semantics:
    /// - `Ok(0)` immediately if `src` is empty (and a write end is open; `Err(Errno::Ebadf)` if no writers remain).
    /// - `Err(Errno::Epipe)` if no readers remain (for non-empty writes).
    /// - `Err(Errno::Ebadf)` if no writers remain.
    /// - Atomic for writes `<= PIPE_BUF`: returns `Err(Errno::Eagain)` if `available() < src.len()`.
    /// - Non-atomic for writes `> PIPE_BUF`: returns `Err(Errno::Eagain)` if full, else writes `min(src.len(), available())`.
    pub fn write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if src.is_empty() {
            return if self.writers == 0 {
                Err(Errno::Ebadf)
            } else {
                Ok(0)
            };
        }
        if self.readers == 0 {
            return Err(Errno::Epipe);
        }
        if self.writers == 0 {
            return Err(Errno::Ebadf);
        }
        let avail = self.available();
        if avail == 0 || (src.len() <= PIPE_BUF && src.len() > avail) {
            return Err(Errno::Eagain);
        }
        let take = src.len().min(avail);
        for &byte in src.iter().take(take) {
            if let Some(slot) = self.data.get_mut(self.write_pos) {
                *slot = byte;
            }
            self.write_pos = self.write_pos.saturating_add(1) & PIPE_BUF_MASK;
            self.len = self.len.saturating_add(1);
        }
        Ok(take)
    }

    /// Reads bytes from the pipe ring buffer in FIFO order.
    ///
    /// Matches POSIX / Linux `fs/pipe.c` semantics:
    /// - `Ok(0)` immediately if `dst` is empty (zero-length read never blocks or fails with `Eagain`).
    /// - Buffered unread bytes are always drained before reporting EOF:
    /// - `Ok(n)` with `n > 0` if buffered bytes were copied into `dst`.
    /// - `Ok(0)` if the buffer is empty and no writers remain (EOF).
    /// - `Err(Errno::Eagain)` if the buffer is empty and writers remain.
    pub fn read(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.len == 0 {
            if self.writers == 0 {
                return Ok(0);
            }
            return Err(Errno::Eagain);
        }
        let take = dst.len().min(self.len);
        for slot in dst.iter_mut().take(take) {
            if let Some(&byte) = self.data.get(self.read_pos) {
                *slot = byte;
            }
            self.read_pos = self.read_pos.saturating_add(1) & PIPE_BUF_MASK;
            self.len = self.len.saturating_sub(1);
        }
        Ok(take)
    }

    /// Verifies ring buffer bounds and cursor consistency invariants.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > PIPE_BUF_SIZE {
            return Err(Errno::Einval);
        }
        if self.read_pos >= PIPE_BUF_SIZE || self.write_pos >= PIPE_BUF_SIZE {
            return Err(Errno::Einval);
        }
        let expected_write = self.read_pos.wrapping_add(self.len) & PIPE_BUF_MASK;
        if expected_write != self.write_pos {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the deterministic logical state of this pipe into `hasher`.
    ///
    /// Hashes reference counts, cursors, buffered length, and active unread bytes
    /// in FIFO order (ignoring stale already-read ring slots).
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.readers);
        hasher.write_u32(self.writers);
        hasher.write_u64(u64::try_from(self.read_pos).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.write_pos).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        let mut cursor = self.read_pos;
        let mut remaining = self.len;
        while remaining > 0 {
            if let Some(&byte) = self.data.get(cursor) {
                hasher.write_bytes(slice::from_ref(&byte));
            }
            cursor = cursor.saturating_add(1) & PIPE_BUF_MASK;
            remaining = remaining.saturating_sub(1);
        }
    }
}

/// Fixed-capacity generational arena managing anonymous [`Pipe`] instances.
#[derive(Debug)]
pub struct PipeArena<const N: usize = MAX_PIPES> {
    pipes: Arena<Pipe, N>,
}

impl<const N: usize> Default for PipeArena<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PipeArena<N> {
    /// Creates an empty fixed-capacity pipe arena.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pipes: Arena::new(),
        }
    }

    /// Number of currently live pipes in the arena.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.pipes.len()
    }

    /// Returns `true` when no live pipes exist in the arena.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pipes.is_empty()
    }

    /// Maximum number of concurrent pipes supported by this arena.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.pipes.capacity()
    }

    /// Allocates a new anonymous pipe with 1 reader and 1 writer.
    pub fn create_pipe(&mut self) -> Result<GenId<Pipe>, Errno> {
        self.pipes.insert(Pipe::new())
    }

    /// Looks up a pipe by generational handle.
    #[must_use]
    pub fn get(&self, id: GenId<Pipe>) -> Option<&Pipe> {
        self.pipes.get(id)
    }

    /// Looks up a pipe mutably by generational handle.
    #[must_use]
    pub fn get_mut(&mut self, id: GenId<Pipe>) -> Option<&mut Pipe> {
        self.pipes.get_mut(id)
    }

    /// Writes bytes to the pipe identified by `id`, returning `Ebadf` on stale handles.
    pub fn write(&mut self, id: GenId<Pipe>, src: &[u8]) -> Result<usize, Errno> {
        let pipe = self.pipes.get_mut(id).ok_or(Errno::Ebadf)?;
        pipe.write(src)
    }

    /// Reads bytes from the pipe identified by `id`, returning `Ebadf` on stale handles.
    pub fn read(&mut self, id: GenId<Pipe>, dst: &mut [u8]) -> Result<usize, Errno> {
        let pipe = self.pipes.get_mut(id).ok_or(Errno::Ebadf)?;
        pipe.read(dst)
    }

    /// Closes one read end of `id`, reclaiming the slot if both ends are now closed.
    pub fn close_read(&mut self, id: GenId<Pipe>) -> Result<(), Errno> {
        let should_reclaim = {
            let pipe = self.pipes.get_mut(id).ok_or(Errno::Ebadf)?;
            pipe.close_read();
            pipe.is_closed()
        };
        if should_reclaim {
            let _ = self.pipes.remove(id);
        }
        Ok(())
    }

    /// Closes one write end of `id`, reclaiming the slot if both ends are now closed.
    pub fn close_write(&mut self, id: GenId<Pipe>) -> Result<(), Errno> {
        let should_reclaim = {
            let pipe = self.pipes.get_mut(id).ok_or(Errno::Ebadf)?;
            pipe.close_write();
            pipe.is_closed()
        };
        if should_reclaim {
            let _ = self.pipes.remove(id);
        }
        Ok(())
    }

    /// Removes and returns a pipe unconditionally, bumping its slot generation.
    pub fn remove(&mut self, id: GenId<Pipe>) -> Option<Pipe> {
        self.pipes.remove(id)
    }

    /// Verifies invariants for every live pipe in the arena.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (_id, pipe) in self.pipes.iter() {
            pipe.verify_invariants()?;
        }
        Ok(())
    }

    /// Deterministically hashes all live pipes in canonical slot-index order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.pipes.len()).unwrap_or(0));
        for (id, pipe) in self.pipes.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            pipe.hash_state(hasher);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_empty_eagain() {
        let mut p = Pipe::new();
        let mut out = [0u8; 16];
        assert_eq!(p.read(&mut out), Err(Errno::Eagain));
        assert_eq!(p.write(b"hello-pipe"), Ok(10));
        assert_eq!(p.len(), 10);
        assert_eq!(p.read(&mut out), Ok(10));
        assert_eq!(out.get(..10), Some(b"hello-pipe".as_slice()));
        assert!(p.is_empty());
        assert_eq!(p.read(&mut out), Err(Errno::Eagain));
        assert_eq!(p.verify_invariants(), Ok(()));
    }

    #[test]
    fn full_buffer_returns_eagain_and_enforces_pipe_buf_atomicity() {
        let mut p = Pipe::new();
        let atomic_full = [0xABu8; PIPE_BUF];
        let oversized = [0xEEu8; PIPE_BUF + 1];
        let half = [0xCDu8; 200];

        assert_eq!(p.write(&half), Ok(200));
        // Only 56 bytes remain: a write <= PIPE_BUF must fail atomically with EAGAIN.
        assert_eq!(p.write(&atomic_full), Err(Errno::Eagain));
        assert_eq!(p.len(), 200);
        // A write > PIPE_BUF is non-atomic and writes the remaining 56 bytes.
        assert_eq!(p.write(&oversized), Ok(PIPE_BUF_SIZE.saturating_sub(200)));
        assert!(p.is_full());
        assert_eq!(p.available(), 0);
        assert_eq!(p.write(b"overflow"), Err(Errno::Eagain));
        assert_eq!(p.verify_invariants(), Ok(()));

        // Zero-length write on an open pipe succeeds without EAGAIN.
        assert_eq!(p.write(b""), Ok(0));
    }

    #[test]
    fn wrap_around_preserves_fifo_order_and_invariants() {
        let mut p = Pipe::new();
        let seed = [0x11u8; 180];
        let mut sink = [0u8; 180];

        // Advance both cursors into the second half of the ring.
        assert_eq!(p.write(&seed), Ok(180));
        assert_eq!(p.read(&mut sink), Ok(180));
        assert_eq!(p.verify_invariants(), Ok(()));

        // Write 256 bytes across the wrap boundary (read_pos == write_pos when full).
        let mut pattern = [0u8; PIPE_BUF_SIZE];
        for (idx, slot) in pattern.iter_mut().enumerate() {
            *slot = u8::try_from(idx & 0xFF).unwrap_or(0);
        }
        assert_eq!(p.write(&pattern), Ok(PIPE_BUF_SIZE));
        assert!(p.is_full());
        assert_eq!(p.verify_invariants(), Ok(()));

        // Drain in two chunks to exercise read-side wrap-around.
        let mut first = [0u8; 100];
        let mut second = [0u8; 156];
        assert_eq!(p.read(&mut first), Ok(100));
        assert_eq!(p.verify_invariants(), Ok(()));
        assert_eq!(p.read(&mut second), Ok(156));
        assert_eq!(p.verify_invariants(), Ok(()));

        assert_eq!(first.as_slice(), pattern.get(..100).unwrap_or(&[]));
        assert_eq!(second.as_slice(), pattern.get(100..).unwrap_or(&[]));
        assert!(p.is_empty());
    }

    #[test]
    fn broken_pipe_epipe_and_write_after_close_write() {
        let mut p = Pipe::new();
        p.close_read();
        assert_eq!(p.readers(), 0);
        assert_eq!(p.write(b"x"), Err(Errno::Epipe));
        assert_eq!(p.verify_invariants(), Ok(()));

        // Closing all writers with readers open yields Ebadf on write.
        let mut p2 = Pipe::new();
        p2.close_write();
        assert_eq!(p2.writers(), 0);
        assert_eq!(p2.write(b"x"), Err(Errno::Ebadf));
        assert_eq!(p2.verify_invariants(), Ok(()));
    }

    #[test]
    fn eof_drains_buffered_data_before_returning_zero() {
        let mut p = Pipe::new();
        assert_eq!(p.write(b"tail"), Ok(4));
        p.close_write();
        assert_eq!(p.writers(), 0);

        let mut out = [0u8; 16];
        assert_eq!(p.read(&mut out), Ok(4));
        assert_eq!(out.get(..4), Some(b"tail".as_slice()));
        assert_eq!(p.read(&mut out), Ok(0));
        assert_eq!(p.verify_invariants(), Ok(()));
    }

    #[test]
    fn arena_close_ordering_and_stale_handle_rejection() {
        let mut arena: PipeArena<2> = PipeArena::new();
        let p1 = arena.create_pipe();
        let p2 = arena.create_pipe();
        assert!(p1.is_ok());
        assert!(p2.is_ok());
        assert_eq!(arena.create_pipe(), Err(Errno::Enomem));

        if let (Ok(id1), Ok(id2)) = (p1, p2) {
            // Order A: close write first, drain, then close read -> reclaimed.
            assert_eq!(arena.write(id1, b"abc"), Ok(3));
            assert_eq!(arena.close_write(id1), Ok(()));
            assert_eq!(arena.len(), 2);
            let mut buf = [0u8; 8];
            assert_eq!(arena.read(id1, &mut buf), Ok(3));
            assert_eq!(arena.read(id1, &mut buf), Ok(0));
            assert_eq!(arena.close_read(id1), Ok(()));
            assert_eq!(arena.len(), 1);
            assert_eq!(arena.read(id1, &mut buf), Err(Errno::Ebadf));

            // Order B: close read first (writes return Epipe), then close write -> reclaimed.
            assert_eq!(arena.close_read(id2), Ok(()));
            assert_eq!(arena.write(id2, b"nope"), Err(Errno::Epipe));
            assert_eq!(arena.close_write(id2), Ok(()));
            assert!(arena.is_empty());
            assert_eq!(arena.write(id2, b"nope"), Err(Errno::Ebadf));

            // Re-allocation reuses slot 0 with bumped generation; old handle stays stale.
            let p3 = arena.create_pipe();
            assert!(p3.is_ok());
            if let Ok(id3) = p3 {
                assert_eq!(id3.index(), id1.index());
                assert_ne!(id3.generation(), id1.generation());
                assert_eq!(arena.read(id1, &mut buf), Err(Errno::Ebadf));
            }
            assert_eq!(arena.verify_invariants(), Ok(()));
        }
    }

    #[test]
    fn hash_state_is_deterministic_and_sensitive() {
        let mut a: PipeArena<4> = PipeArena::new();
        let mut b: PipeArena<4> = PipeArena::new();

        if let (Ok(id_a), Ok(id_b)) = (a.create_pipe(), b.create_pipe()) {
            assert_eq!(a.write(id_a, b"ferrux-ipc"), Ok(10));
            assert_eq!(b.write(id_b, b"ferrux-ipc"), Ok(10));

            let mut ha = DeterministicHasher::new();
            let mut hb = DeterministicHasher::new();
            a.hash_state(&mut ha);
            b.hash_state(&mut hb);
            assert_eq!(ha.finish(), hb.finish());

            assert_eq!(b.write(id_b, b"!"), Ok(1));
            let mut hb2 = DeterministicHasher::new();
            b.hash_state(&mut hb2);
            assert_ne!(ha.finish(), hb2.finish());
        }
    }
}
