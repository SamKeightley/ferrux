// SPDX-License-Identifier: GPL-2.0-only
//! Wraparound-safe bounded ring buffers (`RingBuf<T, N>` and `ByteRing<N>`).
//! Uses explicit branch-wrap modulo arithmetic (`idx + 1 == N => 0`) rather than
//! wrapping `u32 % N`, guaranteeing correctness for ANY capacity `N >= 1`.

use ferrux_types::{DeterministicHasher, Errno, HashState, InvariantError, VerifyInvariants};

/// Explicit behavior when pushing into a full [`RingBuf`] (no boolean traps).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum FullPolicy {
    /// Reject the new item with `Errno::Eagain` / `Errno::Enospc`.
    Reject,
    /// Evict and return the oldest item to make room, incrementing `dropped`.
    OverwriteOldest,
}

#[inline]
const fn advance_idx(idx: usize, cap: usize) -> usize {
    if cap == 0 {
        return 0;
    }
    match idx.checked_add(1) {
        Some(next) if next < cap => next,
        _ => 0,
    }
}

#[inline]
const fn offset_idx(head: usize, offset: usize, cap: usize) -> usize {
    if cap == 0 {
        return 0;
    }
    let rem = match cap.checked_sub(head) {
        Some(r) => r,
        None => 0,
    };
    if offset < rem {
        match head.checked_add(offset) {
            Some(v) => v,
            None => 0,
        }
    } else {
        match offset.checked_sub(rem) {
            Some(v) => v,
            None => 0,
        }
    }
}

/// Bounded FIFO ring buffer supporting both reject-on-full and overwrite-oldest policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingBuf<T, const N: usize> {
    slots: [Option<T>; N],
    head: usize,
    len: usize,
    dropped: u64,
}

impl<T, const N: usize> Default for RingBuf<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> RingBuf<T, N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            head: 0,
            len: 0,
            dropped: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[must_use]
    pub const fn free_space(&self) -> usize {
        N.saturating_sub(self.len)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Pushes `item` using the specified [`FullPolicy`].
    /// Returns `Ok(Some(evicted))` if `OverwriteOldest` evicted an older item.
    pub fn push_with_policy(&mut self, item: T, policy: FullPolicy) -> Result<Option<T>, Errno> {
        if N == 0 {
            return Err(Errno::Enospc);
        }
        if self.len == N {
            match policy {
                FullPolicy::Reject => return Err(Errno::Eagain),
                FullPolicy::OverwriteOldest => {
                    let evicted = self.pop();
                    self.dropped = self.dropped.saturating_add(1);
                    self.push(item)?;
                    return Ok(evicted);
                }
            }
        }
        self.push(item)?;
        Ok(None)
    }

    /// Pushes `item`, returning `Err(Errno::Eagain)` when full.
    pub fn push(&mut self, item: T) -> Result<(), Errno> {
        if N == 0 || self.len >= N {
            return Err(Errno::Eagain);
        }
        let tail = offset_idx(self.head, self.len, N);
        let slot = self.slots.get_mut(tail).ok_or(Errno::Eagain)?;
        *slot = Some(item);
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Pops the oldest item from the ring.
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 || N == 0 {
            return None;
        }
        let item = self.slots.get_mut(self.head)?.take()?;
        self.head = advance_idx(self.head, N);
        self.len = self.len.saturating_sub(1);
        Some(item)
    }

    #[must_use]
    pub fn peek(&self) -> Option<&T> {
        if self.len == 0 || N == 0 {
            return None;
        }
        self.slots.get(self.head)?.as_ref()
    }

    #[must_use]
    pub fn get(&self, offset: usize) -> Option<&T> {
        if offset >= self.len || N == 0 {
            return None;
        }
        let idx = offset_idx(self.head, offset, N);
        self.slots.get(idx)?.as_ref()
    }

    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.head = 0;
        self.len = 0;
    }

    /// Iterates live items strictly from oldest to newest.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        (0..self.len).filter_map(|off| self.get(off))
    }
}

impl<T: HashState, const N: usize> HashState for RingBuf<T, N> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_usize(self.len);
        h.write_u64(self.dropped);
        for item in self.iter() {
            item.hash_state(h);
        }
    }
}

impl<T, const N: usize> VerifyInvariants for RingBuf<T, N> {
    fn verify_invariants(&self) -> Result<(), InvariantError> {
        if self.len > N || (N > 0 && self.head >= N) || (N == 0 && self.head != 0) {
            return Err(InvariantError::new(
                "ferrux-ds::RingBuf",
                Errno::Einval,
                "invalid head or len",
            ));
        }
        let mut occupied: usize = 0;
        for slot in &self.slots {
            if slot.is_some() {
                occupied = occupied.saturating_add(1);
            }
        }
        if occupied != self.len {
            return Err(InvariantError::new(
                "ferrux-ds::RingBuf",
                Errno::Einval,
                "slot occupancy disagrees with len",
            ));
        }
        for off in 0..self.len {
            if self.get(off).is_none() {
                return Err(InvariantError::new(
                    "ferrux-ds::RingBuf",
                    Errno::Einval,
                    "hole in active ring span",
                ));
            }
        }
        Ok(())
    }
}

/// Bounded byte-stream ring buffer replacing hand-rolled pipe/UART/TTY/socket byte rings.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ByteRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> Default for ByteRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ByteRing<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[must_use]
    pub const fn free_space(&self) -> usize {
        N.saturating_sub(self.len)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    pub fn push_byte(&mut self, byte: u8) -> Result<(), Errno> {
        if N == 0 || self.len >= N {
            return Err(Errno::Eagain);
        }
        let tail = offset_idx(self.head, self.len, N);
        let slot = self.buf.get_mut(tail).ok_or(Errno::Eagain)?;
        *slot = byte;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    pub fn pop_byte(&mut self) -> Option<u8> {
        if self.len == 0 || N == 0 {
            return None;
        }
        let byte = *self.buf.get(self.head)?;
        self.head = advance_idx(self.head, N);
        self.len = self.len.saturating_sub(1);
        Some(byte)
    }

    /// Writes as many bytes as fit into the ring, returning the byte count written.
    pub fn write(&mut self, src: &[u8]) -> usize {
        let mut written: usize = 0;
        for &b in src {
            if self.push_byte(b).is_err() {
                break;
            }
            written = written.saturating_add(1);
        }
        written
    }

    /// Atomically writes all bytes of `src` or returns `Err(Errno::Eagain)` without mutating state.
    pub fn write_all(&mut self, src: &[u8]) -> Result<(), Errno> {
        if src.len() > self.free_space() {
            return Err(Errno::Eagain);
        }
        let _ = self.write(src);
        Ok(())
    }

    /// Reads up to `dst.len()` bytes from the ring, advancing `head`.
    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        let mut count: usize = 0;
        for slot in dst.iter_mut() {
            match self.pop_byte() {
                Some(b) => {
                    *slot = b;
                    count = count.saturating_add(1);
                }
                None => break,
            }
        }
        count
    }

    /// Copies up to `dst.len()` bytes from the ring without advancing `head`.
    pub fn peek(&self, dst: &mut [u8]) -> usize {
        let count = dst.len().min(self.len);
        for (off, slot) in dst.iter_mut().take(count).enumerate() {
            let idx = offset_idx(self.head, off, N);
            if let Some(&b) = self.buf.get(idx) {
                *slot = b;
            }
        }
        count
    }

    /// Discards up to `n` bytes from the front of the ring, returning how many were skipped.
    pub fn skip(&mut self, n: usize) -> usize {
        let count = n.min(self.len);
        for _ in 0..count {
            let _ = self.pop_byte();
        }
        count
    }
}

impl<const N: usize> HashState for ByteRing<N> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_usize(self.len);
        for off in 0..self.len {
            let idx = offset_idx(self.head, off, N);
            if let Some(&b) = self.buf.get(idx) {
                h.write_u8(b);
            }
        }
    }
}

impl<const N: usize> VerifyInvariants for ByteRing<N> {
    fn verify_invariants(&self) -> Result<(), InvariantError> {
        if self.len > N || (N > 0 && self.head >= N) || (N == 0 && self.head != 0) {
            return Err(InvariantError::new(
                "ferrux-ds::ByteRing",
                Errno::Einval,
                "invalid head or len",
            ));
        }
        Ok(())
    }
}
