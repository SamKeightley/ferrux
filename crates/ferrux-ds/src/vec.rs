// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-capacity deterministic vectors (`FixedVec` and `Copy`-specialized `InlineVec`).

use ferrux_types::{DeterministicHasher, Errno, HashState, InvariantError, VerifyInvariants};

/// Bounded append-only / stack vector supporting non-`Copy` types without heap allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedVec<T, const N: usize> {
    slots: [Option<T>; N],
    len: usize,
}

impl<T, const N: usize> Default for FixedVec<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> FixedVec<T, N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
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
    pub const fn capacity(&self) -> usize {
        N
    }

    pub fn push(&mut self, value: T) -> Result<(), Errno> {
        let slot = self.slots.get_mut(self.len).ok_or(Errno::Enospc)?;
        *slot = Some(value);
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        let last_idx = self.len.checked_sub(1)?;
        let val = self.slots.get_mut(last_idx)?.take()?;
        self.len = last_idx;
        Some(val)
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len {
            return None;
        }
        self.slots.get(index)?.as_ref()
    }

    #[must_use]
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len {
            return None;
        }
        self.slots.get_mut(index)?.as_mut()
    }

    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.len = 0;
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().take(self.len).filter_map(Option::as_ref)
    }
}

impl<T: HashState, const N: usize> HashState for FixedVec<T, N> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_usize(self.len);
        for item in self.iter() {
            item.hash_state(h);
        }
    }
}

impl<T, const N: usize> VerifyInvariants for FixedVec<T, N> {
    fn verify_invariants(&self) -> Result<(), InvariantError> {
        if self.len > N {
            return Err(InvariantError::new(
                "ferrux-ds::FixedVec",
                Errno::Einval,
                "len exceeds capacity",
            ));
        }
        for (idx, slot) in self.slots.iter().enumerate() {
            let expected_some = idx < self.len;
            if slot.is_some() != expected_some {
                return Err(InvariantError::new(
                    "ferrux-ds::FixedVec",
                    Errno::Einval,
                    "non-contiguous slot occupancy",
                ));
            }
        }
        Ok(())
    }
}

/// Contiguous slice-backed bounded vector for `Copy + Default` types.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct InlineVec<T: Copy, const N: usize> {
    buf: [T; N],
    len: usize,
}

impl<T: Copy + Default, const N: usize> Default for InlineVec<T, N> {
    fn default() -> Self {
        Self::new_default()
    }
}

impl<T: Copy, const N: usize> InlineVec<T, N> {
    #[must_use]
    pub const fn new(fill: T) -> Self {
        Self {
            buf: [fill; N],
            len: 0,
        }
    }

    #[must_use]
    pub fn new_default() -> Self
    where
        T: Default,
    {
        Self::new(T::default())
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        self.buf.get_mut(..self.len).unwrap_or(&mut [])
    }

    pub fn push(&mut self, value: T) -> Result<(), Errno> {
        let slot = self.buf.get_mut(self.len).ok_or(Errno::Enospc)?;
        *slot = value;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        let last_idx = self.len.checked_sub(1)?;
        let val = *self.buf.get(last_idx)?;
        self.len = last_idx;
        Some(val)
    }

    pub fn truncate(&mut self, new_len: usize) {
        if new_len < self.len {
            self.len = new_len;
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl<T: Copy + HashState, const N: usize> HashState for InlineVec<T, N> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_usize(self.len);
        for item in self.as_slice() {
            item.hash_state(h);
        }
    }
}

impl<T: Copy, const N: usize> VerifyInvariants for InlineVec<T, N> {
    fn verify_invariants(&self) -> Result<(), InvariantError> {
        if self.len > N {
            return Err(InvariantError::new(
                "ferrux-ds::InlineVec",
                Errno::Einval,
                "len exceeds capacity",
            ));
        }
        Ok(())
    }
}
