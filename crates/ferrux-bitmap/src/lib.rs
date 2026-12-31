//! Deterministic, zero-allocation fixed-capacity bitmap allocator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A fixed-capacity bitmap allocator holding `WORDS * 64` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bitmap<const WORDS: usize> {
    words: [u64; WORDS],
}

impl<const WORDS: usize> Default for Bitmap<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize> Bitmap<WORDS> {
    /// Creates an empty bitmap with all bits cleared (`0`).
    #[must_use]
    pub const fn new() -> Self {
        Self { words: [0; WORDS] }
    }

    /// Returns the total bit capacity (`WORDS * 64`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        WORDS.saturating_mul(64)
    }

    /// Returns the number of allocated (`1`) bits.
    #[must_use]
    pub fn count_ones(&self) -> usize {
        let mut total: usize = 0;
        for &word in &self.words {
            total = total.saturating_add(word.count_ones() as usize);
        }
        total
    }

    /// Returns the number of free (`0`) bits.
    #[must_use]
    pub fn count_zeros(&self) -> usize {
        self.capacity().saturating_sub(self.count_ones())
    }

    /// Clears every bit back to `0`.
    pub fn clear_all(&mut self) {
        self.words = [0; WORDS];
    }

    /// Returns the state of `bit`, or `None` if out of bounds.
    #[must_use]
    pub fn get(&self, bit: usize) -> Option<bool> {
        let word = self.words.get(bit / 64)?;
        Some(((*word) & (1u64 << (bit % 64))) != 0)
    }

    /// Sets `bit` to `1`, returning [`Errno::Einval`] if out of bounds.
    pub fn set(&mut self, bit: usize) -> Result<(), Errno> {
        let word = self.words.get_mut(bit / 64).ok_or(Errno::Einval)?;
        *word |= 1u64 << (bit % 64);
        Ok(())
    }

    /// Clears `bit` to `0`, returning [`Errno::Einval`] if out of bounds.
    pub fn clear(&mut self, bit: usize) -> Result<(), Errno> {
        let word = self.words.get_mut(bit / 64).ok_or(Errno::Einval)?;
        *word &= !(1u64 << (bit % 64));
        Ok(())
    }

    /// Finds the index of the lowest free (`0`) bit, if any.
    #[must_use]
    pub fn find_first_zero(&self) -> Option<usize> {
        for (word_idx, &word) in self.words.iter().enumerate() {
            if word != u64::MAX {
                let bit_offset = (!word).trailing_zeros() as usize;
                return word_idx.checked_mul(64)?.checked_add(bit_offset);
            }
        }
        None
    }

    /// Finds the lowest starting index of `count` contiguous free (`0`) bits.
    #[must_use]
    pub fn find_contiguous_zeros(&self, count: usize) -> Option<usize> {
        if count == 0 || count > self.capacity() {
            return None;
        }

        let mut run_start: usize = 0;
        let mut run_len: usize = 0;

        for (word_idx, &word) in self.words.iter().enumerate() {
            if word == u64::MAX {
                run_len = 0;
                continue;
            }
            let base = word_idx.checked_mul(64)?;
            if word == 0 {
                if run_len == 0 {
                    run_start = base;
                }
                run_len = run_len.saturating_add(64);
                if run_len >= count {
                    return Some(run_start);
                }
                continue;
            }
            for bit_offset in 0..64usize {
                if (word & (1u64 << bit_offset)) == 0 {
                    if run_len == 0 {
                        run_start = base.checked_add(bit_offset)?;
                    }
                    run_len = run_len.saturating_add(1);
                    if run_len == count {
                        return Some(run_start);
                    }
                } else {
                    run_len = 0;
                }
            }
        }

        None
    }

    /// Allocates and returns the lowest free bit, or `None` when full.
    pub fn alloc(&mut self) -> Option<usize> {
        let bit = self.find_first_zero()?;
        self.set(bit).ok()?;
        Some(bit)
    }

    /// Allocates `count` contiguous free bits and returns the starting index.
    pub fn alloc_contiguous(&mut self, count: usize) -> Option<usize> {
        let start = self.find_contiguous_zeros(count)?;
        for offset in 0..count {
            let bit = start.checked_add(offset)?;
            self.set(bit).ok()?;
        }
        Some(start)
    }

    /// Frees an allocated bit, rejecting out-of-bounds or double-free with [`Errno::Einval`].
    pub fn free(&mut self, bit: usize) -> Result<(), Errno> {
        let word = self.words.get_mut(bit / 64).ok_or(Errno::Einval)?;
        let mask = 1u64 << (bit % 64);
        if (*word & mask) == 0 {
            return Err(Errno::Einval);
        }
        *word &= !mask;
        Ok(())
    }
}
