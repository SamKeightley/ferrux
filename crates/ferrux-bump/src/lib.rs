//! Deterministic, zero-allocation fixed-capacity bump / arena allocator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed-capacity byte arena supporting aligned bump allocations and checkpoints.
#[derive(Debug, Clone, Copy)]
pub struct BumpArena<const N: usize> {
    buf: [u8; N],
    offset: usize,
    high_water: usize,
}

impl<const N: usize> Default for BumpArena<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BumpArena<N> {
    /// Creates an empty arena of capacity `N` bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            offset: 0,
            high_water: 0,
        }
    }

    /// Returns the total byte capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the number of bytes currently allocated.
    #[must_use]
    pub const fn used(&self) -> usize {
        self.offset
    }

    /// Returns the number of bytes remaining before capacity is exhausted.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        N.saturating_sub(self.offset)
    }

    /// Returns the peak number of bytes allocated since creation (preserved across [`Self::reset`]).
    #[must_use]
    pub const fn high_water(&self) -> usize {
        self.high_water
    }

    /// Resets the bump cursor to `0` while preserving [`Self::high_water`].
    pub const fn reset(&mut self) {
        self.offset = 0;
    }

    /// Reserves `size` bytes aligned to `align`, returning the starting byte offset.
    ///
    /// Rejects zero or non-power-of-two alignments with [`Errno::Einval`], and capacity
    /// exhaustion or arithmetic overflow with [`Errno::Enomem`].
    pub const fn alloc_layout(&mut self, size: usize, align: usize) -> Result<usize, Errno> {
        if align == 0 || !align.is_power_of_two() {
            return Err(Errno::Einval);
        }
        let mask = align.saturating_sub(1);
        let Some(padded) = self.offset.checked_add(mask) else {
            return Err(Errno::Enomem);
        };
        let aligned = padded & !mask;
        let Some(end) = aligned.checked_add(size) else {
            return Err(Errno::Enomem);
        };
        if end > N {
            return Err(Errno::Enomem);
        }
        self.offset = end;
        if end > self.high_water {
            self.high_water = end;
        }
        Ok(aligned)
    }

    /// Copies `data` into the arena and returns the starting byte offset.
    pub fn alloc_slice(&mut self, data: &[u8]) -> Result<usize, Errno> {
        let offset = self.alloc_layout(data.len(), 1)?;
        let end = offset.checked_add(data.len()).ok_or(Errno::Enomem)?;
        let dst = self.buf.get_mut(offset..end).ok_or(Errno::Enomem)?;
        dst.copy_from_slice(data);
        Ok(offset)
    }

    /// Returns an immutable slice of previously allocated bytes, or `None` if out of bounds.
    #[must_use]
    pub fn get_slice(&self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        if end > self.offset {
            return None;
        }
        self.buf.get(offset..end)
    }

    /// Captures the current bump offset for a future [`Self::rollback`].
    #[must_use]
    pub const fn checkpoint(&self) -> usize {
        self.offset
    }

    /// Rewinds the bump cursor to a prior `mark`, rejecting forward marks with [`Errno::Einval`].
    pub const fn rollback(&mut self, mark: usize) -> Result<(), Errno> {
        if mark > self.offset {
            return Err(Errno::Einval);
        }
        self.offset = mark;
        Ok(())
    }
}
