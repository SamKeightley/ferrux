// SPDX-License-Identifier: GPL-2.0-only
//! IDA allocator matching Linux `ida_alloc_range` / `ida_free`.
//!
//! IDs are bits in a caller-owned bitmap. Linux stores those bits in XArray
//! chunks; this slice keeps one bitmap and the same inclusive range contract.

use crate::bitmap::BitmapMut;
use crate::bits::Word;
use crate::errno::Errno;

/// IDA handle over a caller-owned bitmap.
#[derive(Debug)]
pub struct Ida<'a> {
    bits: BitmapMut<'a>,
}

fn clamp_max(max: u32) -> u32 {
    if max > i32::MAX as u32 {
        i32::MAX as u32
    } else {
        max
    }
}

impl<'a> Ida<'a> {
    /// Linux `ida_init`. `nbits` is the number of allocatable IDs.
    pub fn new(words: &'a mut [Word], nbits: usize) -> Result<Self, Errno> {
        let mut bits = BitmapMut::new(words, nbits)?;
        bits.zero();
        Ok(Self { bits })
    }

    /// Linux `ida_is_empty`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bits.as_bitmap().empty()
    }

    /// Linux `ida_alloc_range`. `min` and `max` are inclusive.
    pub fn alloc_range(&mut self, min: u32, max: u32) -> Result<u32, Errno> {
        let max = clamp_max(max);
        if min > max {
            return Err(Errno::Nospc);
        }
        let nbits = self.bits.nbits();
        let start = usize::try_from(min).map_err(|_| Errno::Nospc)?;
        if start >= nbits {
            return Err(Errno::Nospc);
        }
        let found = self.bits.as_bitmap().find_next_zero_bit(start);
        let limit = usize::try_from(max).unwrap_or(usize::MAX);
        if found >= nbits || found > limit {
            return Err(Errno::Nospc);
        }
        let id = u32::try_from(found).map_err(|_| Errno::Nospc)?;
        self.bits.set_bit(found)?;
        Ok(id)
    }

    /// Linux `ida_alloc`.
    pub fn alloc(&mut self) -> Result<u32, Errno> {
        self.alloc_range(0, u32::MAX)
    }

    /// Linux `ida_alloc_min`.
    pub fn alloc_min(&mut self, min: u32) -> Result<u32, Errno> {
        self.alloc_range(min, u32::MAX)
    }

    /// Linux `ida_alloc_max`.
    pub fn alloc_max(&mut self, max: u32) -> Result<u32, Errno> {
        self.alloc_range(0, max)
    }

    /// Linux `ida_free`. Freeing an unused ID is a no-op.
    pub fn free(&mut self, id: u32) -> Result<(), Errno> {
        let bit = usize::try_from(id).map_err(|_| Errno::Inval)?;
        if bit >= self.bits.nbits() {
            return Ok(());
        }
        if self.bits.as_bitmap().test_bit(bit) {
            self.bits.clear_bit(bit)?;
        }
        Ok(())
    }

    /// Linux `ida_find_first_range`. Returns `ENOENT` when no used ID is in range.
    pub fn find_first_range(&self, min: u32, max: u32) -> Result<u32, Errno> {
        let max = clamp_max(max);
        if min > max {
            return Err(Errno::Noent);
        }
        let start = usize::try_from(min).map_err(|_| Errno::Noent)?;
        let found = self.bits.as_bitmap().find_next_bit(start);
        let limit = usize::try_from(max).unwrap_or(usize::MAX);
        if found >= self.bits.nbits() || found > limit {
            return Err(Errno::Noent);
        }
        u32::try_from(found).map_err(|_| Errno::Noent)
    }

    /// Linux `ida_exists`.
    #[must_use]
    pub fn exists(&self, id: u32) -> bool {
        self.find_first_range(id, id).is_ok()
    }

    /// Linux `ida_find_first`.
    pub fn find_first(&self) -> Result<u32, Errno> {
        self.find_first_range(0, u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_reuses_lowest_free_id() {
        let mut words = [0u64; 2];
        let mut ida = Ida::new(&mut words, 70).unwrap();
        assert!(ida.is_empty());
        assert_eq!(ida.alloc().unwrap(), 0);
        assert_eq!(ida.alloc().unwrap(), 1);
        assert_eq!(ida.alloc_min(10).unwrap(), 10);
        assert!(ida.exists(1));
        assert!(!ida.exists(2));
        ida.free(0).unwrap();
        assert_eq!(ida.alloc().unwrap(), 0);
        assert_eq!(ida.find_first().unwrap(), 0);
        assert_eq!(ida.find_first_range(2, 20).unwrap(), 10);
    }

    #[test]
    fn range_limits_and_full_bitmap() {
        let mut words = [0u64; 1];
        let mut ida = Ida::new(&mut words, 4).unwrap();
        assert_eq!(ida.alloc_range(1, 2).unwrap(), 1);
        assert_eq!(ida.alloc_range(1, 2).unwrap(), 2);
        assert_eq!(ida.alloc_range(1, 2).unwrap_err(), Errno::Nospc);
        assert_eq!(ida.alloc_max(0).unwrap(), 0);
        assert_eq!(ida.alloc().unwrap(), 3);
        assert_eq!(ida.alloc().unwrap_err(), Errno::Nospc);
        assert_eq!(ida.find_first_range(4, 8).unwrap_err(), Errno::Noent);
        ida.free(2).unwrap();
        assert!(!ida.exists(2));
        assert_eq!(ida.alloc_range(1, 2).unwrap(), 2);
    }
}
