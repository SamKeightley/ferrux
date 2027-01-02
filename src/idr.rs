// SPDX-License-Identifier: GPL-2.0-only
//! IDR allocator matching Linux `lib/idr.c` on top of XArray.
//!
//! IDs are stored at `id - base`. `idr_alloc` uses an exclusive end, matching
//! the C API; `end == 0` means `INT_MAX` inclusive.

use crate::errno::Errno;
use crate::xarray::{XArray, XaLimit, XaNode};

/// IDR handle with a base offset and cyclic cursor.
#[derive(Debug)]
pub struct Idr<'a, T> {
    xa: XArray<'a, T>,
    base: u32,
    next: u32,
}

fn inclusive_max(end: u32) -> u32 {
    if end == 0 { i32::MAX as u32 } else { end - 1 }
}

impl<'a, T> Idr<'a, T> {
    /// Linux `idr_init`.
    pub fn new(nodes: &'a mut [XaNode<T>]) -> Self {
        Self::with_base(nodes, 0)
    }

    /// Linux `idr_init_base`.
    pub fn with_base(nodes: &'a mut [XaNode<T>], base: u32) -> Self {
        Self {
            xa: XArray::new(nodes),
            base,
            next: 0,
        }
    }

    /// Linux `idr_is_empty`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.xa.is_empty()
    }

    /// Linux `idr_get_cursor`.
    #[must_use]
    pub const fn cursor(&self) -> u32 {
        self.next
    }

    /// Linux `idr_find`.
    #[must_use]
    pub fn find(&self, id: u32) -> Option<&T> {
        let index = id.checked_sub(self.base)?;
        self.xa.load(u64::from(index))
    }

    /// Linux `idr_remove`.
    pub fn remove(&mut self, id: u32) -> Result<Option<T>, Errno> {
        let Some(index) = id.checked_sub(self.base) else {
            return Ok(None);
        };
        self.xa.erase(u64::from(index))
    }

    /// Linux `idr_replace`. Returns the previous value, or `None` if missing.
    pub fn replace(&mut self, id: u32, entry: T) -> Result<Option<T>, Errno> {
        let Some(index) = id.checked_sub(self.base) else {
            return Ok(None);
        };
        if self.xa.load(u64::from(index)).is_none() {
            return Ok(None);
        }
        self.xa.store(u64::from(index), Some(entry))
    }

    /// Linux `idr_alloc`. `end` is exclusive; `0` means `INT_MAX` inclusive.
    pub fn alloc(&mut self, entry: T, start: u32, end: u32) -> Result<u32, Errno> {
        let max = inclusive_max(end);
        if start > max || max < self.base {
            return Err(Errno::Nospc);
        }
        let min = start.saturating_sub(self.base);
        let max_index = max - self.base;
        match self.xa.alloc(
            entry,
            XaLimit {
                min,
                max: max_index,
            },
        ) {
            Ok(index) => index.checked_add(self.base).ok_or(Errno::Overflow),
            Err(Errno::Busy) => Err(Errno::Nospc),
            Err(err) => Err(err),
        }
    }

    /// Linux `idr_alloc_cyclic`.
    pub fn alloc_cyclic(&mut self, entry: T, start: u32, end: u32) -> Result<u32, Errno> {
        let max = inclusive_max(end);
        if start > max || max < self.base {
            return Err(Errno::Nospc);
        }
        let min = start.saturating_sub(self.base);
        let max_index = max - self.base;
        let mut next = self.next.saturating_sub(self.base);
        if self.next < start {
            next = min;
        }
        match self.xa.alloc_cyclic(
            entry,
            XaLimit {
                min,
                max: max_index,
            },
            &mut next,
        ) {
            Ok((index, _)) => {
                let id = index.checked_add(self.base).ok_or(Errno::Overflow)?;
                self.next = id.saturating_add(1);
                Ok(id)
            }
            Err(Errno::Busy) => Err(Errno::Nospc),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena() -> [XaNode<u32>; 16] {
        core::array::from_fn(|_| XaNode::vacant())
    }

    #[test]
    fn alloc_find_remove_replace() {
        let mut nodes = arena();
        let mut idr = Idr::new(&mut nodes);
        assert!(idr.is_empty());
        assert_eq!(idr.alloc(10, 0, 4).unwrap(), 0);
        assert_eq!(idr.alloc(20, 0, 4).unwrap(), 1);
        assert_eq!(idr.find(1), Some(&20));
        assert_eq!(idr.replace(1, 21).unwrap(), Some(20));
        assert_eq!(idr.find(1), Some(&21));
        assert_eq!(idr.remove(0).unwrap(), Some(10));
        assert_eq!(idr.find(0), None);
        assert_eq!(idr.alloc(30, 0, 4).unwrap(), 0);
        assert_eq!(idr.replace(9, 1).unwrap(), None);
    }

    #[test]
    fn alloc_respects_range_and_base() {
        let mut nodes = arena();
        let mut idr = Idr::with_base(&mut nodes, 5);
        assert_eq!(idr.alloc(1, 5, 7).unwrap(), 5);
        assert_eq!(idr.alloc(2, 5, 7).unwrap(), 6);
        assert_eq!(idr.alloc(3, 5, 7).unwrap_err(), Errno::Nospc);
        assert_eq!(idr.find(5), Some(&1));
        assert_eq!(idr.find(4), None);
    }

    #[test]
    fn cyclic_wraps_to_start() {
        let mut nodes = arena();
        let mut idr = Idr::new(&mut nodes);
        assert_eq!(idr.alloc_cyclic(1, 0, 3).unwrap(), 0);
        assert_eq!(idr.alloc_cyclic(2, 0, 3).unwrap(), 1);
        assert_eq!(idr.alloc_cyclic(3, 0, 3).unwrap(), 2);
        assert_eq!(idr.cursor(), 3);
        idr.remove(1).unwrap();
        assert_eq!(idr.alloc_cyclic(4, 0, 3).unwrap(), 1);
        assert_eq!(idr.find(1), Some(&4));
    }

    #[test]
    fn alloc_rejects_max_below_base_and_handles_end_zero() {
        let mut nodes = arena();
        let mut idr = Idr::with_base(&mut nodes, 10);
        assert_eq!(idr.alloc(1, 0, 5).unwrap_err(), Errno::Nospc);
        assert_eq!(idr.alloc(1, 0, 10).unwrap_err(), Errno::Nospc);
        assert_eq!(idr.alloc_cyclic(1, 0, 5).unwrap_err(), Errno::Nospc);
        assert_eq!(idr.alloc_cyclic(1, 0, 10).unwrap_err(), Errno::Nospc);
        assert!(idr.is_empty());

        // start < base <= max allocates starting at base.
        assert_eq!(idr.alloc(1, 0, 11).unwrap(), 10);
        assert_eq!(idr.alloc(2, 0, 11).unwrap_err(), Errno::Nospc);

        // end == 0 means INT_MAX inclusive.
        let mut nodes2 = arena();
        let mut high = Idr::with_base(&mut nodes2, (i32::MAX as u32) + 1);
        assert_eq!(high.alloc(1, 0, 0).unwrap_err(), Errno::Nospc);
        assert_eq!(high.alloc_cyclic(1, 0, 0).unwrap_err(), Errno::Nospc);

        let mut nodes3 = arena();
        let mut at_max = Idr::with_base(&mut nodes3, i32::MAX as u32);
        assert_eq!(at_max.alloc(7, 0, 0).unwrap(), i32::MAX as u32);
        assert_eq!(at_max.alloc(8, 0, 0).unwrap_err(), Errno::Nospc);
    }
}
