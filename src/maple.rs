// SPDX-License-Identifier: GPL-2.0-only
//! Bounded maple-tree range map matching Linux `mtree_store` / `load` / `erase`.
//!
//! This slice stores non-overlapping inclusive ranges in a caller-owned arena.
//! It does not implement RCU, gap allocation, or the full C node-type matrix.

use crate::errno::Errno;

/// One occupied inclusive range in a maple tree.
#[derive(Clone, Debug)]
pub struct MapleRange<T> {
    first: u64,
    last: u64,
    value: Option<T>,
}

impl<T> MapleRange<T> {
    /// Vacant arena slot.
    #[must_use]
    pub const fn vacant() -> Self {
        Self {
            first: 0,
            last: 0,
            value: None,
        }
    }

    fn occupied(&self) -> bool {
        self.value.is_some()
    }
}

/// Maple tree over a caller-owned range arena.
#[derive(Debug)]
pub struct MapleTree<'a, T> {
    ranges: &'a mut [MapleRange<T>],
}

impl<'a, T: Clone> MapleTree<'a, T> {
    /// Wrap an arena. Slots should start vacant.
    pub fn new(ranges: &'a mut [MapleRange<T>]) -> Self {
        Self { ranges }
    }

    /// Linux `mtree_empty`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.iter().all(|range| !range.occupied())
    }

    /// Linux `mtree_load`.
    #[must_use]
    pub fn load(&self, index: u64) -> Option<&T> {
        self.ranges.iter().find_map(|range| {
            if range.occupied() && range.first <= index && index <= range.last {
                range.value.as_ref()
            } else {
                None
            }
        })
    }

    /// Linux `mtree_store`.
    pub fn store(&mut self, index: u64, entry: T) -> Result<(), Errno> {
        self.store_range(index, index, entry)
    }

    /// Linux `mtree_store_range`. `last` is inclusive.
    pub fn store_range(&mut self, first: u64, last: u64, entry: T) -> Result<(), Errno> {
        if first > last {
            return Err(Errno::Inval);
        }
        self.punch_hole(first, last)?;
        self.insert_occupied(first, last, entry)
    }

    /// Linux `mtree_insert`.
    pub fn insert(&mut self, index: u64, entry: T) -> Result<(), Errno> {
        self.insert_range(index, index, entry)
    }

    /// Linux `mtree_insert_range`. Returns `EEXIST` if any index is occupied.
    pub fn insert_range(&mut self, first: u64, last: u64, entry: T) -> Result<(), Errno> {
        if first > last {
            return Err(Errno::Inval);
        }
        if self.overlaps(first, last) {
            return Err(Errno::Exist);
        }
        self.insert_occupied(first, last, entry)
    }

    /// Linux `mtree_erase`: remove the whole range containing `index`.
    pub fn erase(&mut self, index: u64) -> Option<T> {
        for range in self.ranges.iter_mut() {
            if range.occupied() && range.first <= index && index <= range.last {
                return range.value.take();
            }
        }
        None
    }

    fn overlaps(&self, first: u64, last: u64) -> bool {
        self.ranges
            .iter()
            .any(|range| range.occupied() && range.first <= last && first <= range.last)
    }

    fn punch_hole(&mut self, first: u64, last: u64) -> Result<(), Errno> {
        loop {
            let Some(index) = self
                .ranges
                .iter()
                .position(|range| range.occupied() && range.first <= last && first <= range.last)
            else {
                return Ok(());
            };
            let (old_first, old_last, value) = {
                let Some(range) = self.ranges.get_mut(index) else {
                    return Err(Errno::Inval);
                };
                let Some(value) = range.value.take() else {
                    return Err(Errno::Inval);
                };
                (range.first, range.last, value)
            };
            if old_first < first {
                self.insert_occupied(old_first, first.saturating_sub(1), value.clone())?;
            }
            if old_last > last {
                self.insert_occupied(last.saturating_add(1), old_last, value)?;
            }
        }
    }

    fn insert_occupied(&mut self, first: u64, last: u64, entry: T) -> Result<(), Errno> {
        for range in self.ranges.iter_mut() {
            if !range.occupied() {
                range.first = first;
                range.last = last;
                range.value = Some(entry);
                return Ok(());
            }
        }
        Err(Errno::Nomem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena() -> [MapleRange<u32>; 8] {
        core::array::from_fn(|_| MapleRange::vacant())
    }

    #[test]
    fn store_load_range_and_erase() {
        let mut slots = arena();
        let mut tree = MapleTree::new(&mut slots);
        assert!(tree.is_empty());
        tree.store_range(10, 20, 7).unwrap();
        assert_eq!(tree.load(10), Some(&7));
        assert_eq!(tree.load(15), Some(&7));
        assert_eq!(tree.load(20), Some(&7));
        assert_eq!(tree.load(9), None);
        assert_eq!(tree.load(21), None);
        assert_eq!(tree.erase(15), Some(7));
        assert_eq!(tree.load(10), None);
        assert!(tree.is_empty());
        assert_eq!(tree.erase(15), None);
    }

    #[test]
    fn store_splits_and_overwrites_overlaps() {
        let mut slots = arena();
        let mut tree = MapleTree::new(&mut slots);
        tree.store_range(10, 20, 1).unwrap();
        tree.store_range(15, 25, 2).unwrap();
        assert_eq!(tree.load(12), Some(&1));
        assert_eq!(tree.load(15), Some(&2));
        assert_eq!(tree.load(20), Some(&2));
        assert_eq!(tree.load(25), Some(&2));
        tree.store(18, 3).unwrap();
        assert_eq!(tree.load(17), Some(&2));
        assert_eq!(tree.load(18), Some(&3));
        assert_eq!(tree.load(19), Some(&2));
    }

    #[test]
    fn insert_rejects_occupied_and_bad_range() {
        let mut slots = arena();
        let mut tree = MapleTree::new(&mut slots);
        tree.insert_range(0, 3, 9).unwrap();
        assert_eq!(tree.insert(2, 8).unwrap_err(), Errno::Exist);
        assert_eq!(tree.insert_range(3, 5, 8).unwrap_err(), Errno::Exist);
        tree.insert_range(4, 5, 8).unwrap();
        assert_eq!(tree.store_range(9, 8, 1).unwrap_err(), Errno::Inval);
        assert_eq!(tree.load(4), Some(&8));
    }

    #[test]
    fn exhausted_arena_returns_enomem() {
        let mut slots = [MapleRange::vacant()];
        let mut tree = MapleTree::new(&mut slots);
        tree.store_range(0, 1, 1).unwrap();
        assert_eq!(tree.store_range(4, 5, 2).unwrap_err(), Errno::Nomem);
    }
}
