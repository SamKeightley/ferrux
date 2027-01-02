// SPDX-License-Identifier: GPL-2.0-only
//! Bounded maple-tree range map matching Linux `mtree_store` / `load` / `erase`.
//!
//! This slice stores non-overlapping inclusive ranges in a caller-owned arena
//! and allocates the lowest or highest fitting gap. Walk helpers match
//! `mt_find`, `mt_next`, and `mt_prev`. `destroy` drops every stored entry.
//! `dup` copies every range into an empty destination arena. It does not
//! implement RCU or the full C node-type matrix.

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

fn gap_last(start: u64, size: u64) -> Option<u64> {
    start.checked_add(size.checked_sub(1)?)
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
        if self.slots_after_store(first, last) > self.ranges.len() {
            return Err(Errno::Nomem);
        }
        self.punch_hole(first, last)?;
        self.insert_occupied(first, last, entry)
    }

    fn slots_after_store(&self, first: u64, last: u64) -> usize {
        let mut needed = 1usize;
        for range in self.ranges.iter() {
            if !range.occupied() {
                continue;
            }
            if range.last < first || range.first > last {
                needed += 1;
            } else if range.first < first && range.last > last {
                needed += 2;
            } else if range.first < first || range.last > last {
                needed += 1;
            }
        }
        needed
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

    /// Linux `mas_empty_area`: lowest start in `[min, max]` that fits `size`.
    pub fn empty_area(&self, min: u64, max: u64, size: u64) -> Result<u64, Errno> {
        Self::check_gap_args(min, max, size)?;
        let mut start = min;
        loop {
            let last = gap_last(start, size).ok_or(Errno::Busy)?;
            if last > max {
                return Err(Errno::Busy);
            }
            match self.overlap_end(start, last) {
                None => return Ok(start),
                Some(end) => {
                    start = end.checked_add(1).ok_or(Errno::Busy)?;
                }
            }
        }
    }

    /// Linux `mas_empty_area_rev`: highest start in `[min, max]` that fits `size`.
    pub fn empty_area_rev(&self, min: u64, max: u64, size: u64) -> Result<u64, Errno> {
        Self::check_gap_args(min, max, size)?;
        let mut last = max;
        loop {
            let start = last.checked_sub(size - 1).ok_or(Errno::Busy)?;
            if start < min {
                return Err(Errno::Busy);
            }
            match self.overlap_start(start, last) {
                None => return Ok(start),
                Some(begin) => {
                    last = begin.checked_sub(1).ok_or(Errno::Busy)?;
                }
            }
        }
    }

    /// Linux `mtree_alloc_range`: store `entry` in the lowest fitting gap.
    pub fn alloc_range(&mut self, entry: T, size: u64, min: u64, max: u64) -> Result<u64, Errno> {
        let start = self.empty_area(min, max, size)?;
        let last = gap_last(start, size).ok_or(Errno::Busy)?;
        self.insert_range(start, last, entry)?;
        Ok(start)
    }

    /// Linux `mtree_alloc_rrange`: store `entry` in the highest fitting gap.
    pub fn alloc_rrange(&mut self, entry: T, size: u64, min: u64, max: u64) -> Result<u64, Errno> {
        let start = self.empty_area_rev(min, max, size)?;
        let last = gap_last(start, size).ok_or(Errno::Busy)?;
        self.insert_range(start, last, entry)?;
        Ok(start)
    }

    /// Linux `mtree_alloc_cyclic`: allocate one index, searching from `*next`.
    ///
    /// Returns the allocated index and whether the search wrapped to `range_lo`.
    pub fn alloc_cyclic(
        &mut self,
        entry: T,
        range_lo: u64,
        range_hi: u64,
        next: &mut u64,
    ) -> Result<(u64, bool), Errno> {
        if range_lo > range_hi {
            return Err(Errno::Inval);
        }
        let start_at = if *next > range_lo { *next } else { range_lo };
        let (index, wrapped) = if start_at > range_hi {
            let index = self.empty_area(range_lo, range_hi, 1)?;
            (index, true)
        } else {
            match self.empty_area(start_at, range_hi, 1) {
                Ok(index) => (index, false),
                Err(Errno::Busy) if start_at > range_lo => {
                    let index = self.empty_area(range_lo, range_hi, 1)?;
                    (index, true)
                }
                Err(err) => return Err(err),
            }
        };
        self.insert(index, entry)?;
        *next = index.saturating_add(1);
        Ok((index, wrapped))
    }

    /// Linux `mt_find`: entry at or after `*index`, not past `max`.
    ///
    /// On success, `*index` becomes one past the found range's last index.
    #[must_use]
    pub fn find(&self, index: &mut u64, max: u64) -> Option<&T> {
        if *index > max {
            return None;
        }
        let range = self.lowest_from(*index, max)?;
        let value = range.value.as_ref()?;
        *index = range.last.wrapping_add(1);
        Some(value)
    }

    /// Linux `mt_find_after`: like [`Self::find`], but `*index == 0` stops a wrap.
    #[must_use]
    pub fn find_after(&self, index: &mut u64, max: u64) -> Option<&T> {
        if *index == 0 {
            return None;
        }
        self.find(index, max)
    }

    /// Linux `mt_next`: first entry strictly after `index`, not past `max`.
    #[must_use]
    pub fn next(&self, index: u64, max: u64) -> Option<&T> {
        if index >= max {
            return None;
        }
        let after = self.containing(index).map_or(index, |range| range.last);
        self.ranges
            .iter()
            .filter(|range| range.occupied() && range.first > after && range.first <= max)
            .min_by_key(|range| range.first)
            .and_then(|range| range.value.as_ref())
    }

    /// Linux `mt_prev`: first entry strictly before `index`, not below `min`.
    #[must_use]
    pub fn prev(&self, index: u64, min: u64) -> Option<&T> {
        if index <= min {
            return None;
        }
        let before = self.containing(index).map_or(index, |range| range.first);
        self.ranges
            .iter()
            .filter(|range| range.occupied() && range.last < before && range.last >= min)
            .max_by_key(|range| range.last)
            .and_then(|range| range.value.as_ref())
    }

    /// Linux `mtree_dup`: copy every range from `src` into this empty tree.
    ///
    /// Returns `EINVAL` when the destination is not empty. Returns `ENOMEM`
    /// when the destination arena cannot hold every source range, and leaves
    /// the destination empty.
    pub fn dup(&mut self, src: &MapleTree<'_, T>) -> Result<(), Errno> {
        if !self.is_empty() {
            return Err(Errno::Inval);
        }
        let needed = src.ranges.iter().filter(|range| range.occupied()).count();
        if needed > self.ranges.len() {
            return Err(Errno::Nomem);
        }
        for range in src.ranges.iter() {
            let Some(value) = range.value.as_ref() else {
                continue;
            };
            if let Err(err) = self.insert_occupied(range.first, range.last, value.clone()) {
                self.destroy();
                return Err(err);
            }
        }
        Ok(())
    }

    /// Linux `mtree_destroy`: drop every stored entry and leave the tree empty.
    ///
    /// Linux frees maple nodes and leaves entry lifetime to the caller. This
    /// arena tree drops the stored values and marks every slot vacant.
    pub fn destroy(&mut self) {
        for range in self.ranges.iter_mut() {
            *range = MapleRange::vacant();
        }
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

    fn check_gap_args(min: u64, max: u64, size: u64) -> Result<(), Errno> {
        if min > max || size == 0 || max - min < size - 1 {
            Err(Errno::Inval)
        } else {
            Ok(())
        }
    }

    fn overlap_end(&self, first: u64, last: u64) -> Option<u64> {
        self.ranges.iter().fold(None, |acc, range| {
            if range.occupied() && range.first <= last && first <= range.last {
                Some(acc.map_or(range.last, |end| end.max(range.last)))
            } else {
                acc
            }
        })
    }

    fn overlap_start(&self, first: u64, last: u64) -> Option<u64> {
        self.ranges.iter().fold(None, |acc, range| {
            if range.occupied() && range.first <= last && first <= range.last {
                Some(acc.map_or(range.first, |begin| begin.min(range.first)))
            } else {
                acc
            }
        })
    }

    fn containing(&self, index: u64) -> Option<&MapleRange<T>> {
        self.ranges
            .iter()
            .find(|range| range.occupied() && range.first <= index && index <= range.last)
    }

    fn lowest_from(&self, index: u64, max: u64) -> Option<&MapleRange<T>> {
        self.ranges
            .iter()
            .filter(|range| range.occupied() && range.last >= index && range.first <= max)
            .min_by_key(|range| range.first)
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

    #[test]
    fn alloc_range_picks_lowest_and_highest_gaps() {
        let mut slots = arena();
        let mut tree = MapleTree::new(&mut slots);
        tree.store_range(0, 2, 1).unwrap();
        tree.store_range(6, 7, 2).unwrap();
        assert_eq!(tree.empty_area(0, 10, 2).unwrap(), 3);
        assert_eq!(tree.alloc_range(3, 2, 0, 10).unwrap(), 3);
        assert_eq!(tree.load(3), Some(&3));
        assert_eq!(tree.load(4), Some(&3));
        assert_eq!(tree.empty_area_rev(0, 10, 2).unwrap(), 9);
        assert_eq!(tree.alloc_rrange(4, 2, 0, 10).unwrap(), 9);
        assert_eq!(tree.load(9), Some(&4));
        assert_eq!(tree.load(10), Some(&4));
        assert_eq!(tree.alloc_range(5, 3, 0, 10).unwrap_err(), Errno::Busy);
        assert_eq!(tree.empty_area(5, 4, 1).unwrap_err(), Errno::Inval);
        assert_eq!(tree.empty_area(0, 10, 0).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn alloc_cyclic_wraps_and_reuses_holes() {
        let mut slots = arena();
        let mut tree = MapleTree::new(&mut slots);
        let mut next = 0;
        assert_eq!(tree.alloc_cyclic(1, 0, 3, &mut next).unwrap(), (0, false));
        assert_eq!(next, 1);
        assert_eq!(tree.alloc_cyclic(2, 0, 3, &mut next).unwrap(), (1, false));
        assert_eq!(tree.alloc_cyclic(3, 0, 3, &mut next).unwrap(), (2, false));
        assert_eq!(tree.alloc_cyclic(4, 0, 3, &mut next).unwrap(), (3, false));
        assert_eq!(next, 4);
        assert_eq!(
            tree.alloc_cyclic(5, 0, 3, &mut next).unwrap_err(),
            Errno::Busy
        );
        assert_eq!(tree.erase(1), Some(2));
        assert_eq!(tree.alloc_cyclic(6, 0, 3, &mut next).unwrap(), (1, true));
        assert_eq!(tree.load(1), Some(&6));
        assert_eq!(next, 2);
        assert_eq!(
            tree.alloc_cyclic(7, 5, 4, &mut next).unwrap_err(),
            Errno::Inval
        );
    }

    #[test]
    fn find_next_prev_walk_ranges() {
        let mut slots = arena();
        let mut tree = MapleTree::new(&mut slots);
        tree.store_range(10, 20, 1).unwrap();
        tree.store_range(30, 40, 2).unwrap();

        let mut index = 0;
        assert_eq!(tree.find(&mut index, 100), Some(&1));
        assert_eq!(index, 21);
        assert_eq!(tree.find_after(&mut index, 100), Some(&2));
        assert_eq!(index, 41);
        assert_eq!(tree.find_after(&mut index, 100), None);

        index = 0;
        assert_eq!(tree.find_after(&mut index, 100), None);
        index = 15;
        assert_eq!(tree.find(&mut index, 25), Some(&1));
        assert_eq!(index, 21);
        assert_eq!(tree.find(&mut index, 25), None);
        index = 50;
        assert_eq!(tree.find(&mut index, 40), None);

        assert_eq!(tree.next(0, 100), Some(&1));
        assert_eq!(tree.next(15, 100), Some(&2));
        assert_eq!(tree.next(20, 100), Some(&2));
        assert_eq!(tree.next(35, 100), None);
        assert_eq!(tree.next(0, 0), None);
        assert_eq!(tree.next(25, 29), None);

        assert_eq!(tree.prev(50, 0), Some(&2));
        assert_eq!(tree.prev(35, 0), Some(&1));
        assert_eq!(tree.prev(30, 0), Some(&1));
        assert_eq!(tree.prev(10, 0), None);
        assert_eq!(tree.prev(50, 50), None);
        assert_eq!(tree.prev(25, 21), None);
    }

    #[test]
    fn destroy_clears_entries_and_allows_reuse() {
        let mut slots = arena();
        let mut tree = MapleTree::new(&mut slots);
        tree.store_range(10, 20, 1).unwrap();
        tree.store_range(30, 40, 2).unwrap();
        tree.destroy();
        assert!(tree.is_empty());
        assert_eq!(tree.load(10), None);
        assert_eq!(tree.load(30), None);
        assert_eq!(tree.next(0, 100), None);
        tree.destroy();
        tree.store(5, 9).unwrap();
        assert_eq!(tree.load(5), Some(&9));
        tree.destroy();
        assert!(tree.is_empty());
    }

    #[test]
    fn dup_copies_ranges_into_empty_tree() {
        let mut src_slots = arena();
        let mut src = MapleTree::new(&mut src_slots);
        src.store_range(10, 20, 1).unwrap();
        src.store_range(30, 40, 2).unwrap();

        let mut dst_slots = arena();
        let mut dst = MapleTree::new(&mut dst_slots);
        dst.dup(&src).unwrap();
        assert_eq!(dst.load(10), Some(&1));
        assert_eq!(dst.load(20), Some(&1));
        assert_eq!(dst.load(30), Some(&2));
        assert_eq!(dst.load(25), None);
        dst.store(15, 9).unwrap();
        assert_eq!(src.load(15), Some(&1));
        assert_eq!(dst.dup(&src).unwrap_err(), Errno::Inval);

        let mut empty_slots = arena();
        let empty = MapleTree::<u32>::new(&mut empty_slots);
        let mut copy_slots = arena();
        let mut copy = MapleTree::new(&mut copy_slots);
        copy.dup(&empty).unwrap();
        assert!(copy.is_empty());

        let mut tiny = [MapleRange::vacant()];
        let mut small = MapleTree::new(&mut tiny);
        assert_eq!(small.dup(&src).unwrap_err(), Errno::Nomem);
        assert!(small.is_empty());
    }

    #[test]
    fn gap_last_handles_u64_max_boundary() {
        let mut slots = arena();
        let mut tree = MapleTree::new(&mut slots);
        assert_eq!(tree.empty_area(u64::MAX, u64::MAX, 1).unwrap(), u64::MAX);
        assert_eq!(tree.empty_area(1, u64::MAX, u64::MAX).unwrap(), 1);
        assert_eq!(
            tree.alloc_range(42, 1, u64::MAX, u64::MAX).unwrap(),
            u64::MAX
        );
        assert_eq!(tree.load(u64::MAX), Some(&42));
        assert_eq!(
            tree.empty_area(u64::MAX, u64::MAX, 1).unwrap_err(),
            Errno::Busy
        );
        assert_eq!(
            tree.alloc_rrange(7, 1, u64::MAX - 1, u64::MAX).unwrap(),
            u64::MAX - 1
        );
        assert_eq!(tree.load(u64::MAX - 1), Some(&7));
    }

    #[test]
    fn store_range_enomem_leaves_tree_uncorrupted() {
        // 1-slot arena splitting an existing range must fail cleanly without corrupting it.
        let mut one = [MapleRange::vacant()];
        let mut tree = MapleTree::new(&mut one);
        tree.store_range(10, 20, 1).unwrap();
        assert_eq!(tree.store_range(12, 18, 2).unwrap_err(), Errno::Nomem);
        assert_eq!(tree.load(10), Some(&1));
        assert_eq!(tree.load(15), Some(&1));
        assert_eq!(tree.load(20), Some(&1));
        // Partial overlap requiring 2 slots also leaves [10, 20] intact.
        assert_eq!(tree.store_range(15, 25, 2).unwrap_err(), Errno::Nomem);
        assert_eq!(tree.load(10), Some(&1));
        assert_eq!(tree.load(20), Some(&1));
        // Full overwrite requiring only 1 slot succeeds.
        tree.store_range(10, 20, 9).unwrap();
        assert_eq!(tree.load(15), Some(&9));

        // 2-slot arena splitting into 3 must leave original intact.
        let mut two = [MapleRange::vacant(), MapleRange::vacant()];
        let mut tree2 = MapleTree::new(&mut two);
        tree2.store_range(10, 20, 1).unwrap();
        tree2.store_range(30, 40, 2).unwrap();
        assert_eq!(tree2.store_range(15, 35, 3).unwrap_err(), Errno::Nomem);
        assert_eq!(tree2.load(15), Some(&1));
        assert_eq!(tree2.load(20), Some(&1));
        assert_eq!(tree2.load(30), Some(&2));
        assert_eq!(tree2.load(35), Some(&2));
    }
}
