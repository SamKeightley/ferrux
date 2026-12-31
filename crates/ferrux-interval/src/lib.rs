//! Deterministic, zero-allocation fixed-capacity coalescing half-open `[start, end)` interval set.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A half-open `[start, end)` `u64` interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Range {
    /// Inclusive lower bound.
    pub start: u64,
    /// Exclusive upper bound.
    pub end: u64,
}

impl Range {
    /// Returns the length of the interval (`end - start`, saturating at `0`).
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` if `self` has zero length (`start >= end`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    /// Returns `true` if `self` and `other` share at least one address.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Returns `true` if `addr` lies within `[start, end)`.
    #[must_use]
    pub const fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }
}

/// Fixed-capacity set of sorted, disjoint, non-adjacent half-open `[start, end)` intervals.
#[derive(Debug, Clone, Copy)]
pub struct IntervalSet<const N: usize> {
    items: [Range; N],
    count: usize,
}

impl<const N: usize> Default for IntervalSet<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IntervalSet<N> {
    /// Creates an empty interval set with capacity for `N` disjoint ranges.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [Range { start: 0, end: 0 }; N],
            count: 0,
        }
    }

    /// Returns the number of disjoint intervals currently stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no intervals are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the total number of addresses covered across all stored intervals.
    #[must_use]
    pub fn total_covered(&self) -> u64 {
        let mut total: u64 = 0;
        for r in self.ranges() {
            total = total.saturating_add(r.len());
        }
        total
    }

    /// Removes all intervals from the set.
    pub const fn clear(&mut self) {
        self.count = 0;
    }

    /// Returns the sorted, disjoint, non-adjacent slice of active intervals.
    #[must_use]
    pub fn ranges(&self) -> &[Range] {
        self.items.get(..self.count).unwrap_or(&[])
    }

    /// Inserts `[start, end)`, coalescing any overlapping or adjacent intervals.
    ///
    /// Rejects `start >= end` with [`Errno::Einval`] and leaves the set unchanged with
    /// [`Errno::Enomem`] if inserting a new disjoint interval exceeds capacity `N`.
    pub fn insert(&mut self, start: u64, end: u64) -> Result<(), Errno> {
        if start >= end {
            return Err(Errno::Einval);
        }

        let mut merged = Range { start, end };
        let mut next = [Range { start: 0, end: 0 }; N];
        let mut next_len: usize = 0;
        let mut inserted = false;

        for &r in self.ranges() {
            if r.end < merged.start {
                let slot = next.get_mut(next_len).ok_or(Errno::Enomem)?;
                *slot = r;
                next_len = next_len.saturating_add(1);
            } else if r.start > merged.end {
                if !inserted {
                    let slot = next.get_mut(next_len).ok_or(Errno::Enomem)?;
                    *slot = merged;
                    next_len = next_len.saturating_add(1);
                    inserted = true;
                }
                let slot = next.get_mut(next_len).ok_or(Errno::Enomem)?;
                *slot = r;
                next_len = next_len.saturating_add(1);
            } else {
                if r.start < merged.start {
                    merged.start = r.start;
                }
                if r.end > merged.end {
                    merged.end = r.end;
                }
            }
        }

        if !inserted {
            let slot = next.get_mut(next_len).ok_or(Errno::Enomem)?;
            *slot = merged;
            next_len = next_len.saturating_add(1);
        }

        self.items = next;
        self.count = next_len;
        Ok(())
    }

    /// Removes `[start, end)` from the set, trimming or splitting existing intervals as needed.
    ///
    /// Rejects `start >= end` with [`Errno::Einval`] and leaves the set unchanged with
    /// [`Errno::Enomem`] if splitting an interval exceeds capacity `N`.
    pub fn remove(&mut self, start: u64, end: u64) -> Result<(), Errno> {
        if start >= end {
            return Err(Errno::Einval);
        }

        let mut next = [Range { start: 0, end: 0 }; N];
        let mut next_len: usize = 0;

        for &r in self.ranges() {
            if r.end <= start || r.start >= end {
                let slot = next.get_mut(next_len).ok_or(Errno::Enomem)?;
                *slot = r;
                next_len = next_len.saturating_add(1);
            } else {
                if r.start < start {
                    let slot = next.get_mut(next_len).ok_or(Errno::Enomem)?;
                    *slot = Range {
                        start: r.start,
                        end: start,
                    };
                    next_len = next_len.saturating_add(1);
                }
                if r.end > end {
                    let slot = next.get_mut(next_len).ok_or(Errno::Enomem)?;
                    *slot = Range {
                        start: end,
                        end: r.end,
                    };
                    next_len = next_len.saturating_add(1);
                }
            }
        }

        self.items = next;
        self.count = next_len;
        Ok(())
    }

    /// Returns `true` if `addr` is covered by any stored interval.
    #[must_use]
    pub fn contains(&self, addr: u64) -> bool {
        for r in self.ranges() {
            if r.contains(addr) {
                return true;
            }
            if addr < r.start {
                return false;
            }
        }
        false
    }

    /// Finds the lowest aligned address `< limit` with a free gap of at least `min_len` bytes.
    #[must_use]
    pub fn find_gap(&self, min_len: u64, align: u64, limit: u64) -> Option<u64> {
        if min_len == 0 || align == 0 || !align.is_power_of_two() {
            return None;
        }
        let mask = align.saturating_sub(1);
        let mut cursor: u64 = 0;

        for r in self.ranges() {
            let cand = cursor.checked_add(mask)? & !mask;
            let end = cand.checked_add(min_len)?;
            if end > limit {
                return None;
            }
            if end <= r.start {
                return Some(cand);
            }
            if r.end > cursor {
                cursor = r.end;
            }
        }

        let cand = cursor.checked_add(mask)? & !mask;
        let end = cand.checked_add(min_len)?;
        if end <= limit { Some(cand) } else { None }
    }
}