// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity DMA buffer and scatter-gather list model for
//! Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`DmaDir`]: DMA transfer direction (`ToDevice`, `FromDevice`, `Bidirectional`).
//! - [`DmaPool`]: alignment-checked first-fit free-list allocator over a bounded
//!   simulated IOVA space with `map`/`unmap` lifecycle, range coalescing on
//!   reclamation, double-unmap rejection, and conservation invariants.
//! - [`SgEntry`] / [`SgList`]: bounded scatter-gather list with adjacent-segment
//!   coalescing and checked total-length overflow detection.
//! - [`DmaPool::hash_state`] / [`SgList::hash_state`]: deterministic 64-bit
//!   FNV-1a state digests.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod iommu;

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId};

/// Default maximum number of concurrent DMA mappings in [`DmaPool`].
pub const DMA_MAX_ALLOCS: usize = 32;
/// Default maximum number of disjoint free IOVA ranges in [`DmaPool`].
pub const DMA_MAX_FREE_RANGES: usize = 64;
/// Default maximum number of segments stored in [`SgList`].
pub const DMA_MAX_SG_ENTRIES: usize = 32;

/// DMA transfer direction.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DmaDir {
    /// Host memory to device.
    ToDevice,
    /// Device to host memory.
    FromDevice,
    /// Bidirectional transfer.
    Bidirectional,
}

impl DmaDir {
    const fn tag(self) -> u8 {
        match self {
            Self::ToDevice => 1,
            Self::FromDevice => 2,
            Self::Bidirectional => 3,
        }
    }
}

/// Generational handle identifying an active DMA mapping inside [`DmaPool`].
pub type DmaHandle = GenId<DmaMapping>;

/// Active DMA buffer mapping descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DmaMapping {
    /// Allocated I/O virtual address (aligned to `align`).
    pub iova: u64,
    /// Mapping length in bytes (always `> 0`).
    pub len: u64,
    /// Requested power-of-two alignment in bytes.
    pub align: u64,
    /// Transfer direction.
    pub dir: DmaDir,
}

/// Single contiguous scatter-gather DMA segment.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SgEntry {
    /// Segment starting I/O virtual address.
    pub iova: u64,
    /// Segment length in bytes (always `> 0`).
    pub len: u64,
}

impl SgEntry {
    /// Creates a new scatter-gather entry, validating `len > 0` and no overflow.
    pub const fn new(iova: u64, len: u64) -> Result<Self, Errno> {
        if len == 0 {
            return Err(Errno::Einval);
        }
        if iova.checked_add(len).is_none() {
            return Err(Errno::Eoverflow);
        }
        Ok(Self { iova, len })
    }

    /// Exclusive end address (`iova + len`).
    #[must_use]
    pub const fn end(self) -> Option<u64> {
        self.iova.checked_add(self.len)
    }
}

/// Fixed-capacity scatter-gather list with automatic adjacent-segment coalescing
/// and checked total-length overflow detection.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SgList<const N: usize = DMA_MAX_SG_ENTRIES> {
    entries: [Option<SgEntry>; N],
    len: usize,
    total_len: u64,
}

impl<const N: usize> Default for SgList<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SgList<N> {
    /// Creates an empty scatter-gather list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; N],
            len: 0,
            total_len: 0,
        }
    }

    /// Number of coalesced segments currently stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no segments are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total byte length across all segments.
    #[must_use]
    pub const fn total_len(&self) -> u64 {
        self.total_len
    }

    /// Returns the segment at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&SgEntry> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).and_then(Option::as_ref)
    }

    /// Iterates over live segments in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &SgEntry> {
        self.entries
            .iter()
            .take(self.len)
            .filter_map(Option::as_ref)
    }

    /// Appends a segment `[iova, iova + len)`, coalescing with the previous
    /// segment when directly adjacent.
    pub fn push(&mut self, iova: u64, len: u64) -> Result<(), Errno> {
        let entry = SgEntry::new(iova, len)?;
        let new_total = self.total_len.checked_add(len).ok_or(Errno::Eoverflow)?;

        if self.len > 0 {
            let last_idx = self.len.saturating_sub(1);
            if let Some(prev) = self.entries.get_mut(last_idx).and_then(Option::as_mut)
                && prev.end() == Some(entry.iova)
            {
                let merged_len = prev.len.checked_add(entry.len).ok_or(Errno::Eoverflow)?;
                prev.len = merged_len;
                self.total_len = new_total;
                return Ok(());
            }
        }

        if self.len >= N {
            return Err(Errno::Enospc);
        }
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = Some(entry);
        }
        self.len = self.len.saturating_add(1);
        self.total_len = new_total;
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest over this scatter-gather list.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.len as u64);
        hasher.write_u64(self.total_len);
        for entry in self.iter() {
            hasher.write_u64(entry.iova);
            hasher.write_u64(entry.len);
        }
        hasher.finish()
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct FreeRange {
    start: u64,
    len: u64,
}

impl FreeRange {
    const fn end(self) -> Option<u64> {
        self.start.checked_add(self.len)
    }
}

const fn align_up(addr: u64, align: u64) -> Option<u64> {
    let mask = align.saturating_sub(1);
    match addr.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Alignment-checked deterministic IOVA allocator backed by a bounded sorted
/// free list and generational mapping handles.
#[derive(Debug)]
pub struct DmaPool<
    const MAX_ALLOCS: usize = DMA_MAX_ALLOCS,
    const MAX_FREE: usize = DMA_MAX_FREE_RANGES,
> {
    base: u64,
    size: u64,
    free: [Option<FreeRange>; MAX_FREE],
    free_len: usize,
    mappings: Arena<DmaMapping, MAX_ALLOCS>,
}

impl<const MAX_ALLOCS: usize, const MAX_FREE: usize> DmaPool<MAX_ALLOCS, MAX_FREE> {
    /// Creates a new DMA pool managing `[base, base + size)`.
    pub fn new(base: u64, size: u64) -> Result<Self, Errno> {
        if size == 0 || MAX_FREE == 0 {
            return Err(Errno::Einval);
        }
        if base.checked_add(size).is_none() {
            return Err(Errno::Eoverflow);
        }
        let mut free = [const { None }; MAX_FREE];
        if let Some(first) = free.get_mut(0) {
            *first = Some(FreeRange {
                start: base,
                len: size,
            });
        }
        Ok(Self {
            base,
            size,
            free,
            free_len: 1,
            mappings: Arena::new(),
        })
    }

    /// Base IOVA of the managed address space.
    #[must_use]
    pub const fn base(&self) -> u64 {
        self.base
    }

    /// Total byte size of the managed address space.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Number of currently live DMA mappings.
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.mappings.len()
    }

    /// Number of disjoint free IOVA intervals.
    #[must_use]
    pub const fn free_range_count(&self) -> usize {
        self.free_len
    }

    /// Returns the active mapping metadata for `handle`, if still mapped.
    #[must_use]
    pub fn get(&self, handle: DmaHandle) -> Option<&DmaMapping> {
        self.mappings.get(handle)
    }

    /// Allocates and maps an aligned IOVA range of `len` bytes.
    pub fn map(
        &mut self,
        len: u64,
        align: u64,
        dir: DmaDir,
    ) -> Result<(DmaHandle, DmaMapping), Errno> {
        if len == 0 || !align.is_power_of_two() {
            return Err(Errno::Einval);
        }
        if self.mappings.len() >= self.mappings.capacity() {
            return Err(Errno::Enospc);
        }

        let (range_idx, aligned_start, leading, trailing, tail_start) =
            self.find_fit(len, align).ok_or(Errno::Enospc)?;

        // Check whether splitting into two free fragments exceeds MAX_FREE.
        if leading > 0 && trailing > 0 && self.free_len >= MAX_FREE {
            return Err(Errno::Enospc);
        }

        let mapping = DmaMapping {
            iova: aligned_start,
            len,
            align,
            dir,
        };
        let handle = self.mappings.insert(mapping).map_err(|_| Errno::Enospc)?;

        self.consume_free_split(range_idx, leading, trailing, tail_start);
        Ok((handle, mapping))
    }

    fn find_fit(&self, len: u64, align: u64) -> Option<(usize, u64, u64, u64, u64)> {
        for idx in 0..self.free_len {
            let range = self.free.get(idx).copied().flatten()?;
            let range_end = range.end()?;
            let aligned_start = align_up(range.start, align)?;
            let alloc_end = aligned_start.checked_add(len)?;
            if aligned_start >= range.start && alloc_end <= range_end {
                let leading = aligned_start.checked_sub(range.start)?;
                let trailing = range_end.checked_sub(alloc_end)?;
                return Some((idx, aligned_start, leading, trailing, alloc_end));
            }
        }
        None
    }

    fn consume_free_split(&mut self, idx: usize, leading: u64, trailing: u64, tail_start: u64) {
        let Some(orig) = self.free.get(idx).copied().flatten() else {
            return;
        };
        match (leading > 0, trailing > 0) {
            (false, false) => self.remove_free_at(idx),
            (true, false) => {
                if let Some(slot) = self.free.get_mut(idx) {
                    *slot = Some(FreeRange {
                        start: orig.start,
                        len: leading,
                    });
                }
            }
            (false, true) => {
                if let Some(slot) = self.free.get_mut(idx) {
                    *slot = Some(FreeRange {
                        start: tail_start,
                        len: trailing,
                    });
                }
            }
            (true, true) => {
                if let Some(slot) = self.free.get_mut(idx) {
                    *slot = Some(FreeRange {
                        start: orig.start,
                        len: leading,
                    });
                }
                self.insert_free_at(
                    idx.saturating_add(1),
                    FreeRange {
                        start: tail_start,
                        len: trailing,
                    },
                );
            }
        }
    }

    fn remove_free_at(&mut self, idx: usize) {
        let mut i = idx;
        while i.saturating_add(1) < self.free_len {
            let next = self.free.get(i.saturating_add(1)).copied().flatten();
            if let Some(slot) = self.free.get_mut(i) {
                *slot = next;
            }
            i = i.saturating_add(1);
        }
        self.free_len = self.free_len.saturating_sub(1);
        if let Some(last) = self.free.get_mut(self.free_len) {
            *last = None;
        }
    }

    fn insert_free_at(&mut self, idx: usize, range: FreeRange) {
        let mut shift = self.free_len;
        while shift > idx {
            let prev = shift.saturating_sub(1);
            let moved = self.free.get(prev).copied().flatten();
            if let Some(slot) = self.free.get_mut(shift) {
                *slot = moved;
            }
            shift = prev;
        }
        if let Some(slot) = self.free.get_mut(idx) {
            *slot = Some(range);
        }
        self.free_len = self.free_len.saturating_add(1);
    }

    /// Unmaps an active DMA handle and returns its IOVA range to the free list,
    /// coalescing with adjacent free ranges.
    ///
    /// Pre-validates free-list capacity before removing `handle` so a full free list
    /// never leaks the mapping. Passing an already-unmapped or invalid handle returns
    /// `Err(Errno::Einval)`.
    pub fn unmap(&mut self, handle: DmaHandle) -> Result<DmaMapping, Errno> {
        let mapping = *self.mappings.get(handle).ok_or(Errno::Einval)?;
        let freed = FreeRange {
            start: mapping.iova,
            len: mapping.len,
        };
        self.reclaim_range(freed)?;
        let removed = self.mappings.remove(handle).ok_or(Errno::Einval)?;
        Ok(removed)
    }

    fn reclaim_range(&mut self, freed: FreeRange) -> Result<(), Errno> {
        let freed_end = freed.end().ok_or(Errno::Eoverflow)?;
        let mut insert_at = self.free_len;
        for idx in 0..self.free_len {
            if let Some(r) = self.free.get(idx).copied().flatten()
                && freed.start < r.start
            {
                insert_at = idx;
                break;
            }
        }

        let merge_prev = if insert_at > 0 {
            self.free
                .get(insert_at.saturating_sub(1))
                .copied()
                .flatten()
                .is_some_and(|p| p.end() == Some(freed.start))
        } else {
            false
        };
        let merge_next = if insert_at < self.free_len {
            self.free
                .get(insert_at)
                .copied()
                .flatten()
                .is_some_and(|n| n.start == freed_end)
        } else {
            false
        };

        match (merge_prev, merge_next) {
            (true, true) => {
                let prev_idx = insert_at.saturating_sub(1);
                let next_len = self
                    .free
                    .get(insert_at)
                    .copied()
                    .flatten()
                    .map_or(0, |n| n.len);
                if let Some(prev) = self.free.get_mut(prev_idx).and_then(Option::as_mut) {
                    prev.len = prev
                        .len
                        .checked_add(freed.len)
                        .and_then(|v| v.checked_add(next_len))
                        .ok_or(Errno::Eoverflow)?;
                }
                self.remove_free_at(insert_at);
            }
            (true, false) => {
                let prev_idx = insert_at.saturating_sub(1);
                if let Some(prev) = self.free.get_mut(prev_idx).and_then(Option::as_mut) {
                    prev.len = prev.len.checked_add(freed.len).ok_or(Errno::Eoverflow)?;
                }
            }
            (false, true) => {
                if let Some(next) = self.free.get_mut(insert_at).and_then(Option::as_mut) {
                    let merged_len = next.len.checked_add(freed.len).ok_or(Errno::Eoverflow)?;
                    next.start = freed.start;
                    next.len = merged_len;
                }
            }
            (false, false) => {
                if self.free_len >= MAX_FREE {
                    return Err(Errno::Enospc);
                }
                self.insert_free_at(insert_at, freed);
            }
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest over pool metadata, free
    /// intervals, and active DMA mappings.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.base);
        hasher.write_u64(self.size);
        hasher.write_u64(self.free_len as u64);
        for idx in 0..self.free_len {
            if let Some(r) = self.free.get(idx).copied().flatten() {
                hasher.write_u64(r.start);
                hasher.write_u64(r.len);
            }
        }
        hasher.write_u64(self.mappings.len() as u64);
        for (id, m) in self.mappings.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            hasher.write_u64(m.iova);
            hasher.write_u64(m.len);
            hasher.write_u64(m.align);
            hasher.write_bytes(&[m.dir.tag()]);
        }
        hasher.finish()
    }

    /// Verifies free-list ordering, disjointness, coalescing, and total-size conservation.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        let pool_end = self
            .base
            .checked_add(self.size)
            .ok_or("pool end overflow")?;
        if self.free_len > MAX_FREE {
            return Err("free_len exceeds MAX_FREE");
        }
        let mut total_free = 0u64;
        let mut prev_end: Option<u64> = None;
        for idx in 0..self.free_len {
            let r = self
                .free
                .get(idx)
                .copied()
                .flatten()
                .ok_or("missing free range within free_len")?;
            if r.len == 0 {
                return Err("zero-length free range");
            }
            let r_end = r.end().ok_or("free range overflow")?;
            if r.start < self.base || r_end > pool_end {
                return Err("free range outside pool bounds");
            }
            if let Some(pe) = prev_end
                && r.start <= pe
            {
                return Err("free ranges overlap or are uncoalesced");
            }
            prev_end = Some(r_end);
            total_free = total_free.checked_add(r.len).ok_or("free total overflow")?;
        }

        let mut total_mapped = 0u64;
        for (_id, m) in self.mappings.iter() {
            if m.len == 0 || !m.align.is_power_of_two() {
                return Err("invalid active mapping");
            }
            if (m.iova & m.align.saturating_sub(1)) != 0 {
                return Err("active mapping misaligned");
            }
            let m_end = m.iova.checked_add(m.len).ok_or("mapping overflow")?;
            if m.iova < self.base || m_end > pool_end {
                return Err("active mapping outside pool bounds");
            }
            total_mapped = total_mapped
                .checked_add(m.len)
                .ok_or("mapped total overflow")?;
        }

        let accounted = total_free
            .checked_add(total_mapped)
            .ok_or("accounted total overflow")?;
        if accounted != self.size {
            return Err("IOVA space conservation violated");
        }
        Ok(())
    }
}
