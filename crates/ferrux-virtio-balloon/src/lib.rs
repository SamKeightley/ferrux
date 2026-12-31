// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation VirtIO memory balloon state & PFN
//! inflate/deflate tracker for Ferrux (`no_std`, zero `unsafe`).
//!
//! Provides:
//! - 4-byte little-endian PFN helpers (`encode_pfn_le`, `decode_pfn_le`) for
//!   4 KiB page frames.
//! - [`VirtioBalloonStat`]: 10-byte little-endian `(tag: u16, val: u64)` codec
//!   with standard VirtIO balloon stat tag constants (`SWAP_IN`, `SWAP_OUT`,
//!   `MAJFLT`, `MINFLT`, `MEMFREE`, `MEMTOT`).
//! - [`VirtioBalloon<MAX_PAGES>`]: fixed-capacity PFN tracker with atomic
//!   `inflate`/`deflate` validation (`EEXIST`, `ENOSPC`, `ENOENT`),
//!   `num_pages`/`actual` tracking, `hash_state`, and `verify_invariants`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Page frame size in bytes (4 KiB) per VirtIO balloon specification.
pub const VIRTIO_BALLOON_PFN_SHIFT: u32 = 12;
/// Page frame size in bytes (`1 << 12`).
pub const VIRTIO_BALLOON_PAGE_SIZE: u64 = 1 << VIRTIO_BALLOON_PFN_SHIFT;
/// Serialized width of a single little-endian PFN entry in bytes.
pub const PFN_ENTRY_LEN: usize = 4;
/// Serialized width of a single [`VirtioBalloonStat`] entry in bytes.
pub const BALLOON_STAT_LEN: usize = 10;
/// Default fixed PFN tracking capacity.
pub const DEFAULT_MAX_BALLOON_PAGES: usize = 256;

/// VirtIO balloon stat tag: amount of memory swapped in (in bytes).
pub const VIRTIO_BALLOON_S_SWAP_IN: u16 = 0;
/// VirtIO balloon stat tag: amount of memory swapped out (in bytes).
pub const VIRTIO_BALLOON_S_SWAP_OUT: u16 = 1;
/// VirtIO balloon stat tag: number of major page faults.
pub const VIRTIO_BALLOON_S_MAJFLT: u16 = 2;
/// VirtIO balloon stat tag: number of minor page faults.
pub const VIRTIO_BALLOON_S_MINFLT: u16 = 3;
/// VirtIO balloon stat tag: total free memory (in bytes).
pub const VIRTIO_BALLOON_S_MEMFREE: u16 = 4;
/// VirtIO balloon stat tag: total amount of memory (in bytes).
pub const VIRTIO_BALLOON_S_MEMTOT: u16 = 5;

/// Encodes a 4 KiB page frame number as a 4-byte little-endian entry.
#[must_use]
pub const fn encode_pfn_le(pfn: u32) -> [u8; PFN_ENTRY_LEN] {
    pfn.to_le_bytes()
}

/// Decodes a 4-byte little-endian page frame number from the start of `buf`.
///
/// Returns [`Errno::Einval`] if `buf.len() < PFN_ENTRY_LEN`.
pub fn decode_pfn_le(buf: &[u8]) -> Result<u32, Errno> {
    let bytes = buf.get(..PFN_ENTRY_LEN).ok_or(Errno::Einval)?;
    let arr: [u8; PFN_ENTRY_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

/// A 10-byte little-endian VirtIO balloon memory statistic entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct VirtioBalloonStat {
    /// Stat tag (one of `VIRTIO_BALLOON_S_*`).
    pub tag: u16,
    /// Stat value.
    pub val: u64,
}

impl VirtioBalloonStat {
    /// Constructs a new statistic entry.
    #[must_use]
    pub const fn new(tag: u16, val: u64) -> Self {
        Self { tag, val }
    }

    /// Encodes the entry into 10 little-endian bytes (`tag: u16`, `val: u64`).
    #[must_use]
    pub fn encode_le(&self) -> [u8; BALLOON_STAT_LEN] {
        let mut out = [0u8; BALLOON_STAT_LEN];
        let tag_bytes = self.tag.to_le_bytes();
        let val_bytes = self.val.to_le_bytes();
        if let Some(dst) = out.get_mut(..2) {
            dst.copy_from_slice(&tag_bytes);
        }
        if let Some(dst) = out.get_mut(2..BALLOON_STAT_LEN) {
            dst.copy_from_slice(&val_bytes);
        }
        out
    }

    /// Decodes a 10-byte little-endian statistic entry from `buf`.
    ///
    /// Returns [`Errno::Einval`] if `buf.len() < BALLOON_STAT_LEN`.
    pub fn decode_le(buf: &[u8]) -> Result<Self, Errno> {
        let tag_slice = buf.get(..2).ok_or(Errno::Einval)?;
        let val_slice = buf.get(2..BALLOON_STAT_LEN).ok_or(Errno::Einval)?;
        let tag_arr: [u8; 2] = tag_slice.try_into().map_err(|_| Errno::Einval)?;
        let val_arr: [u8; 8] = val_slice.try_into().map_err(|_| Errno::Einval)?;
        Ok(Self {
            tag: u16::from_le_bytes(tag_arr),
            val: u64::from_le_bytes(val_arr),
        })
    }
}

/// Deterministic, fixed-capacity VirtIO memory balloon state tracker.
///
/// Active PFNs are stored strictly ascending so duplicate checks run in
/// `O(log n)` and [`Self::hash_state`] is independent of insertion order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioBalloon<const MAX_PAGES: usize = DEFAULT_MAX_BALLOON_PAGES> {
    pfns: [u32; MAX_PAGES],
    actual: usize,
    num_pages: u32,
}

impl<const MAX_PAGES: usize> Default for VirtioBalloon<MAX_PAGES> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<const MAX_PAGES: usize> VirtioBalloon<MAX_PAGES> {
    /// Creates a new empty balloon targeting `num_pages` 4 KiB pages.
    #[must_use]
    pub const fn new(num_pages: u32) -> Self {
        Self {
            pfns: [0u32; MAX_PAGES],
            actual: 0,
            num_pages,
        }
    }

    /// Returns the active sorted PFN slice.
    #[must_use]
    pub fn active_pfns(&self) -> &[u32] {
        self.pfns.get(..self.actual).unwrap_or(&[])
    }

    /// Returns the host-requested target page count (`num_pages`).
    #[must_use]
    pub const fn num_pages(&self) -> u32 {
        self.num_pages
    }

    /// Returns the number of currently inflated pages (`actual`).
    #[must_use]
    pub const fn actual(&self) -> usize {
        self.actual
    }

    /// Returns the maximum number of pages this tracker can hold.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_PAGES
    }

    /// Updates the host-requested target page count (`num_pages`).
    pub fn set_num_pages(&mut self, num_pages: u32) {
        self.num_pages = num_pages;
    }

    /// Returns `true` if `pfn` is currently inflated in the balloon.
    #[must_use]
    pub fn is_inflated(&self, pfn: u32) -> bool {
        self.active_pfns().binary_search(&pfn).is_ok()
    }

    /// Atomically inflates the balloon with the given 4 KiB page frame numbers.
    ///
    /// Rejects capacity overflow with [`Errno::Enospc`] and duplicates (either
    /// already inflated or repeated within `pfns`) with [`Errno::Eexist`],
    /// leaving state unchanged on error.
    pub fn inflate(&mut self, pfns: &[u32]) -> Result<usize, Errno> {
        let new_count = self.actual.checked_add(pfns.len()).ok_or(Errno::Enospc)?;
        if new_count > MAX_PAGES {
            return Err(Errno::Enospc);
        }

        // Validate atomically before mutating state.
        for (i, &pfn) in pfns.iter().enumerate() {
            if self.is_inflated(pfn) {
                return Err(Errno::Eexist);
            }
            if let Some(prev_slice) = pfns.get(..i)
                && prev_slice.contains(&pfn)
            {
                return Err(Errno::Eexist);
            }
        }

        for &pfn in pfns {
            self.insert_sorted(pfn)?;
        }
        Ok(self.actual)
    }

    /// Decodes a packed buffer of 4-byte LE PFNs and atomically inflates them.
    ///
    /// Returns [`Errno::Einval`] if `buf.len()` is not a multiple of
    /// [`PFN_ENTRY_LEN`].
    pub fn inflate_le(&mut self, buf: &[u8]) -> Result<usize, Errno> {
        if !buf.len().is_multiple_of(PFN_ENTRY_LEN) {
            return Err(Errno::Einval);
        }
        let count = buf.len() / PFN_ENTRY_LEN;
        let new_count = self.actual.checked_add(count).ok_or(Errno::Enospc)?;
        if new_count > MAX_PAGES {
            return Err(Errno::Enospc);
        }

        let mut i = 0usize;
        while i < count {
            let offset = i.checked_mul(PFN_ENTRY_LEN).ok_or(Errno::Einval)?;
            let pfn = decode_pfn_le(buf.get(offset..).ok_or(Errno::Einval)?)?;
            if self.is_inflated(pfn) {
                return Err(Errno::Eexist);
            }
            let mut j = 0usize;
            while j < i {
                let prev_off = j.checked_mul(PFN_ENTRY_LEN).ok_or(Errno::Einval)?;
                let prev_pfn = decode_pfn_le(buf.get(prev_off..).ok_or(Errno::Einval)?)?;
                if prev_pfn == pfn {
                    return Err(Errno::Eexist);
                }
                j = j.saturating_add(1);
            }
            i = i.saturating_add(1);
        }

        let mut k = 0usize;
        while k < count {
            let offset = k.checked_mul(PFN_ENTRY_LEN).ok_or(Errno::Einval)?;
            let pfn = decode_pfn_le(buf.get(offset..).ok_or(Errno::Einval)?)?;
            self.insert_sorted(pfn)?;
            k = k.saturating_add(1);
        }
        Ok(self.actual)
    }

    /// Atomically deflates the balloon by releasing the given PFNs.
    ///
    /// Rejects non-inflated PFNs or duplicates within `pfns` with
    /// [`Errno::Enoent`], leaving state unchanged on error.
    pub fn deflate(&mut self, pfns: &[u32]) -> Result<usize, Errno> {
        if pfns.len() > self.actual {
            return Err(Errno::Enoent);
        }

        for (i, &pfn) in pfns.iter().enumerate() {
            if !self.is_inflated(pfn) {
                return Err(Errno::Enoent);
            }
            if let Some(prev_slice) = pfns.get(..i)
                && prev_slice.contains(&pfn)
            {
                return Err(Errno::Enoent);
            }
        }

        for &pfn in pfns {
            self.remove_sorted(pfn)?;
        }
        Ok(self.actual)
    }

    /// Decodes a packed buffer of 4-byte LE PFNs and atomically deflates them.
    ///
    /// Returns [`Errno::Einval`] if `buf.len()` is not a multiple of
    /// [`PFN_ENTRY_LEN`].
    pub fn deflate_le(&mut self, buf: &[u8]) -> Result<usize, Errno> {
        if !buf.len().is_multiple_of(PFN_ENTRY_LEN) {
            return Err(Errno::Einval);
        }
        let count = buf.len() / PFN_ENTRY_LEN;
        if count > self.actual {
            return Err(Errno::Enoent);
        }

        let mut i = 0usize;
        while i < count {
            let offset = i.checked_mul(PFN_ENTRY_LEN).ok_or(Errno::Einval)?;
            let pfn = decode_pfn_le(buf.get(offset..).ok_or(Errno::Einval)?)?;
            if !self.is_inflated(pfn) {
                return Err(Errno::Enoent);
            }
            let mut j = 0usize;
            while j < i {
                let prev_off = j.checked_mul(PFN_ENTRY_LEN).ok_or(Errno::Einval)?;
                let prev_pfn = decode_pfn_le(buf.get(prev_off..).ok_or(Errno::Einval)?)?;
                if prev_pfn == pfn {
                    return Err(Errno::Enoent);
                }
                j = j.saturating_add(1);
            }
            i = i.saturating_add(1);
        }

        let mut k = 0usize;
        while k < count {
            let offset = k.checked_mul(PFN_ENTRY_LEN).ok_or(Errno::Einval)?;
            let pfn = decode_pfn_le(buf.get(offset..).ok_or(Errno::Einval)?)?;
            self.remove_sorted(pfn)?;
            k = k.saturating_add(1);
        }
        Ok(self.actual)
    }

    fn insert_sorted(&mut self, pfn: u32) -> Result<(), Errno> {
        if self.actual >= MAX_PAGES {
            return Err(Errno::Enospc);
        }
        let pos = match self.active_pfns().binary_search(&pfn) {
            Ok(_) => return Err(Errno::Eexist),
            Err(idx) => idx,
        };
        let new_actual = self.actual.checked_add(1).ok_or(Errno::Enospc)?;
        if let Some(window) = self.pfns.get_mut(..new_actual) {
            window.copy_within(pos..self.actual, pos.saturating_add(1));
        }
        let slot = self.pfns.get_mut(pos).ok_or(Errno::Enospc)?;
        *slot = pfn;
        self.actual = new_actual;
        Ok(())
    }

    fn remove_sorted(&mut self, pfn: u32) -> Result<(), Errno> {
        let pos = self
            .active_pfns()
            .binary_search(&pfn)
            .map_err(|_| Errno::Enoent)?;
        let next = pos.saturating_add(1);
        if let Some(window) = self.pfns.get_mut(..self.actual) {
            window.copy_within(next..self.actual, pos);
        }
        let new_actual = self.actual.checked_sub(1).ok_or(Errno::Enoent)?;
        if let Some(tail) = self.pfns.get_mut(new_actual) {
            *tail = 0;
        }
        self.actual = new_actual;
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the balloon state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.num_pages);
        h.write_u64(u64::try_from(self.actual).unwrap_or(0));
        for &pfn in self.active_pfns() {
            h.write_u32(pfn);
        }
        h.finish()
    }

    /// Verifies capacity bounds and strict ascending uniqueness of active PFNs.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.actual > MAX_PAGES {
            return false;
        }
        let mut prev = 0u32;
        for (idx, &pfn) in self.active_pfns().iter().enumerate() {
            if idx > 0 && pfn <= prev {
                return false;
            }
            prev = pfn;
        }
        true
    }
}
