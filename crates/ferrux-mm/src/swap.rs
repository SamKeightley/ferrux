// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity swap area manager (`swapon`/`swapoff`) for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`SwapManager`] managing up to [`SWAP_MAX_AREAS`] concurrent swap areas,
//!   each with a signed priority (`i16`), fixed slot bitmap, per-slot reference
//!   counts (`swap_map` equivalent for CoW-shared swapped pages), and free/used counts.
//! - [`SwapEntry`] encoding `(area_id, slot)` into a single `u64`.
//! - [`SwapAllocator`] trait abstracting slot allocation, duplication, release,
//!   and statistics for clean `ferrux-mm` / page-cache integration.
//! - [`SwapManager::swapon`] (`Ebusy` on duplicate name), [`SwapManager::swapoff`]
//!   (`Ebusy` while slots are in use), [`SwapManager::alloc_slot`] (highest
//!   priority first, deterministic `area_id` tie-break, `Enospc` when full),
//!   [`SwapManager::dup_slot`], [`SwapManager::free_slot`], [`SwapManager::slot_refcount`],
//!   [`SwapManager::slot_meta`], and [`SwapManager::swap_stats`].
//! - Deterministic [`SwapManager::hash_state`] and [`SwapManager::verify_invariants`]
//!   helpers for deterministic simulation testing (DST).

use core::cmp::Ordering;
use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of concurrent active swap areas.
pub const SWAP_MAX_AREAS: usize = 8;
/// Number of `u64` bitmap words per swap area.
pub const SWAP_BITMAP_WORDS: usize = 4;
/// Maximum number of swap slots per swap area (`SWAP_BITMAP_WORDS * 64`).
pub const SWAP_MAX_SLOTS: usize = SWAP_BITMAP_WORDS.saturating_mul(64);
/// Maximum byte length of a swap area name/path.
pub const SWAP_MAX_NAME_LEN: usize = 32;

/// Validated fixed-capacity swap area identifier/name (non-empty, no NUL bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SwapName {
    bytes: [u8; SWAP_MAX_NAME_LEN],
    len: usize,
}

impl PartialOrd for SwapName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SwapName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl SwapName {
    /// Validates and constructs a [`SwapName`] from raw bytes.
    pub fn new(name: &[u8]) -> Result<Self, Errno> {
        if name.is_empty() || name.len() > SWAP_MAX_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; SWAP_MAX_NAME_LEN];
        for (idx, &b) in name.iter().enumerate() {
            if b == 0 {
                return Err(Errno::Einval);
            }
            let slot = bytes.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = b;
        }
        Ok(Self {
            bytes,
            len: name.len(),
        })
    }

    /// Returns the valid name prefix as a byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    fn verify_invariants(&self) -> bool {
        if self.len == 0 || self.len > SWAP_MAX_NAME_LEN {
            return false;
        }
        for (idx, &b) in self.bytes.iter().enumerate() {
            if idx < self.len {
                if b == 0 {
                    return false;
                }
            } else if b != 0 {
                return false;
            }
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_bytes(self.as_bytes());
    }
}

/// Encoded swap slot handle packing `(area_id, slot)` into a single `u64`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SwapEntry(pub u64);

impl SwapEntry {
    /// Sentinel value representing no swap backing entry.
    pub const INVALID: Self = Self(0);

    /// Encodes `(area_id, slot)` into a [`SwapEntry`].
    #[must_use]
    pub const fn encode(area_id: u32, slot: u32) -> Self {
        Self(((area_id as u64) << 32) | (slot as u64))
    }

    /// Extracts the swap `area_id` component.
    #[must_use]
    pub const fn area_id(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Extracts the slot index component within the swap area.
    #[must_use]
    pub const fn slot(self) -> u32 {
        (self.0 & 0xffff_ffff) as u32
    }

    /// Returns the raw packed representation.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` when this entry equals [`Self::INVALID`].
    #[must_use]
    pub const fn is_invalid(self) -> bool {
        self.0 == 0
    }
}

/// Metadata snapshot for a single allocated swap slot, suitable for page-cache / CoW tracking.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SwapPageMeta {
    pub entry: SwapEntry,
    pub refcount: u16,
    pub priority: i16,
}

/// Trait abstracting swap slot allocation and refcounted sharing for `mm` / page-cache callers.
pub trait SwapAllocator {
    /// Allocates a fresh swap slot with reference count 1.
    fn alloc_swap_slot(&mut self) -> Result<SwapEntry, Errno>;
    /// Increments the reference count of an already-allocated swap slot (for CoW `fork()`).
    fn dup_swap_slot(&mut self, entry: SwapEntry) -> Result<u16, Errno>;
    /// Decrements the reference count of a swap slot and frees it when the count reaches 0.
    fn free_swap_slot(&mut self, entry: SwapEntry) -> Result<(), Errno>;
    /// Queries the current reference count of an allocated swap slot.
    fn swap_slot_refcount(&self, entry: SwapEntry) -> Result<u16, Errno>;
    /// Returns aggregate swap usage statistics.
    fn swap_usage(&self) -> SwapStats;
}

/// Per-area usage snapshot.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SwapAreaStats {
    pub area_id: u32,
    pub priority: i16,
    pub total_slots: usize,
    pub used_slots: usize,
    pub free_slots: usize,
}

/// Aggregate usage snapshot across all active swap areas.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct SwapStats {
    pub active_areas: usize,
    pub total_slots: usize,
    pub used_slots: usize,
    pub free_slots: usize,
}

/// Single fixed-capacity swap area with slot allocation bitmap and per-slot refcounts.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SwapArea {
    id: u32,
    name: SwapName,
    priority: i16,
    total_slots: usize,
    used_slots: usize,
    bitmap: [u64; SWAP_BITMAP_WORDS],
    slot_refs: [u16; SWAP_MAX_SLOTS],
}

impl SwapArea {
    const fn new(id: u32, name: SwapName, total_slots: usize, priority: i16) -> Self {
        Self {
            id,
            name,
            priority,
            total_slots,
            used_slots: 0,
            bitmap: [0u64; SWAP_BITMAP_WORDS],
            slot_refs: [0u16; SWAP_MAX_SLOTS],
        }
    }

    #[must_use]
    const fn free_slots(&self) -> usize {
        self.total_slots.saturating_sub(self.used_slots)
    }

    #[must_use]
    const fn stats(&self) -> SwapAreaStats {
        SwapAreaStats {
            area_id: self.id,
            priority: self.priority,
            total_slots: self.total_slots,
            used_slots: self.used_slots,
            free_slots: self.free_slots(),
        }
    }

    fn alloc_slot(&mut self) -> Result<u32, Errno> {
        if self.used_slots >= self.total_slots {
            return Err(Errno::Enospc);
        }
        for (word_idx, word) in self.bitmap.iter_mut().enumerate() {
            let free_mask = !*word;
            if free_mask == 0 {
                continue;
            }
            let bit = usize::try_from(free_mask.trailing_zeros()).unwrap_or(64);
            let slot = word_idx
                .checked_mul(64)
                .and_then(|base| base.checked_add(bit))
                .ok_or(Errno::Enospc)?;
            if slot >= self.total_slots {
                return Err(Errno::Enospc);
            }
            let mask = 1u64
                .checked_shl(u32::try_from(bit).unwrap_or(64))
                .ok_or(Errno::Enospc)?;
            let ref_slot = self.slot_refs.get_mut(slot).ok_or(Errno::Enospc)?;
            *word |= mask;
            *ref_slot = 1;
            self.used_slots = self.used_slots.saturating_add(1);
            return u32::try_from(slot).map_err(|_| Errno::Eoverflow);
        }
        Err(Errno::Enospc)
    }

    fn is_slot_allocated(&self, slot: u32) -> bool {
        let Ok(slot_usize) = usize::try_from(slot) else {
            return false;
        };
        if slot_usize >= self.total_slots {
            return false;
        }
        let Some(word_idx) = slot_usize.checked_div(64) else {
            return false;
        };
        let Some(bit) = slot_usize.checked_rem(64) else {
            return false;
        };
        let Some(&word) = self.bitmap.get(word_idx) else {
            return false;
        };
        let Some(mask) = u32::try_from(bit).ok().and_then(|b| 1u64.checked_shl(b)) else {
            return false;
        };
        (word & mask) != 0
    }

    fn slot_refcount(&self, slot: u32) -> Result<u16, Errno> {
        let slot_usize = usize::try_from(slot).map_err(|_| Errno::Einval)?;
        if slot_usize >= self.total_slots {
            return Err(Errno::Einval);
        }
        if !self.is_slot_allocated(slot) {
            return Err(Errno::Einval);
        }
        self.slot_refs.get(slot_usize).copied().ok_or(Errno::Einval)
    }

    fn dup_slot(&mut self, slot: u32) -> Result<u16, Errno> {
        let slot_usize = usize::try_from(slot).map_err(|_| Errno::Einval)?;
        if slot_usize >= self.total_slots || !self.is_slot_allocated(slot) {
            return Err(Errno::Einval);
        }
        let rc = self.slot_refs.get_mut(slot_usize).ok_or(Errno::Einval)?;
        if *rc == 0 {
            return Err(Errno::Einval);
        }
        let next = rc.checked_add(1).ok_or(Errno::Eoverflow)?;
        *rc = next;
        Ok(next)
    }

    fn free_slot_rc(&mut self, slot: u32) -> Result<u16, Errno> {
        let slot_usize = usize::try_from(slot).map_err(|_| Errno::Einval)?;
        if slot_usize >= self.total_slots {
            return Err(Errno::Einval);
        }
        let word_idx = slot_usize.checked_div(64).ok_or(Errno::Einval)?;
        let bit = slot_usize.checked_rem(64).ok_or(Errno::Einval)?;
        let word = self.bitmap.get_mut(word_idx).ok_or(Errno::Einval)?;
        let mask = 1u64
            .checked_shl(u32::try_from(bit).unwrap_or(64))
            .ok_or(Errno::Einval)?;
        if (*word & mask) == 0 {
            return Err(Errno::Einval);
        }
        let rc = self.slot_refs.get_mut(slot_usize).ok_or(Errno::Einval)?;
        if *rc == 0 {
            return Err(Errno::Einval);
        }
        *rc = rc.saturating_sub(1);
        let remaining = *rc;
        if remaining == 0 {
            *word &= !mask;
            self.used_slots = self.used_slots.saturating_sub(1);
        }
        Ok(remaining)
    }

    fn verify_invariants(&self) -> bool {
        if self.id == 0
            || self.total_slots == 0
            || self.total_slots > SWAP_MAX_SLOTS
            || self.used_slots > self.total_slots
            || !self.name.verify_invariants()
        {
            return false;
        }
        let mut set_bits: usize = 0;
        for (word_idx, &word) in self.bitmap.iter().enumerate() {
            let base = word_idx.saturating_mul(64);
            for bit in 0usize..64 {
                let slot = base.saturating_add(bit);
                let mask = 1u64.wrapping_shl(u32::try_from(bit).unwrap_or(0));
                let allocated = (word & mask) != 0;
                let rc = self.slot_refs.get(slot).copied().unwrap_or(0);
                if allocated {
                    if slot >= self.total_slots || rc == 0 {
                        return false;
                    }
                    set_bits = set_bits.saturating_add(1);
                } else if rc != 0 {
                    return false;
                }
            }
        }
        set_bits == self.used_slots
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.id);
        self.name.hash_into(hasher);
        hasher.write_u32(u32::from(self.priority.cast_unsigned()));
        hasher.write_u64(u64::try_from(self.total_slots).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.used_slots).unwrap_or(0));
        for &word in &self.bitmap {
            hasher.write_u64(word);
        }
        for &rc in self.slot_refs.iter().take(self.total_slots) {
            if rc != 0 {
                hasher.write_u32(u32::from(rc));
            }
        }
    }
}

/// Deterministic fixed-capacity swap area manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapManager {
    next_id: u32,
    areas: [Option<SwapArea>; SWAP_MAX_AREAS],
}

impl Default for SwapManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SwapAllocator for SwapManager {
    fn alloc_swap_slot(&mut self) -> Result<SwapEntry, Errno> {
        self.alloc_slot()
    }

    fn dup_swap_slot(&mut self, entry: SwapEntry) -> Result<u16, Errno> {
        self.dup_slot(entry)
    }

    fn free_swap_slot(&mut self, entry: SwapEntry) -> Result<(), Errno> {
        self.free_slot(entry)
    }

    fn swap_slot_refcount(&self, entry: SwapEntry) -> Result<u16, Errno> {
        self.slot_refcount(entry)
    }

    fn swap_usage(&self) -> SwapStats {
        self.swap_stats()
    }
}

impl ferrux_traits::SwapAllocator for SwapManager {
    fn alloc_slot(&mut self) -> Result<u64, Errno> {
        Self::alloc_slot(self).map(SwapEntry::raw)
    }

    fn retain_slot(&mut self, slot: u64) -> Result<u16, Errno> {
        self.dup_slot(SwapEntry(slot))
    }

    fn release_slot(&mut self, slot: u64) -> Result<u16, Errno> {
        self.release_slot_rc(SwapEntry(slot))
    }

    fn refcount(&self, slot: u64) -> Result<u16, Errno> {
        self.slot_refcount(SwapEntry(slot))
    }
}

impl SwapManager {
    /// Creates an empty [`SwapManager`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            areas: [None; SWAP_MAX_AREAS],
        }
    }

    /// Activates a swap area with the given `name`, `total_slots`, and signed `priority`.
    ///
    /// Higher `priority` values are preferred by [`Self::alloc_slot`].
    pub fn swapon(&mut self, name: &[u8], total_slots: usize, priority: i16) -> Result<u32, Errno> {
        let validated = SwapName::new(name)?;
        if total_slots == 0 || total_slots > SWAP_MAX_SLOTS {
            return Err(Errno::Einval);
        }
        for slot in &self.areas {
            if let Some(area) = slot
                && area.name == validated
            {
                return Err(Errno::Ebusy);
            }
        }
        let mut free_idx = None;
        for (idx, slot) in self.areas.iter().enumerate() {
            if slot.is_none() {
                free_idx = Some(idx);
                break;
            }
        }
        let idx = free_idx.ok_or(Errno::Enospc)?;
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Errno::Enospc)?;
        let slot = self.areas.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(SwapArea::new(id, validated, total_slots, priority));
        Ok(id)
    }

    /// Deactivates a swap area by `name`. Returns [`Errno::Ebusy`] if any slots remain allocated.
    pub fn swapoff(&mut self, name: &[u8]) -> Result<(), Errno> {
        let validated = SwapName::new(name)?;
        let mut target_idx = None;
        for (idx, slot) in self.areas.iter().enumerate() {
            if let Some(area) = slot
                && area.name == validated
            {
                target_idx = Some(idx);
                break;
            }
        }
        let idx = target_idx.ok_or(Errno::Enoent)?;
        let slot = self.areas.get_mut(idx).ok_or(Errno::Enoent)?;
        if let Some(area) = slot
            && area.used_slots > 0
        {
            return Err(Errno::Ebusy);
        }
        *slot = None;
        Ok(())
    }

    /// Allocates a swap slot from the highest-priority active area with free capacity.
    ///
    /// Equal priorities tie-break deterministically by lowest `area_id`.
    pub fn alloc_slot(&mut self) -> Result<SwapEntry, Errno> {
        let mut chosen: Option<(usize, i16, u32)> = None;
        for (idx, slot) in self.areas.iter().enumerate() {
            if let Some(area) = slot
                && area.free_slots() > 0
            {
                let replace = match chosen {
                    None => true,
                    Some((_, best_prio, best_id)) => {
                        area.priority > best_prio
                            || (area.priority == best_prio && area.id < best_id)
                    }
                };
                if replace {
                    chosen = Some((idx, area.priority, area.id));
                }
            }
        }
        let (idx, _, area_id) = chosen.ok_or(Errno::Enospc)?;
        let area = self
            .areas
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enospc)?;
        let slot = area.alloc_slot()?;
        Ok(SwapEntry::encode(area_id, slot))
    }

    /// Increments the reference count for an allocated [`SwapEntry`] (for CoW `fork()` sharing).
    pub fn dup_slot(&mut self, entry: SwapEntry) -> Result<u16, Errno> {
        let target_id = entry.area_id();
        let target_slot = entry.slot();
        for slot in &mut self.areas {
            if let Some(area) = slot
                && area.id == target_id
            {
                return area.dup_slot(target_slot);
            }
        }
        Err(Errno::Enoent)
    }

    /// Decrements the reference count for a [`SwapEntry`] and releases it when refcount hits 0.
    pub fn free_slot(&mut self, entry: SwapEntry) -> Result<(), Errno> {
        let _ = self.release_slot_rc(entry)?;
        Ok(())
    }

    /// Decrements the reference count for a [`SwapEntry`], releasing it at 0, and returns the
    /// remaining reference count.
    pub fn release_slot_rc(&mut self, entry: SwapEntry) -> Result<u16, Errno> {
        let target_id = entry.area_id();
        let target_slot = entry.slot();
        for slot in &mut self.areas {
            if let Some(area) = slot
                && area.id == target_id
            {
                return area.free_slot_rc(target_slot);
            }
        }
        Err(Errno::Enoent)
    }

    /// Returns whether `entry` currently references an allocated swap slot.
    #[must_use]
    pub fn is_allocated(&self, entry: SwapEntry) -> bool {
        let target_id = entry.area_id();
        let target_slot = entry.slot();
        for area in self.areas.iter().filter_map(Option::as_ref) {
            if area.id == target_id {
                return area.is_slot_allocated(target_slot);
            }
        }
        false
    }

    /// Returns the reference count of an allocated [`SwapEntry`].
    pub fn slot_refcount(&self, entry: SwapEntry) -> Result<u16, Errno> {
        let target_id = entry.area_id();
        let target_slot = entry.slot();
        for area in self.areas.iter().filter_map(Option::as_ref) {
            if area.id == target_id {
                return area.slot_refcount(target_slot);
            }
        }
        Err(Errno::Enoent)
    }

    /// Returns page-cache / CoW metadata for an allocated [`SwapEntry`].
    pub fn slot_meta(&self, entry: SwapEntry) -> Result<SwapPageMeta, Errno> {
        let target_id = entry.area_id();
        let target_slot = entry.slot();
        for area in self.areas.iter().filter_map(Option::as_ref) {
            if area.id == target_id {
                let refcount = area.slot_refcount(target_slot)?;
                return Ok(SwapPageMeta {
                    entry,
                    refcount,
                    priority: area.priority,
                });
            }
        }
        Err(Errno::Enoent)
    }

    /// Returns aggregate swap usage statistics across all active areas.
    #[must_use]
    pub fn swap_stats(&self) -> SwapStats {
        let mut stats = SwapStats::default();
        for area in self.areas.iter().filter_map(Option::as_ref) {
            stats.active_areas = stats.active_areas.saturating_add(1);
            stats.total_slots = stats.total_slots.saturating_add(area.total_slots);
            stats.used_slots = stats.used_slots.saturating_add(area.used_slots);
            stats.free_slots = stats.free_slots.saturating_add(area.free_slots());
        }
        stats
    }

    /// Returns usage statistics for a single active swap area.
    pub fn area_stats(&self, area_id: u32) -> Result<SwapAreaStats, Errno> {
        for area in self.areas.iter().filter_map(Option::as_ref) {
            if area.id == area_id {
                return Ok(area.stats());
            }
        }
        Err(Errno::Enoent)
    }

    /// Verifies invariants across all active swap areas.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.next_id == 0 {
            return false;
        }
        for (i, slot_i) in self.areas.iter().enumerate() {
            if let Some(a) = slot_i {
                if !a.verify_invariants() || a.id >= self.next_id {
                    return false;
                }
                for (j, slot_j) in self.areas.iter().enumerate() {
                    if i != j
                        && let Some(b) = slot_j
                        && (a.id == b.id || a.name == b.name)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the swap manager.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.next_id);
        for slot in &self.areas {
            match slot {
                None => hasher.write_u32(0),
                Some(area) => {
                    hasher.write_u32(1);
                    area.hash_into(&mut hasher);
                }
            }
        }
        hasher.finish()
    }
}
