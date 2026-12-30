// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic `kexec_load` image and segment table validator for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`KexecSegment`]: page-aligned segment descriptor enforcing
//!   `buf_len <= mem_size`, checked end-address overflow, and pairwise
//!   non-overlapping ranges.
//! - [`KexecImage`]: bounded image state with atomic `load` (validating that
//!   the entry point falls within a loaded segment), `unload`, `validate_reboot`
//!   (`ENOENT` when unloaded, `EINVAL` on bad segments/entry), and
//!   deterministic `hash_state`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, PAGE_MASK};

/// Maximum number of segments permitted in a single [`KexecImage`] (`KEXEC_SEGMENT_MAX`).
pub const KEXEC_MAX_SEGMENTS: usize = 16;

/// `kexec_load` flag indicating a crash-kernel image.
pub const KEXEC_ON_CRASH: u64 = 0x0000_0001;
/// `kexec_load` flag requesting context preservation across reboot.
pub const KEXEC_PRESERVE_CONTEXT: u64 = 0x0000_0002;

const KNOWN_KEXEC_FLAGS: u64 = KEXEC_ON_CRASH | KEXEC_PRESERVE_CONTEXT;

/// Descriptor for a single `kexec` target memory segment.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct KexecSegment {
    /// Target physical/destination start address (must be page-aligned).
    pub mem_addr: u64,
    /// Target memory region size in bytes (must be non-zero and page-aligned).
    pub mem_size: u64,
    /// Source payload length copied into `[mem_addr, mem_addr + buf_len)` (`<= mem_size`).
    pub buf_len: u64,
    /// Segment-specific flags.
    pub flags: u64,
}

impl KexecSegment {
    /// Constructs a new [`KexecSegment`].
    #[must_use]
    pub const fn new(mem_addr: u64, mem_size: u64, buf_len: u64, flags: u64) -> Self {
        Self {
            mem_addr,
            mem_size,
            buf_len,
            flags,
        }
    }

    /// Computes the exclusive end address (`mem_addr + mem_size`), checking for overflow.
    #[must_use]
    pub const fn end(&self) -> Option<u64> {
        self.mem_addr.checked_add(self.mem_size)
    }

    /// Validates alignment, non-zero size, `buf_len <= mem_size`, and address overflow.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.mem_size == 0 {
            return Err(Errno::Einval);
        }
        if (self.mem_addr & PAGE_MASK) != 0 || (self.mem_size & PAGE_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if self.buf_len > self.mem_size {
            return Err(Errno::Einval);
        }
        if self.end().is_none() {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns `true` if `addr` lies within `[mem_addr, mem_addr + mem_size)`.
    #[must_use]
    pub const fn contains(&self, addr: u64) -> bool {
        match self.end() {
            Some(end) => addr >= self.mem_addr && addr < end,
            None => false,
        }
    }

    /// Returns `true` if two validated segments overlap in address space.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        match (self.end(), other.end()) {
            (Some(a_end), Some(b_end)) => self.mem_addr < b_end && other.mem_addr < a_end,
            _ => true,
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.mem_addr);
        hasher.write_u64(self.mem_size);
        hasher.write_u64(self.buf_len);
        hasher.write_u64(self.flags);
    }
}

fn validate_segment_slice(entry: u64, segments: &[KexecSegment]) -> Result<(), Errno> {
    if segments.is_empty() {
        return Err(Errno::Einval);
    }

    let mut entry_covered = false;
    for (i, seg) in segments.iter().enumerate() {
        seg.validate()?;
        if seg.contains(entry) {
            entry_covered = true;
        }
        let mut j = i.saturating_add(1);
        while j < segments.len() {
            if let Some(other) = segments.get(j)
                && seg.overlaps(other)
            {
                return Err(Errno::Einval);
            }
            j = j.saturating_add(1);
        }
    }

    if !entry_covered {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Deterministic, fixed-capacity staged `kexec` image.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct KexecImage<const N: usize = KEXEC_MAX_SEGMENTS> {
    loaded: bool,
    entry: u64,
    flags: u64,
    segments: [Option<KexecSegment>; N],
    len: usize,
}

impl<const N: usize> Default for KexecImage<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> KexecImage<N> {
    /// Creates an empty (unloaded) `kexec` image slot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            loaded: false,
            entry: 0,
            flags: 0,
            segments: [const { None }; N],
            len: 0,
        }
    }

    /// Returns `true` if a validated image is currently staged.
    #[must_use]
    pub const fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// Returns the staged entry point address, if an image is loaded.
    #[must_use]
    pub const fn entry(&self) -> Option<u64> {
        if self.loaded { Some(self.entry) } else { None }
    }

    /// Returns the flags passed when the current image was loaded.
    #[must_use]
    pub const fn flags(&self) -> u64 {
        self.flags
    }

    /// Returns the number of segments in the staged image.
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.len
    }

    /// Returns the segment at `index`, if present.
    #[must_use]
    pub fn get_segment(&self, index: usize) -> Option<&KexecSegment> {
        if index >= self.len {
            return None;
        }
        self.segments.get(index).and_then(Option::as_ref)
    }

    /// Validates and atomically stages a `kexec` image.
    ///
    /// On error, any previously staged image remains unchanged.
    pub fn load(
        &mut self,
        entry: u64,
        segments: &[KexecSegment],
        flags: u64,
    ) -> Result<(), Errno> {
        if (flags & !KNOWN_KEXEC_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if segments.len() > N {
            return Err(Errno::Einval);
        }
        validate_segment_slice(entry, segments)?;

        let mut new_segs = [const { None }; N];
        for (idx, seg) in segments.iter().copied().enumerate() {
            if let Some(slot) = new_segs.get_mut(idx) {
                *slot = Some(seg);
            }
        }

        self.loaded = true;
        self.entry = entry;
        self.flags = flags;
        self.segments = new_segs;
        self.len = segments.len();
        Ok(())
    }

    /// Unloads any currently staged image and resets all fields to default.
    pub fn unload(&mut self) {
        self.loaded = false;
        self.entry = 0;
        self.flags = 0;
        self.segments.fill(None);
        self.len = 0;
    }

    /// Re-validates the staged image before rebooting and returns the entry point.
    ///
    /// Returns `Err(Errno::Enoent)` when no image is loaded, or
    /// `Err(Errno::Einval)` if any segment or entry invariant is violated.
    pub fn validate_reboot(&self) -> Result<u64, Errno> {
        if !self.loaded {
            return Err(Errno::Enoent);
        }
        if self.len == 0 || self.len > N {
            return Err(Errno::Einval);
        }

        let mut entry_covered = false;
        for i in 0..self.len {
            let seg = self
                .segments
                .get(i)
                .and_then(Option::as_ref)
                .ok_or(Errno::Einval)?;
            seg.validate()?;
            if seg.contains(self.entry) {
                entry_covered = true;
            }
            let mut j = i.saturating_add(1);
            while j < self.len {
                let other = self
                    .segments
                    .get(j)
                    .and_then(Option::as_ref)
                    .ok_or(Errno::Einval)?;
                if seg.overlaps(other) {
                    return Err(Errno::Einval);
                }
                j = j.saturating_add(1);
            }
        }

        if !entry_covered {
            return Err(Errno::Einval);
        }
        Ok(self.entry)
    }

    /// Computes a deterministic 64-bit FNV-1a digest over the image state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[u8::from(self.loaded)]);
        hasher.write_u64(self.entry);
        hasher.write_u64(self.flags);
        hasher.write_u64(self.len as u64);
        for idx in 0..self.len {
            if let Some(seg) = self.segments.get(idx).and_then(Option::as_ref) {
                seg.hash_into(&mut hasher);
            }
        }
        hasher.finish()
    }
}
