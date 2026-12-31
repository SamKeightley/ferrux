//! Deterministic, zero-allocation Linux VMEbus address-space and window descriptor validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn fnv1a_byte(mut hash: u64, byte: u8) -> u64 {
    hash ^= byte as u64;
    hash.wrapping_mul(FNV_PRIME)
}

#[inline]
fn fnv1a_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash = fnv1a_byte(hash, b);
    }
    hash
}

/// VMEbus address space identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VmeAspace {
    /// 16-bit short I/O address space.
    A16 = 0,
    /// 24-bit standard address space.
    A24 = 1,
    /// 32-bit extended address space.
    A32 = 2,
    /// 64-bit long address space.
    A64 = 3,
    /// 24-bit Configuration ROM / Control & Status Register space.
    CrCsr = 4,
}

impl VmeAspace {
    /// Returns the maximum valid inclusive byte address for this address space.
    pub const fn max_addr(self) -> u64 {
        match self {
            Self::A16 => 0xffff,
            Self::A24 | Self::CrCsr => 0x00ff_ffff,
            Self::A32 => 0xffff_ffff,
            Self::A64 => u64::MAX,
        }
    }
}

/// VMEbus data transfer width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VmeDwidth {
    /// 8-bit data width (1-byte aligned).
    D8 = 1,
    /// 16-bit data width (2-byte aligned).
    D16 = 2,
    /// 32-bit data width (4-byte aligned).
    D32 = 4,
    /// 64-bit data width (8-byte aligned).
    D64 = 8,
}

impl VmeDwidth {
    /// Returns the transfer width in bytes.
    pub const fn bytes(self) -> u64 {
        self as u64
    }
}

/// Validated VMEbus address window descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VmeWindow {
    /// Base VMEbus address (aligned to `dwidth`).
    pub vme_addr: u64,
    /// Window length in bytes (non-zero, aligned to `dwidth`).
    pub size: u64,
    /// Address space containing this window.
    pub aspace: VmeAspace,
    /// Data width governing alignment.
    pub dwidth: VmeDwidth,
    /// Whether this window is currently active.
    pub enabled: bool,
}

impl VmeWindow {
    /// Validates non-zero size, `dwidth` alignment, overflow, and `aspace` limits.
    ///
    /// Returns [`Errno::Einval`] for zero size or misalignment, or
    /// [`Errno::Erange`] if the window overflows `u64` or exceeds `aspace.max_addr()`.
    pub const fn new(
        vme_addr: u64,
        size: u64,
        aspace: VmeAspace,
        dwidth: VmeDwidth,
        enabled: bool,
    ) -> Result<Self, Errno> {
        if size == 0 {
            return Err(Errno::Einval);
        }
        let mask = dwidth.bytes().wrapping_sub(1);
        if (vme_addr & mask) != 0 || (size & mask) != 0 {
            return Err(Errno::Einval);
        }
        let Some(offset_last) = size.checked_sub(1) else {
            return Err(Errno::Einval);
        };
        let Some(last) = vme_addr.checked_add(offset_last) else {
            return Err(Errno::Erange);
        };
        if last > aspace.max_addr() {
            return Err(Errno::Erange);
        }
        Ok(Self {
            vme_addr,
            size,
            aspace,
            dwidth,
            enabled,
        })
    }

    /// Returns the exclusive end address (`vme_addr + size`), or `None` on `u64` overflow.
    pub const fn end(self) -> Option<u64> {
        self.vme_addr.checked_add(self.size)
    }

    /// Returns the inclusive last byte address of the window.
    pub const fn last_addr(self) -> Option<u64> {
        let Some(offset_last) = self.size.checked_sub(1) else {
            return None;
        };
        self.vme_addr.checked_add(offset_last)
    }

    /// Returns `true` if `self` and `other` occupy the same `aspace` and overlap.
    pub fn overlaps(self, other: Self) -> bool {
        if self.aspace != other.aspace {
            return false;
        }
        let (Some(a_last), Some(b_last)) = (self.last_addr(), other.last_addr()) else {
            return false;
        };
        self.vme_addr <= b_last && other.vme_addr <= a_last
    }
}

/// Fixed-capacity table tracking VMEbus window descriptors by ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmeWindowTable<const MAX_WINDOWS: usize = 32> {
    slots: [Option<(u32, VmeWindow)>; MAX_WINDOWS],
}

impl<const MAX_WINDOWS: usize> Default for VmeWindowTable<MAX_WINDOWS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_WINDOWS: usize> VmeWindowTable<MAX_WINDOWS> {
    /// Creates an empty [`VmeWindowTable`].
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_WINDOWS],
        }
    }

    /// Inserts a window under `id`.
    ///
    /// Rejects duplicate IDs with [`Errno::Eexist`], overlapping enabled windows
    /// in the same `aspace` with [`Errno::Ebusy`], and full capacity with [`Errno::Enospc`].
    pub fn insert(&mut self, id: u32, window: VmeWindow) -> Result<(), Errno> {
        if self
            .slots
            .iter()
            .any(|slot| matches!(slot, Some((existing_id, _)) if *existing_id == id))
        {
            return Err(Errno::Eexist);
        }
        if window.enabled
            && self.slots.iter().any(|slot| {
                matches!(slot, Some((_, existing)) if existing.enabled && existing.overlaps(window))
            })
        {
            return Err(Errno::Ebusy);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some((id, window));
        Ok(())
    }

    /// Looks up a window descriptor by `id`.
    pub fn get(&self, id: u32) -> Result<&VmeWindow, Errno> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|(existing_id, _)| *existing_id == id)
            .map(|(_, win)| win)
            .ok_or(Errno::Enoent)
    }

    /// Removes and returns a window descriptor by `id`.
    pub fn remove(&mut self, id: u32) -> Result<VmeWindow, Errno> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| matches!(slot, Some((existing_id, _)) if *existing_id == id))
            .ok_or(Errno::Enoent)?;
        slot.take().map(|(_, win)| win).ok_or(Errno::Enoent)
    }

    /// Enables or disables an existing window, checking for overlaps when enabling.
    pub fn set_enabled(&mut self, id: u32, enabled: bool) -> Result<(), Errno> {
        let candidate = *self.get(id)?;
        if enabled && !candidate.enabled {
            let overlaps = self.slots.iter().any(|slot| {
                matches!(
                    slot,
                    Some((other_id, existing))
                        if *other_id != id && existing.enabled && existing.overlaps(candidate)
                )
            });
            if overlaps {
                return Err(Errno::Ebusy);
            }
        }
        if let Some((_, win)) = self
            .slots
            .iter_mut()
            .filter_map(|s| s.as_mut())
            .find(|(existing_id, _)| *existing_id == id)
        {
            win.enabled = enabled;
        }
        Ok(())
    }

    /// Computes a deterministic, insertion-order-independent 64-bit FNV-1a state hash.
    pub fn hash_state(&self) -> u64 {
        let mut hash = FNV_OFFSET_BASIS;
        let count = self.slots.iter().filter(|s| s.is_some()).count() as u64;
        hash = fnv1a_bytes(hash, &count.to_le_bytes());

        let mut prev_id: Option<u32> = None;
        for _ in 0..count {
            let mut next_entry: Option<(u32, &VmeWindow)> = None;
            for (id, win) in self.slots.iter().filter_map(|s| s.as_ref()) {
                if let Some(prev) = prev_id
                    && *id <= prev
                {
                    continue;
                }
                next_entry = Some(match next_entry {
                    Some((cur_id, _)) if *id >= cur_id => {
                        let Some(cur) = next_entry else {
                            continue;
                        };
                        cur
                    }
                    _ => (*id, win),
                });
            }
            if let Some((id, win)) = next_entry {
                hash = fnv1a_bytes(hash, &id.to_le_bytes());
                hash = fnv1a_bytes(hash, &win.vme_addr.to_le_bytes());
                hash = fnv1a_bytes(hash, &win.size.to_le_bytes());
                hash = fnv1a_byte(hash, win.aspace as u8);
                hash = fnv1a_byte(hash, win.dwidth as u8);
                hash = fnv1a_byte(hash, u8::from(win.enabled));
                prev_id = Some(id);
            }
        }
        hash
    }
}
