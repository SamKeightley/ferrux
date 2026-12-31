//! Deterministic, zero-allocation Linux Multi-Function Device (MFD) cell and resource table.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`MfdResourceKind`] (`Mem`, `Irq`, `Io`, `Dma`, `Bus`) and [`MfdResource`] with inclusive,
//!   overflow-safe [`MfdResource::size`] validation (`Errno::Einval`).
//! - Fixed-capacity [`MfdCellTable`] registering cells with bounded ASCII names and up to
//!   [`MAX_RESOURCES_PER_CELL`] resources per cell, rejecting duplicate IDs (`Errno::Eexist`),
//!   invalid names (`Errno::Einval`), full tables (`Errno::Enospc`), and overlapping `Mem`/`Io`
//!   ranges within or across cells (`Errno::Ebusy`).
//! - Deterministic [`MfdCellTable::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum length in bytes of a bounded ASCII MFD cell name.
pub const MAX_CELL_NAME_LEN: usize = 32;
/// Maximum number of resources attached to a single MFD cell.
pub const MAX_RESOURCES_PER_CELL: usize = 8;

/// Linux MFD resource kind.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MfdResourceKind {
    Mem = 0,
    Irq = 1,
    Io = 2,
    Dma = 3,
    Bus = 4,
}

impl MfdResourceKind {
    /// Returns `true` if this kind represents an exclusive address space (`Mem` or `Io`).
    #[must_use]
    pub const fn is_address_space(self) -> bool {
        matches!(self, Self::Mem | Self::Io)
    }
}

/// Inclusive resource range (`[start, end]`) belonging to an MFD cell.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MfdResource {
    pub kind: MfdResourceKind,
    pub start: u64,
    pub end: u64,
    pub flags: u32,
}

impl MfdResource {
    const ZERO: Self = Self {
        kind: MfdResourceKind::Mem,
        start: 0,
        end: 0,
        flags: 0,
    };

    /// Constructs a validated resource, rejecting `end < start` or overflowing inclusive size.
    pub const fn new(kind: MfdResourceKind, start: u64, end: u64, flags: u32) -> Result<Self, Errno> {
        let res = Self {
            kind,
            start,
            end,
            flags,
        };
        match res.size() {
            Ok(_) => Ok(res),
            Err(e) => Err(e),
        }
    }

    /// Computes the inclusive resource size `end - start + 1`, returning [`Errno::Einval`] on
    /// inverted ranges (`end < start`) or `u64` overflow.
    pub const fn size(&self) -> Result<u64, Errno> {
        let Some(span) = self.end.checked_sub(self.start) else {
            return Err(Errno::Einval);
        };
        let Some(sz) = span.checked_add(1) else {
            return Err(Errno::Einval);
        };
        Ok(sz)
    }

    /// Returns `true` if `self` and `other` overlap in the same `Mem` or `Io` address space.
    #[must_use]
    pub const fn conflicts_with(&self, other: &Self) -> bool {
        if !self.kind.is_address_space() || (self.kind as u8) != (other.kind as u8) {
            return false;
        }
        self.start <= other.end && other.start <= self.end
    }
}

/// A single registered MFD child cell.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MfdCell {
    cell_id: u32,
    name: [u8; MAX_CELL_NAME_LEN],
    name_len: u8,
    enabled: bool,
    resources: [MfdResource; MAX_RESOURCES_PER_CELL],
    resource_count: u8,
}

impl MfdCell {
    /// Returns the cell's unique identifier.
    #[must_use]
    pub const fn cell_id(&self) -> u32 {
        self.cell_id
    }

    /// Returns the validated ASCII name bytes of this cell.
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        let len = usize::from(self.name_len);
        self.name.get(..len).unwrap_or(&[])
    }

    /// Returns the validated ASCII name as `&str`.
    #[must_use]
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(self.name_bytes()).unwrap_or("")
    }

    /// Returns whether this cell is currently enabled.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the slice of resources registered to this cell.
    #[must_use]
    pub fn resources(&self) -> &[MfdResource] {
        let count = usize::from(self.resource_count);
        self.resources.get(..count).unwrap_or(&[])
    }
}

fn validate_cell_name(name: &[u8]) -> Result<u8, Errno> {
    if name.is_empty() || name.len() > MAX_CELL_NAME_LEN {
        return Err(Errno::Einval);
    }
    for &b in name {
        if !(0x21..=0x7E).contains(&b) {
            return Err(Errno::Einval);
        }
    }
    u8::try_from(name.len()).map_err(|_| Errno::Einval)
}

/// Fixed-capacity deterministic MFD cell and resource range table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfdCellTable<const MAX_CELLS: usize> {
    slots: [Option<MfdCell>; MAX_CELLS],
}

impl<const MAX_CELLS: usize> Default for MfdCellTable<MAX_CELLS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_CELLS: usize> MfdCellTable<MAX_CELLS> {
    /// Creates an empty MFD cell table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_CELLS],
        }
    }

    /// Returns the number of currently registered cells.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no cells are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Registers a new MFD cell with validated name and resource ranges.
    ///
    /// Rejects invalid names, oversized resource lists, or invalid resource bounds with
    /// [`Errno::Einval`]; duplicate `cell_id` with [`Errno::Eexist`]; overlapping `Mem`/`Io`
    /// resources within the cell or against any existing cell with [`Errno::Ebusy`]; and a full
    /// table with [`Errno::Enospc`].
    pub fn register(
        &mut self,
        cell_id: u32,
        name: &[u8],
        enabled: bool,
        resources: &[MfdResource],
    ) -> Result<(), Errno> {
        let name_len = validate_cell_name(name)?;
        if resources.len() > MAX_RESOURCES_PER_CELL {
            return Err(Errno::Einval);
        }
        let resource_count = u8::try_from(resources.len()).map_err(|_| Errno::Einval)?;

        // Validate every resource's bounds/size and check intra-cell overlaps.
        for (i, res) in resources.iter().enumerate() {
            let _ = res.size()?;
            for other in resources.iter().skip(i.saturating_add(1)) {
                if res.conflicts_with(other) {
                    return Err(Errno::Ebusy);
                }
            }
        }

        // Check duplicate cell ID and inter-cell Mem/Io overlaps.
        for cell in self.slots.iter().flatten() {
            if cell.cell_id == cell_id {
                return Err(Errno::Eexist);
            }
            for existing in cell.resources() {
                for incoming in resources {
                    if incoming.conflicts_with(existing) {
                        return Err(Errno::Ebusy);
                    }
                }
            }
        }

        let Some(empty_slot) = self.slots.iter_mut().find(|s| s.is_none()) else {
            return Err(Errno::Enospc);
        };

        let mut name_buf = [0u8; MAX_CELL_NAME_LEN];
        if let Some(dst) = name_buf.get_mut(..name.len()) {
            dst.copy_from_slice(name);
        }

        let mut res_buf = [MfdResource::ZERO; MAX_RESOURCES_PER_CELL];
        if let Some(dst) = res_buf.get_mut(..resources.len()) {
            dst.copy_from_slice(resources);
        }

        *empty_slot = Some(MfdCell {
            cell_id,
            name: name_buf,
            name_len,
            enabled,
            resources: res_buf,
            resource_count,
        });
        Ok(())
    }

    /// Returns a reference to the cell with `cell_id`, if registered.
    #[must_use]
    pub fn get(&self, cell_id: u32) -> Option<&MfdCell> {
        self.slots
            .iter()
            .flatten()
            .find(|c| c.cell_id == cell_id)
    }

    /// Sets the `enabled` flag on an existing cell.
    pub fn set_enabled(&mut self, cell_id: u32, enabled: bool) -> Result<(), Errno> {
        let Some(cell) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|c| c.cell_id == cell_id)
        else {
            return Err(Errno::Enoent);
        };
        cell.enabled = enabled;
        Ok(())
    }

    /// Removes and returns the cell with `cell_id`, freeing its slot and resource ranges.
    pub fn remove(&mut self, cell_id: u32) -> Result<MfdCell, Errno> {
        for slot in &mut self.slots {
            if let Some(cell) = slot
                && cell.cell_id == cell_id
            {
                return slot.take().ok_or(Errno::Enoent);
            }
        }
        Err(Errno::Enoent)
    }

    /// Deterministically hashes all table slots into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(MAX_CELLS as u64);
        for slot in &self.slots {
            match slot {
                None => hasher.write_u32(0),
                Some(cell) => {
                    hasher.write_u32(1);
                    hasher.write_u32(cell.cell_id);
                    hasher.write_bytes(cell.name_bytes());
                    hasher.write_u32(u32::from(cell.enabled));
                    hasher.write_u32(u32::from(cell.resource_count));
                    for res in cell.resources() {
                        hasher.write_u32(u32::from(res.kind as u8));
                        hasher.write_u64(res.start);
                        hasher.write_u64(res.end);
                        hasher.write_u32(res.flags);
                    }
                }
            }
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of the table state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
