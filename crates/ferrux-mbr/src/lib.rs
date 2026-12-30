//! Deterministic, zero-allocation MBR (Master Boot Record) partition table
//! parser and validator.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`MbrPartEntry`]: 16-byte little-endian primary partition record codec with
//!   `is_bootable`, `is_protective_gpt`, `is_extended`, `is_active`, and
//!   overflow-safe `lba_end`.
//! - [`Mbr`]: 512-byte sector parser/encoder enforcing the `0x55AA` boot signature
//!   at offset 510 (`Errno::Einval`) and pairwise non-overlap across active
//!   entries (`Errno::Ebusy`).
//! - Deterministic [`Mbr::hash_state`] helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of a standard MBR sector.
pub const MBR_SECTOR_LEN: usize = 512;
/// Byte offset of the 4-entry primary partition table within an MBR sector.
pub const MBR_PART_TABLE_OFFSET: usize = 446;
/// Byte length of a single primary partition table entry.
pub const MBR_PART_ENTRY_LEN: usize = 16;
/// Number of primary partition table entries in an MBR.
pub const MBR_PART_COUNT: usize = 4;
/// Byte offset of the 2-byte boot signature within an MBR sector.
pub const MBR_SIG_OFFSET: usize = 510;
/// Little-endian MBR boot signature bytes (`0x55`, `0xAA` at offset `510..512`).
pub const MBR_BOOT_SIG_BYTES: [u8; 2] = [0x55, 0xaa];

/// Bootable/active partition status byte.
pub const MBR_STATUS_BOOTABLE: u8 = 0x80;
/// Unused/empty partition type byte.
pub const MBR_TYPE_EMPTY: u8 = 0x00;
/// Extended partition (CHS) type byte.
pub const MBR_TYPE_EXTENDED_CHS: u8 = 0x05;
/// Extended partition (LBA) type byte.
pub const MBR_TYPE_EXTENDED_LBA: u8 = 0x0f;
/// Protective GPT partition type byte.
pub const MBR_TYPE_PROTECTIVE_GPT: u8 = 0xee;

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(slice);
    Ok(u32::from_le_bytes(bytes))
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// 16-byte little-endian MBR primary partition table entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct MbrPartEntry {
    pub status: u8,
    pub chs_first: [u8; 3],
    pub part_type: u8,
    pub chs_last: [u8; 3],
    pub lba_first: u32,
    pub sector_count: u32,
}

impl MbrPartEntry {
    /// Returns `true` if this entry describes a non-empty partition.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.part_type != MBR_TYPE_EMPTY && self.sector_count != 0
    }

    /// Returns `true` if the bootable flag (`0x80`) is set.
    #[must_use]
    pub const fn is_bootable(&self) -> bool {
        self.status == MBR_STATUS_BOOTABLE
    }

    /// Returns `true` if this entry is a GPT protective partition (`0xEE`).
    #[must_use]
    pub const fn is_protective_gpt(&self) -> bool {
        self.part_type == MBR_TYPE_PROTECTIVE_GPT
    }

    /// Returns `true` if this entry is an extended partition (`0x05` or `0x0F`).
    #[must_use]
    pub const fn is_extended(&self) -> bool {
        self.part_type == MBR_TYPE_EXTENDED_CHS || self.part_type == MBR_TYPE_EXTENDED_LBA
    }

    /// Returns the exclusive ending LBA (`lba_first + sector_count`), checking overflow.
    pub const fn lba_end(&self) -> Result<u32, Errno> {
        match self.lba_first.checked_add(self.sector_count) {
            Some(end) => Ok(end),
            None => Err(Errno::Eoverflow),
        }
    }

    /// Encodes the 16-byte partition entry into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        let slice = dst.get_mut(0..MBR_PART_ENTRY_LEN).ok_or(Errno::Enospc)?;
        let status_slot = slice.first_mut().ok_or(Errno::Enospc)?;
        *status_slot = self.status;
        let chs1 = slice.get_mut(1..4).ok_or(Errno::Enospc)?;
        chs1.copy_from_slice(&self.chs_first);
        let type_slot = slice.get_mut(4).ok_or(Errno::Enospc)?;
        *type_slot = self.part_type;
        let chs2 = slice.get_mut(5..8).ok_or(Errno::Enospc)?;
        chs2.copy_from_slice(&self.chs_last);
        write_u32_le(slice, 8, self.lba_first)?;
        write_u32_le(slice, 12, self.sector_count)?;
        Ok(MBR_PART_ENTRY_LEN)
    }

    /// Decodes a 16-byte partition entry from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let slice = src.get(0..MBR_PART_ENTRY_LEN).ok_or(Errno::Einval)?;
        let status = *slice.first().ok_or(Errno::Einval)?;
        let mut chs_first = [0u8; 3];
        chs_first.copy_from_slice(slice.get(1..4).ok_or(Errno::Einval)?);
        let part_type = *slice.get(4).ok_or(Errno::Einval)?;
        let mut chs_last = [0u8; 3];
        chs_last.copy_from_slice(slice.get(5..8).ok_or(Errno::Einval)?);
        let lba_first = read_u32_le(slice, 8)?;
        let sector_count = read_u32_le(slice, 12)?;
        Ok(Self {
            status,
            chs_first,
            part_type,
            chs_last,
            lba_first,
            sector_count,
        })
    }
}

/// Parsed and validated MBR primary partition table.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct Mbr {
    pub entries: [MbrPartEntry; MBR_PART_COUNT],
}

impl Mbr {
    /// Checks that all active partition entries have non-overflowing LBA ranges
    /// and do not overlap one another (`Errno::Ebusy` on overlap).
    pub fn validate_no_overlap(&self) -> Result<(), Errno> {
        for (i, a) in self.entries.iter().enumerate() {
            if !a.is_active() {
                continue;
            }
            let a_start = a.lba_first;
            let a_end = a.lba_end()?;
            for b in self.entries.iter().skip(i.checked_add(1).ok_or(Errno::Eoverflow)?) {
                if !b.is_active() {
                    continue;
                }
                let b_start = b.lba_first;
                let b_end = b.lba_end()?;
                if a_start < b_end && b_start < a_end {
                    return Err(Errno::Ebusy);
                }
            }
        }
        Ok(())
    }

    /// Writes the 4 partition entries and `0x55AA` boot signature into a 512-byte sector.
    pub fn encode_into_sector(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate_no_overlap()?;
        if dst.len() < MBR_SECTOR_LEN {
            return Err(Errno::Enospc);
        }
        for (idx, entry) in self.entries.iter().enumerate() {
            let offset = MBR_PART_TABLE_OFFSET
                .checked_add(idx.checked_mul(MBR_PART_ENTRY_LEN).ok_or(Errno::Eoverflow)?)
                .ok_or(Errno::Eoverflow)?;
            let end = offset.checked_add(MBR_PART_ENTRY_LEN).ok_or(Errno::Eoverflow)?;
            let slot = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
            let _ = entry.encode(slot)?;
        }
        let sig_slot = dst
            .get_mut(MBR_SIG_OFFSET..MBR_SECTOR_LEN)
            .ok_or(Errno::Enospc)?;
        sig_slot.copy_from_slice(&MBR_BOOT_SIG_BYTES);
        Ok(MBR_SECTOR_LEN)
    }

    /// Parses and validates a 512-byte MBR sector.
    pub fn decode(sector: &[u8]) -> Result<Self, Errno> {
        if sector.len() < MBR_SECTOR_LEN {
            return Err(Errno::Einval);
        }
        let sig = sector
            .get(MBR_SIG_OFFSET..MBR_SECTOR_LEN)
            .ok_or(Errno::Einval)?;
        if sig != MBR_BOOT_SIG_BYTES {
            return Err(Errno::Einval);
        }
        let mut entries = [MbrPartEntry::default(); MBR_PART_COUNT];
        for (idx, dst) in entries.iter_mut().enumerate() {
            let offset = MBR_PART_TABLE_OFFSET
                .checked_add(idx.checked_mul(MBR_PART_ENTRY_LEN).ok_or(Errno::Eoverflow)?)
                .ok_or(Errno::Eoverflow)?;
            let end = offset.checked_add(MBR_PART_ENTRY_LEN).ok_or(Errno::Eoverflow)?;
            let slot = sector.get(offset..end).ok_or(Errno::Einval)?;
            *dst = MbrPartEntry::decode(slot)?;
        }
        let mbr = Self { entries };
        mbr.validate_no_overlap()?;
        Ok(mbr)
    }

    /// Computes a deterministic FNV-1a digest of the MBR partition entries.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&MBR_BOOT_SIG_BYTES);
        for entry in &self.entries {
            hasher.write_bytes(&[entry.status]);
            hasher.write_bytes(&entry.chs_first);
            hasher.write_bytes(&[entry.part_type]);
            hasher.write_bytes(&entry.chs_last);
            hasher.write_u32(entry.lba_first);
            hasher.write_u32(entry.sector_count);
        }
        hasher.finish()
    }
}
