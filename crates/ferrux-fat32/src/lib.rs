//! Deterministic, zero-allocation FAT32 BPB (BIOS Parameter Block), entry
//! classification, and FSInfo sector parser/validator.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`Fat32Bpb`]: 512-byte boot sector codec enforcing `0x55AA` boot signature,
//!   power-of-two `bytes_per_sector` (`512..=4096`) and `sectors_per_cluster`,
//!   non-zero `reserved_sectors`/`num_fats`/`sectors_per_fat_32`, and
//!   `root_cluster >= 2`, with overflow-safe `fat_start_lba`, `data_start_lba`,
//!   and `cluster_to_lba`.
//! - [`Fat32EntryKind`] and [`classify_entry`] for 28-bit FAT32 cluster entries.
//! - [`FsInfo`]: 512-byte FSInfo sector codec validating lead, struc, and trail
//!   signatures.
//! - Deterministic `hash_state` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of a standard FAT32 boot or FSInfo sector.
pub const FAT32_SECTOR_LEN: usize = 512;
/// Offset of the 2-byte boot signature in a FAT32 boot sector.
pub const FAT32_BOOT_SIG_OFFSET: usize = 510;
/// Little-endian boot signature bytes (`0x55`, `0xAA`).
pub const FAT32_BOOT_SIG_BYTES: [u8; 2] = [0x55, 0xaa];

/// FSInfo lead signature (`"RRaA"` LE).
pub const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
/// FSInfo structure signature (`"rrAa"` LE) at offset `484`.
pub const FSINFO_STRUC_SIG: u32 = 0x6141_7272;
/// FSInfo trailing signature at offset `508`.
pub const FSINFO_TRAIL_SIG: u32 = 0xaa55_0000;
/// Byte offset of `FSINFO_STRUC_SIG`.
pub const FSINFO_STRUC_SIG_OFFSET: usize = 484;
/// Byte offset of `free_count`.
pub const FSINFO_FREE_COUNT_OFFSET: usize = 488;
/// Byte offset of `next_free`.
pub const FSINFO_NEXT_FREE_OFFSET: usize = 492;
/// Byte offset of `FSINFO_TRAIL_SIG`.
pub const FSINFO_TRAIL_SIG_OFFSET: usize = 508;

/// Mask isolating the 28-bit FAT32 cluster entry value.
pub const FAT32_ENTRY_MASK: u32 = 0x0fff_ffff;

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(slice);
    Ok(u32::from_le_bytes(bytes))
}

fn write_u16_le(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// Classification of a 28-bit FAT32 allocation table entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Fat32EntryKind {
    Free,
    Reserved,
    Data(u32),
    Bad,
    EndOfChain,
}

/// Classifies a raw FAT32 table entry (ignoring the top 4 reserved bits).
#[must_use]
pub const fn classify_entry(raw: u32) -> Fat32EntryKind {
    let val = raw & FAT32_ENTRY_MASK;
    match val {
        0 => Fat32EntryKind::Free,
        1 | 0x0fff_fff0..=0x0fff_fff6 => Fat32EntryKind::Reserved,
        0x0fff_fff7 => Fat32EntryKind::Bad,
        0x0fff_fff8..=0x0fff_ffff => Fat32EntryKind::EndOfChain,
        next => Fat32EntryKind::Data(next),
    }
}

/// Validated FAT32 BIOS Parameter Block (BPB).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct Fat32Bpb {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub total_sectors_32: u32,
    pub sectors_per_fat_32: u32,
    pub root_cluster: u32,
    pub fsinfo_sector: u16,
    pub backup_boot_sector: u16,
}

impl Fat32Bpb {
    /// Validates FAT32 geometry constraints.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.bytes_per_sector < 512
            || self.bytes_per_sector > 4096
            || !self.bytes_per_sector.is_power_of_two()
        {
            return Err(Errno::Einval);
        }
        if self.sectors_per_cluster == 0 || !self.sectors_per_cluster.is_power_of_two() {
            return Err(Errno::Einval);
        }
        if self.reserved_sectors == 0 || self.num_fats == 0 || self.sectors_per_fat_32 == 0 {
            return Err(Errno::Einval);
        }
        if self.root_cluster < 2 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// First LBA of the primary FAT table.
    #[must_use]
    pub const fn fat_start_lba(&self) -> u32 {
        self.reserved_sectors as u32
    }

    /// First LBA of the data region (`reserved_sectors + num_fats * sectors_per_fat_32`).
    pub const fn data_start_lba(&self) -> Result<u32, Errno> {
        let Some(fats_total) = (self.num_fats as u32).checked_mul(self.sectors_per_fat_32) else {
            return Err(Errno::Eoverflow);
        };
        match (self.reserved_sectors as u32).checked_add(fats_total) {
            Some(lba) => Ok(lba),
            None => Err(Errno::Eoverflow),
        }
    }

    /// Converts a cluster number (`>= 2`) to its starting LBA.
    pub const fn cluster_to_lba(&self, cluster: u32) -> Result<u32, Errno> {
        if cluster < 2 {
            return Err(Errno::Einval);
        }
        let data_start = match self.data_start_lba() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let Some(delta) = cluster.checked_sub(2) else {
            return Err(Errno::Einval);
        };
        let Some(offset) = delta.checked_mul(self.sectors_per_cluster as u32) else {
            return Err(Errno::Eoverflow);
        };
        match data_start.checked_add(offset) {
            Some(lba) => Ok(lba),
            None => Err(Errno::Eoverflow),
        }
    }

    /// Encodes the validated BPB fields and `0x55AA` signature into a 512-byte boot sector.
    pub fn encode_into_sector(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        if dst.len() < FAT32_SECTOR_LEN {
            return Err(Errno::Enospc);
        }
        write_u16_le(dst, 11, self.bytes_per_sector)?;
        let spc = dst.get_mut(13).ok_or(Errno::Enospc)?;
        *spc = self.sectors_per_cluster;
        write_u16_le(dst, 14, self.reserved_sectors)?;
        let nf = dst.get_mut(16).ok_or(Errno::Enospc)?;
        *nf = self.num_fats;
        write_u32_le(dst, 32, self.total_sectors_32)?;
        write_u32_le(dst, 36, self.sectors_per_fat_32)?;
        write_u32_le(dst, 44, self.root_cluster)?;
        write_u16_le(dst, 48, self.fsinfo_sector)?;
        write_u16_le(dst, 50, self.backup_boot_sector)?;
        let sig = dst
            .get_mut(FAT32_BOOT_SIG_OFFSET..FAT32_SECTOR_LEN)
            .ok_or(Errno::Enospc)?;
        sig.copy_from_slice(&FAT32_BOOT_SIG_BYTES);
        Ok(FAT32_SECTOR_LEN)
    }

    /// Parses and validates a 512-byte FAT32 boot sector.
    pub fn decode(sector: &[u8]) -> Result<Self, Errno> {
        if sector.len() < FAT32_SECTOR_LEN {
            return Err(Errno::Einval);
        }
        let sig = sector
            .get(FAT32_BOOT_SIG_OFFSET..FAT32_SECTOR_LEN)
            .ok_or(Errno::Einval)?;
        if sig != FAT32_BOOT_SIG_BYTES {
            return Err(Errno::Einval);
        }
        let bpb = Self {
            bytes_per_sector: read_u16_le(sector, 11)?,
            sectors_per_cluster: *sector.get(13).ok_or(Errno::Einval)?,
            reserved_sectors: read_u16_le(sector, 14)?,
            num_fats: *sector.get(16).ok_or(Errno::Einval)?,
            total_sectors_32: read_u32_le(sector, 32)?,
            sectors_per_fat_32: read_u32_le(sector, 36)?,
            root_cluster: read_u32_le(sector, 44)?,
            fsinfo_sector: read_u16_le(sector, 48)?,
            backup_boot_sector: read_u16_le(sector, 50)?,
        };
        bpb.validate()?;
        Ok(bpb)
    }

    /// Computes a deterministic FNV-1a digest of the BPB fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&self.bytes_per_sector.to_le_bytes());
        hasher.write_bytes(&[self.sectors_per_cluster, self.num_fats]);
        hasher.write_bytes(&self.reserved_sectors.to_le_bytes());
        hasher.write_u32(self.total_sectors_32);
        hasher.write_u32(self.sectors_per_fat_32);
        hasher.write_u32(self.root_cluster);
        hasher.write_bytes(&self.fsinfo_sector.to_le_bytes());
        hasher.write_bytes(&self.backup_boot_sector.to_le_bytes());
        hasher.finish()
    }
}

/// 512-byte FAT32 FSInfo sector payload.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct FsInfo {
    pub free_count: u32,
    pub next_free: u32,
}

impl FsInfo {
    /// Encodes the FSInfo signatures and counts into a 512-byte sector.
    pub fn encode_into_sector(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < FAT32_SECTOR_LEN {
            return Err(Errno::Enospc);
        }
        write_u32_le(dst, 0, FSINFO_LEAD_SIG)?;
        write_u32_le(dst, FSINFO_STRUC_SIG_OFFSET, FSINFO_STRUC_SIG)?;
        write_u32_le(dst, FSINFO_FREE_COUNT_OFFSET, self.free_count)?;
        write_u32_le(dst, FSINFO_NEXT_FREE_OFFSET, self.next_free)?;
        write_u32_le(dst, FSINFO_TRAIL_SIG_OFFSET, FSINFO_TRAIL_SIG)?;
        Ok(FAT32_SECTOR_LEN)
    }

    /// Decodes and validates all three FSInfo signatures from a 512-byte sector.
    pub fn decode(sector: &[u8]) -> Result<Self, Errno> {
        if sector.len() < FAT32_SECTOR_LEN {
            return Err(Errno::Einval);
        }
        if read_u32_le(sector, 0)? != FSINFO_LEAD_SIG
            || read_u32_le(sector, FSINFO_STRUC_SIG_OFFSET)? != FSINFO_STRUC_SIG
            || read_u32_le(sector, FSINFO_TRAIL_SIG_OFFSET)? != FSINFO_TRAIL_SIG
        {
            return Err(Errno::Einval);
        }
        Ok(Self {
            free_count: read_u32_le(sector, FSINFO_FREE_COUNT_OFFSET)?,
            next_free: read_u32_le(sector, FSINFO_NEXT_FREE_OFFSET)?,
        })
    }

    /// Computes a deterministic FNV-1a digest of the FSInfo counts.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(FSINFO_LEAD_SIG);
        hasher.write_u32(self.free_count);
        hasher.write_u32(self.next_free);
        hasher.finish()
    }
}
