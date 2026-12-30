// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation exFAT boot sector parser/encoder & boot
//! checksum codec (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - 512-byte [`ExfatBootSector`] parser/encoder validating jump boot
//!   `[0xEB, 0x76, 0x90]`, `fs_name` `"EXFAT   "`, boot signature `[0x55, 0xAA]`,
//!   `bytes_per_sector_shift` (`9..=12`), `sectors_per_cluster_shift`,
//!   FAT/heap layout fields, and `first_cluster_of_root_dir >= 2`.
//! - Official exFAT boot checksum algorithm ([`exfat_boot_checksum`], 32-bit
//!   rotate-right-and-add skipping byte offsets 106, 107, and 112).
//! - Overflow-safe [`ExfatBootSector::cluster_to_lba`] helper.
//! - Deterministic FNV-1a [`ExfatBootSector::hash_state`] helper for
//!   deterministic simulation testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed size of an exFAT boot sector in bytes.
pub const EXFAT_BOOT_SECTOR_LEN: usize = 512;
/// Required x86 jump boot opcode bytes at offset `0..3`.
pub const EXFAT_JUMP_BOOT: [u8; 3] = [0xeb, 0x76, 0x90];
/// Required 8-byte filesystem name at offset `3..11`.
pub const EXFAT_FS_NAME: [u8; 8] = *b"EXFAT   ";
/// Required boot sector signature bytes at offset `510..512`.
pub const EXFAT_BOOT_SIGNATURE: [u8; 2] = [0x55, 0xaa];

/// Minimum valid `bytes_per_sector_shift` (512 bytes).
pub const MIN_SECTOR_SHIFT: u8 = 9;
/// Maximum valid `bytes_per_sector_shift` (4096 bytes).
pub const MAX_SECTOR_SHIFT: u8 = 12;
/// Maximum combined `bytes_per_sector_shift + sectors_per_cluster_shift` (32 MiB).
pub const MAX_CLUSTER_SIZE_SHIFT: u8 = 25;

/// Computes the official exFAT 32-bit boot checksum over `bytes` (skipping
/// offsets `106`, `107`, and `112`).
#[must_use]
pub fn exfat_boot_checksum(bytes: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for (idx, &byte) in bytes.iter().enumerate() {
        if idx == 106 || idx == 107 || idx == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(byte));
    }
    sum
}

/// Parsed fields of a 512-byte exFAT boot sector.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ExfatBootSector {
    pub partition_offset: u64,
    pub volume_length: u64,
    pub fat_offset: u32,
    pub fat_length: u32,
    pub cluster_heap_offset: u32,
    pub cluster_count: u32,
    pub first_cluster_of_root_dir: u32,
    pub volume_serial_number: u32,
    pub fs_revision: u16,
    pub volume_flags: u16,
    pub bytes_per_sector_shift: u8,
    pub sectors_per_cluster_shift: u8,
    pub number_of_fats: u8,
    pub drive_select: u8,
    pub percent_in_use: u8,
}

impl ExfatBootSector {
    /// Validates exFAT boot sector layout invariants.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.bytes_per_sector_shift < MIN_SECTOR_SHIFT
            || self.bytes_per_sector_shift > MAX_SECTOR_SHIFT
        {
            return Err(Errno::Einval);
        }
        let Some(total_shift) = self
            .bytes_per_sector_shift
            .checked_add(self.sectors_per_cluster_shift)
        else {
            return Err(Errno::Einval);
        };
        if total_shift > MAX_CLUSTER_SIZE_SHIFT {
            return Err(Errno::Einval);
        }
        if self.number_of_fats != 1 && self.number_of_fats != 2 {
            return Err(Errno::Einval);
        }
        if self.fat_offset == 0 || self.fat_length == 0 {
            return Err(Errno::Einval);
        }
        if self.cluster_count == 0 {
            return Err(Errno::Einval);
        }
        if self.cluster_heap_offset < self.fat_offset.saturating_add(self.fat_length) {
            return Err(Errno::Einval);
        }
        if self.first_cluster_of_root_dir < 2 {
            return Err(Errno::Einval);
        }
        let Some(max_cluster) = self.cluster_count.checked_add(1) else {
            return Err(Errno::Einval);
        };
        if self.first_cluster_of_root_dir > max_cluster {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the boot sector into a 512-byte buffer in little-endian layout.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let target = out.get_mut(..EXFAT_BOOT_SECTOR_LEN).ok_or(Errno::Einval)?;
        target.fill(0);

        write_bytes(target, 0, &EXFAT_JUMP_BOOT)?;
        write_bytes(target, 3, &EXFAT_FS_NAME)?;
        write_bytes(target, 64, &self.partition_offset.to_le_bytes())?;
        write_bytes(target, 72, &self.volume_length.to_le_bytes())?;
        write_bytes(target, 80, &self.fat_offset.to_le_bytes())?;
        write_bytes(target, 84, &self.fat_length.to_le_bytes())?;
        write_bytes(target, 88, &self.cluster_heap_offset.to_le_bytes())?;
        write_bytes(target, 92, &self.cluster_count.to_le_bytes())?;
        write_bytes(target, 96, &self.first_cluster_of_root_dir.to_le_bytes())?;
        write_bytes(target, 100, &self.volume_serial_number.to_le_bytes())?;
        write_bytes(target, 104, &self.fs_revision.to_le_bytes())?;
        write_bytes(target, 106, &self.volume_flags.to_le_bytes())?;
        write_byte(target, 108, self.bytes_per_sector_shift)?;
        write_byte(target, 109, self.sectors_per_cluster_shift)?;
        write_byte(target, 110, self.number_of_fats)?;
        write_byte(target, 111, self.drive_select)?;
        write_byte(target, 112, self.percent_in_use)?;
        write_bytes(target, 510, &EXFAT_BOOT_SIGNATURE)?;
        Ok(EXFAT_BOOT_SECTOR_LEN)
    }

    /// Parses and validates a 512-byte exFAT boot sector from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let slice = buf.get(..EXFAT_BOOT_SECTOR_LEN).ok_or(Errno::Einval)?;
        if read_array::<3>(slice, 0)? != EXFAT_JUMP_BOOT {
            return Err(Errno::Einval);
        }
        if read_array::<8>(slice, 3)? != EXFAT_FS_NAME {
            return Err(Errno::Einval);
        }
        if read_array::<2>(slice, 510)? != EXFAT_BOOT_SIGNATURE {
            return Err(Errno::Einval);
        }

        let sector = Self {
            partition_offset: u64::from_le_bytes(read_array::<8>(slice, 64)?),
            volume_length: u64::from_le_bytes(read_array::<8>(slice, 72)?),
            fat_offset: u32::from_le_bytes(read_array::<4>(slice, 80)?),
            fat_length: u32::from_le_bytes(read_array::<4>(slice, 84)?),
            cluster_heap_offset: u32::from_le_bytes(read_array::<4>(slice, 88)?),
            cluster_count: u32::from_le_bytes(read_array::<4>(slice, 92)?),
            first_cluster_of_root_dir: u32::from_le_bytes(read_array::<4>(slice, 96)?),
            volume_serial_number: u32::from_le_bytes(read_array::<4>(slice, 100)?),
            fs_revision: u16::from_le_bytes(read_array::<2>(slice, 104)?),
            volume_flags: u16::from_le_bytes(read_array::<2>(slice, 106)?),
            bytes_per_sector_shift: slice.get(108).copied().ok_or(Errno::Einval)?,
            sectors_per_cluster_shift: slice.get(109).copied().ok_or(Errno::Einval)?,
            number_of_fats: slice.get(110).copied().ok_or(Errno::Einval)?,
            drive_select: slice.get(111).copied().ok_or(Errno::Einval)?,
            percent_in_use: slice.get(112).copied().ok_or(Errno::Einval)?,
        };
        sector.validate()?;
        Ok(sector)
    }

    /// Computes the starting sector (LBA relative to partition) for `cluster`,
    /// returning `Err(Errno::Einval)` if out of range or `Err(Errno::Eoverflow)`
    /// on arithmetic overflow.
    pub fn cluster_to_lba(&self, cluster: u32) -> Result<u64, Errno> {
        if cluster < 2 {
            return Err(Errno::Einval);
        }
        let rel = cluster.saturating_sub(2);
        if rel >= self.cluster_count {
            return Err(Errno::Einval);
        }
        let sectors_per_cluster = 1u64
            .checked_shl(u32::from(self.sectors_per_cluster_shift))
            .ok_or(Errno::Eoverflow)?;
        let offset = u64::from(rel)
            .checked_mul(sectors_per_cluster)
            .ok_or(Errno::Eoverflow)?;
        u64::from(self.cluster_heap_offset)
            .checked_add(offset)
            .ok_or(Errno::Eoverflow)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the boot sector metadata.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.partition_offset);
        hasher.write_u64(self.volume_length);
        hasher.write_u32(self.fat_offset);
        hasher.write_u32(self.fat_length);
        hasher.write_u32(self.cluster_heap_offset);
        hasher.write_u32(self.cluster_count);
        hasher.write_u32(self.first_cluster_of_root_dir);
        hasher.write_u32(self.volume_serial_number);
        hasher.write_u32(u32::from(self.fs_revision));
        hasher.write_u32(u32::from(self.volume_flags));
        hasher.write_u32(u32::from(self.bytes_per_sector_shift));
        hasher.write_u32(u32::from(self.sectors_per_cluster_shift));
        hasher.write_u32(u32::from(self.number_of_fats));
        hasher.write_u32(u32::from(self.drive_select));
        hasher.write_u32(u32::from(self.percent_in_use));
        hasher.finish()
    }
}

fn write_byte(dst: &mut [u8], offset: usize, value: u8) -> Result<(), Errno> {
    let slot = dst.get_mut(offset).ok_or(Errno::Einval)?;
    *slot = value;
    Ok(())
}

fn write_bytes(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    slice.copy_from_slice(src);
    Ok(())
}

fn read_array<const N: usize>(src: &[u8], offset: usize) -> Result<[u8; N], Errno> {
    let end = offset.checked_add(N).ok_or(Errno::Einval)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}
