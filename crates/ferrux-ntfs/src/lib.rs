//! Deterministic, zero-allocation NTFS 512-byte Boot Sector / BPB parser and
//! validator.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`NtfsBootSector`]: validates OEM ID `"NTFS    "`, boot signature `0x55AA`,
//!   power-of-two `bytes_per_sector` (`512..=4096`), `sectors_per_cluster`
//!   (power of 2 or negative shift), `total_sectors > 0`, and non-zero
//!   `mft_lcn`/`mft_mirr_lcn`.
//! - Signed byte-size decoding for `clusters_per_file_record` and
//!   `clusters_per_index_block` (negative `-k` means `2^k` bytes; positive `v`
//!   means `v * bytes_per_cluster`).
//! - Overflow-safe `bytes_per_cluster`, `cluster_to_lba`, `mft_lba`, and
//!   deterministic [`NtfsBootSector::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of an NTFS boot sector.
pub const NTFS_SECTOR_LEN: usize = 512;
/// Required 8-byte OEM signature at offset `3..11`.
pub const NTFS_OEM_ID: [u8; 8] = *b"NTFS    ";
/// Byte offset of the 2-byte boot signature.
pub const NTFS_BOOT_SIG_OFFSET: usize = 510;
/// Little-endian boot signature bytes (`0x55`, `0xAA`).
pub const NTFS_BOOT_SIG_BYTES: [u8; 2] = [0x55, 0xaa];

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u64_le(src: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Ok(u64::from_le_bytes(bytes))
}

fn write_u16_le(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u64_le(dst: &mut [u8], offset: usize, val: u64) -> Result<(), Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn decode_signed_size(val: i8, bytes_per_cluster: u64) -> Result<u64, Errno> {
    if val == 0 {
        return Err(Errno::Einval);
    }
    if val < 0 {
        let shift = u32::from(val.unsigned_abs());
        if shift >= 64 {
            return Err(Errno::Eoverflow);
        }
        1u64.checked_shl(shift).ok_or(Errno::Eoverflow)
    } else {
        u64::from(val as u8)
            .checked_mul(bytes_per_cluster)
            .ok_or(Errno::Eoverflow)
    }
}

/// Validated NTFS 512-byte boot sector / BPB fields.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct NtfsBootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_mirr_lcn: u64,
    pub clusters_per_file_record: i8,
    pub clusters_per_index_block: i8,
    pub volume_serial: u64,
}

impl NtfsBootSector {
    /// Computes cluster size in bytes, supporting positive power-of-two sector
    /// counts (`1..=128`) as well as negative shift encoding (`0xe1..=0xff`).
    pub fn bytes_per_cluster(&self) -> Result<u64, Errno> {
        let bps = u64::from(self.bytes_per_sector);
        if self.sectors_per_cluster == 0 {
            return Err(Errno::Einval);
        }
        if self.sectors_per_cluster <= 128 {
            if !self.sectors_per_cluster.is_power_of_two() {
                return Err(Errno::Einval);
            }
            bps.checked_mul(u64::from(self.sectors_per_cluster))
                .ok_or(Errno::Eoverflow)
        } else {
            let signed = self.sectors_per_cluster as i8;
            let shift = u32::from(signed.unsigned_abs());
            if shift > 30 {
                return Err(Errno::Einval);
            }
            1u64.checked_shl(shift).ok_or(Errno::Eoverflow)
        }
    }

    /// Validates NTFS BPB invariants.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.bytes_per_sector < 512
            || self.bytes_per_sector > 4096
            || !self.bytes_per_sector.is_power_of_two()
        {
            return Err(Errno::Einval);
        }
        let bpc = self.bytes_per_cluster()?;
        if bpc < u64::from(self.bytes_per_sector) {
            return Err(Errno::Einval);
        }
        if self.total_sectors == 0 || self.mft_lcn == 0 || self.mft_mirr_lcn == 0 {
            return Err(Errno::Einval);
        }
        let _ = decode_signed_size(self.clusters_per_file_record, bpc)?;
        let _ = decode_signed_size(self.clusters_per_index_block, bpc)?;
        Ok(())
    }

    /// Decodes the MFT file record size in bytes.
    pub fn file_record_size(&self) -> Result<u64, Errno> {
        let bpc = self.bytes_per_cluster()?;
        decode_signed_size(self.clusters_per_file_record, bpc)
    }

    /// Decodes the index block size in bytes.
    pub fn index_block_size(&self) -> Result<u64, Errno> {
        let bpc = self.bytes_per_cluster()?;
        decode_signed_size(self.clusters_per_index_block, bpc)
    }

    /// Converts a logical cluster number (`lcn`) to a starting LBA.
    pub fn cluster_to_lba(&self, lcn: u64) -> Result<u64, Errno> {
        let bpc = self.bytes_per_cluster()?;
        let bps = u64::from(self.bytes_per_sector);
        let spc = bpc.checked_div(bps).ok_or(Errno::Einval)?;
        if spc == 0 {
            return Err(Errno::Einval);
        }
        lcn.checked_mul(spc).ok_or(Errno::Eoverflow)
    }

    /// Returns the starting LBA of the Master File Table (`mft_lcn`).
    pub fn mft_lba(&self) -> Result<u64, Errno> {
        self.cluster_to_lba(self.mft_lcn)
    }

    /// Encodes the validated NTFS boot sector into a 512-byte buffer.
    pub fn encode_into_sector(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        if dst.len() < NTFS_SECTOR_LEN {
            return Err(Errno::Enospc);
        }
        let oem = dst.get_mut(3..11).ok_or(Errno::Enospc)?;
        oem.copy_from_slice(&NTFS_OEM_ID);
        write_u16_le(dst, 11, self.bytes_per_sector)?;
        let spc = dst.get_mut(13).ok_or(Errno::Enospc)?;
        *spc = self.sectors_per_cluster;
        write_u64_le(dst, 40, self.total_sectors)?;
        write_u64_le(dst, 48, self.mft_lcn)?;
        write_u64_le(dst, 56, self.mft_mirr_lcn)?;
        let cfr = dst.get_mut(64).ok_or(Errno::Enospc)?;
        *cfr = self.clusters_per_file_record as u8;
        let cib = dst.get_mut(68).ok_or(Errno::Enospc)?;
        *cib = self.clusters_per_index_block as u8;
        write_u64_le(dst, 72, self.volume_serial)?;
        let sig = dst
            .get_mut(NTFS_BOOT_SIG_OFFSET..NTFS_SECTOR_LEN)
            .ok_or(Errno::Enospc)?;
        sig.copy_from_slice(&NTFS_BOOT_SIG_BYTES);
        Ok(NTFS_SECTOR_LEN)
    }

    /// Parses and validates a 512-byte NTFS boot sector.
    pub fn decode(sector: &[u8]) -> Result<Self, Errno> {
        if sector.len() < NTFS_SECTOR_LEN {
            return Err(Errno::Einval);
        }
        let oem = sector.get(3..11).ok_or(Errno::Einval)?;
        if oem != NTFS_OEM_ID {
            return Err(Errno::Einval);
        }
        let sig = sector
            .get(NTFS_BOOT_SIG_OFFSET..NTFS_SECTOR_LEN)
            .ok_or(Errno::Einval)?;
        if sig != NTFS_BOOT_SIG_BYTES {
            return Err(Errno::Einval);
        }
        let bpb = Self {
            bytes_per_sector: read_u16_le(sector, 11)?,
            sectors_per_cluster: *sector.get(13).ok_or(Errno::Einval)?,
            total_sectors: read_u64_le(sector, 40)?,
            mft_lcn: read_u64_le(sector, 48)?,
            mft_mirr_lcn: read_u64_le(sector, 56)?,
            clusters_per_file_record: *sector.get(64).ok_or(Errno::Einval)? as i8,
            clusters_per_index_block: *sector.get(68).ok_or(Errno::Einval)? as i8,
            volume_serial: read_u64_le(sector, 72)?,
        };
        bpb.validate()?;
        Ok(bpb)
    }

    /// Computes a deterministic FNV-1a digest of the boot sector fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&NTFS_OEM_ID);
        hasher.write_bytes(&self.bytes_per_sector.to_le_bytes());
        hasher.write_bytes(&[
            self.sectors_per_cluster,
            self.clusters_per_file_record as u8,
            self.clusters_per_index_block as u8,
        ]);
        hasher.write_u64(self.total_sectors);
        hasher.write_u64(self.mft_lcn);
        hasher.write_u64(self.mft_mirr_lcn);
        hasher.write_u64(self.volume_serial);
        hasher.finish()
    }
}
