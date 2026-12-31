//! Deterministic, zero-allocation OCFS2 superblock header codec and validator.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`OCFS2_SUPER_BLOCK_SIGNATURE`] (`"OCFSV2\0\0"`) and [`OCFS2_SB_HDR_LEN`].
//! - [`Ocfs2Superblock`] little-endian encode/decode enforcing signature,
//!   `s_blocksize_bits` in `9..=12`, `s_clustersize_bits` in `12..=20`,
//!   `s_clustersize_bits >= s_blocksize_bits`, `s_major_rev_level == 0`, and
//!   `s_max_slots > 0` (`Errno::Einval`).
//! - Checked [`Ocfs2Superblock::block_size`] and [`Ocfs2Superblock::cluster_size`]
//!   helpers and deterministic FNV-1a [`Ocfs2Superblock::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// 8-byte OCFS2 superblock signature (`"OCFSV2\0\0"`).
pub const OCFS2_SUPER_BLOCK_SIGNATURE: [u8; 8] = *b"OCFSV2\0\0";
/// Byte length of the serialized core OCFS2 superblock header.
pub const OCFS2_SB_HDR_LEN: usize = 140;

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

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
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

/// Core little-endian fields of an OCFS2 superblock header.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Ocfs2Superblock {
    pub i_signature: [u8; 8],
    pub s_major_rev_level: u16,
    pub s_minor_rev_level: u16,
    pub s_mnt_count: u16,
    pub s_max_mnt_count: u16,
    pub s_state: u16,
    pub s_errors: u16,
    pub s_blocksize_bits: u32,
    pub s_clustersize_bits: u32,
    pub s_max_slots: u16,
    pub s_root_blkno: u64,
    pub s_system_dir_blkno: u64,
    pub s_feature_compat: u32,
    pub s_feature_incompat: u32,
    pub s_feature_ro_compat: u32,
    pub s_uuid: [u8; 16],
    pub s_label: [u8; 64],
}

impl Ocfs2Superblock {
    /// Returns the filesystem block size in bytes (`1u32 << s_blocksize_bits`).
    pub fn block_size(&self) -> Result<u32, Errno> {
        if !(9..=12).contains(&self.s_blocksize_bits) {
            return Err(Errno::Einval);
        }
        1u32.checked_shl(self.s_blocksize_bits).ok_or(Errno::Einval)
    }

    /// Returns the filesystem cluster size in bytes (`1u32 << s_clustersize_bits`).
    pub fn cluster_size(&self) -> Result<u32, Errno> {
        if !(12..=20).contains(&self.s_clustersize_bits) {
            return Err(Errno::Einval);
        }
        1u32.checked_shl(self.s_clustersize_bits)
            .ok_or(Errno::Einval)
    }

    /// Validates signature, block/cluster shift ranges and ordering,
    /// `s_major_rev_level == 0`, and `s_max_slots > 0`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.i_signature != OCFS2_SUPER_BLOCK_SIGNATURE {
            return Err(Errno::Einval);
        }
        let _ = self.block_size()?;
        let _ = self.cluster_size()?;
        if self.s_clustersize_bits < self.s_blocksize_bits {
            return Err(Errno::Einval);
        }
        if self.s_major_rev_level != 0 || self.s_max_slots == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the validated superblock header into `dst` (at least [`OCFS2_SB_HDR_LEN`] bytes).
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        if dst.len() < OCFS2_SB_HDR_LEN {
            return Err(Errno::Enospc);
        }
        let sig_dst = dst.get_mut(0..8).ok_or(Errno::Enospc)?;
        sig_dst.copy_from_slice(&self.i_signature);
        write_u16_le(dst, 8, self.s_major_rev_level)?;
        write_u16_le(dst, 10, self.s_minor_rev_level)?;
        write_u16_le(dst, 12, self.s_mnt_count)?;
        write_u16_le(dst, 14, self.s_max_mnt_count)?;
        write_u16_le(dst, 16, self.s_state)?;
        write_u16_le(dst, 18, self.s_errors)?;
        write_u32_le(dst, 20, self.s_blocksize_bits)?;
        write_u32_le(dst, 24, self.s_clustersize_bits)?;
        write_u16_le(dst, 28, self.s_max_slots)?;
        write_u16_le(dst, 30, 0)?;
        write_u64_le(dst, 32, self.s_root_blkno)?;
        write_u64_le(dst, 40, self.s_system_dir_blkno)?;
        write_u32_le(dst, 48, self.s_feature_compat)?;
        write_u32_le(dst, 52, self.s_feature_incompat)?;
        write_u32_le(dst, 56, self.s_feature_ro_compat)?;
        let uuid_dst = dst.get_mut(60..76).ok_or(Errno::Enospc)?;
        uuid_dst.copy_from_slice(&self.s_uuid);
        let label_dst = dst.get_mut(76..140).ok_or(Errno::Enospc)?;
        label_dst.copy_from_slice(&self.s_label);
        Ok(OCFS2_SB_HDR_LEN)
    }

    /// Decodes and validates a little-endian OCFS2 superblock header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < OCFS2_SB_HDR_LEN {
            return Err(Errno::Einval);
        }
        let mut i_signature = [0u8; 8];
        i_signature.copy_from_slice(src.get(0..8).ok_or(Errno::Einval)?);
        let mut s_uuid = [0u8; 16];
        s_uuid.copy_from_slice(src.get(60..76).ok_or(Errno::Einval)?);
        let mut s_label = [0u8; 64];
        s_label.copy_from_slice(src.get(76..140).ok_or(Errno::Einval)?);
        let sb = Self {
            i_signature,
            s_major_rev_level: read_u16_le(src, 8)?,
            s_minor_rev_level: read_u16_le(src, 10)?,
            s_mnt_count: read_u16_le(src, 12)?,
            s_max_mnt_count: read_u16_le(src, 14)?,
            s_state: read_u16_le(src, 16)?,
            s_errors: read_u16_le(src, 18)?,
            s_blocksize_bits: read_u32_le(src, 20)?,
            s_clustersize_bits: read_u32_le(src, 24)?,
            s_max_slots: read_u16_le(src, 28)?,
            s_root_blkno: read_u64_le(src, 32)?,
            s_system_dir_blkno: read_u64_le(src, 40)?,
            s_feature_compat: read_u32_le(src, 48)?,
            s_feature_incompat: read_u32_le(src, 52)?,
            s_feature_ro_compat: read_u32_le(src, 56)?,
            s_uuid,
            s_label,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Computes a deterministic FNV-1a digest of the superblock fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&self.i_signature);
        hasher.write_bytes(&self.s_major_rev_level.to_le_bytes());
        hasher.write_bytes(&self.s_minor_rev_level.to_le_bytes());
        hasher.write_bytes(&self.s_mnt_count.to_le_bytes());
        hasher.write_bytes(&self.s_max_mnt_count.to_le_bytes());
        hasher.write_bytes(&self.s_state.to_le_bytes());
        hasher.write_bytes(&self.s_errors.to_le_bytes());
        hasher.write_u32(self.s_blocksize_bits);
        hasher.write_u32(self.s_clustersize_bits);
        hasher.write_bytes(&self.s_max_slots.to_le_bytes());
        hasher.write_u64(self.s_root_blkno);
        hasher.write_u64(self.s_system_dir_blkno);
        hasher.write_u32(self.s_feature_compat);
        hasher.write_u32(self.s_feature_incompat);
        hasher.write_u32(self.s_feature_ro_compat);
        hasher.write_bytes(&self.s_uuid);
        hasher.write_bytes(&self.s_label);
        hasher.finish()
    }
}