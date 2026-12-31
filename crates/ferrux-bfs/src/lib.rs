//! Deterministic, zero-allocation SCO UnixWare BFS (Boot File System)
//! superblock and inode codec and validator.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`BFS_MAGIC`] (`0x1BAD_FACE`), [`BFS_SB_LEN`] (`12`), and [`BFS_INODE_LEN`] (`64`).
//! - [`BfsSuperblock`] little-endian encode/decode enforcing `s_magic == BFS_MAGIC`,
//!   `s_end > 0`, and `s_start < s_end` (`Errno::Einval`).
//! - [`BfsInode`] 64-byte little-endian encode/decode validating `i_ino > 0`
//!   and `i_eblock >= i_sblock` (`Errno::Einval`).
//! - Deterministic FNV-1a `hash_state()` helpers on both types.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Magic number for SCO UnixWare BFS superblocks.
pub const BFS_MAGIC: u32 = 0x1BAD_FACE;
/// Byte length of the serialized core BFS superblock header.
pub const BFS_SB_LEN: usize = 12;
/// Byte length of an on-disk BFS inode (`struct bfs_inode`).
pub const BFS_INODE_LEN: usize = 64;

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

/// Core little-endian fields of an SCO UnixWare BFS superblock.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct BfsSuperblock {
    pub s_magic: u32,
    pub s_start: u32,
    pub s_end: u32,
}

impl BfsSuperblock {
    /// Validates `s_magic == BFS_MAGIC`, `s_end > 0`, and `s_start < s_end`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.s_magic != BFS_MAGIC || self.s_end == 0 || self.s_start >= self.s_end {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the validated superblock into `dst` (at least [`BFS_SB_LEN`] bytes).
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        if dst.len() < BFS_SB_LEN {
            return Err(Errno::Enospc);
        }
        write_u32_le(dst, 0, self.s_magic)?;
        write_u32_le(dst, 4, self.s_start)?;
        write_u32_le(dst, 8, self.s_end)?;
        Ok(BFS_SB_LEN)
    }

    /// Decodes and validates a little-endian BFS superblock from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < BFS_SB_LEN {
            return Err(Errno::Einval);
        }
        let sb = Self {
            s_magic: read_u32_le(src, 0)?,
            s_start: read_u32_le(src, 4)?,
            s_end: read_u32_le(src, 8)?,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Computes a deterministic FNV-1a digest of the superblock fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.s_magic);
        hasher.write_u32(self.s_start);
        hasher.write_u32(self.s_end);
        hasher.finish()
    }
}

/// 64-byte little-endian SCO UnixWare BFS inode (`struct bfs_inode`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct BfsInode {
    pub i_ino: u16,
    pub i_vtype: u32,
    pub i_mode: u32,
    pub i_uid: u32,
    pub i_gid: u32,
    pub i_nlink: u32,
    pub i_atime: u32,
    pub i_mtime: u32,
    pub i_ctime: u32,
    pub i_sblock: u32,
    pub i_eblock: u32,
    pub i_eoffset: u32,
}

impl BfsInode {
    /// Validates `i_ino > 0` and `i_eblock >= i_sblock`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.i_ino == 0 || self.i_eblock < self.i_sblock {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the validated 64-byte inode into `dst` (at least [`BFS_INODE_LEN`] bytes).
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let target = dst.get_mut(..BFS_INODE_LEN).ok_or(Errno::Enospc)?;
        target.fill(0);
        write_u16_le(target, 0, self.i_ino)?;
        write_u32_le(target, 4, self.i_sblock)?;
        write_u32_le(target, 8, self.i_eblock)?;
        write_u32_le(target, 12, self.i_eoffset)?;
        write_u32_le(target, 16, self.i_vtype)?;
        write_u32_le(target, 20, self.i_mode)?;
        write_u32_le(target, 24, self.i_uid)?;
        write_u32_le(target, 28, self.i_gid)?;
        write_u32_le(target, 32, self.i_nlink)?;
        write_u32_le(target, 36, self.i_atime)?;
        write_u32_le(target, 40, self.i_mtime)?;
        write_u32_le(target, 44, self.i_ctime)?;
        Ok(BFS_INODE_LEN)
    }

    /// Decodes and validates a 64-byte little-endian BFS inode from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let raw = src.get(..BFS_INODE_LEN).ok_or(Errno::Einval)?;
        let inode = Self {
            i_ino: read_u16_le(raw, 0)?,
            i_sblock: read_u32_le(raw, 4)?,
            i_eblock: read_u32_le(raw, 8)?,
            i_eoffset: read_u32_le(raw, 12)?,
            i_vtype: read_u32_le(raw, 16)?,
            i_mode: read_u32_le(raw, 20)?,
            i_uid: read_u32_le(raw, 24)?,
            i_gid: read_u32_le(raw, 28)?,
            i_nlink: read_u32_le(raw, 32)?,
            i_atime: read_u32_le(raw, 36)?,
            i_mtime: read_u32_le(raw, 40)?,
            i_ctime: read_u32_le(raw, 44)?,
        };
        inode.validate()?;
        Ok(inode)
    }

    /// Computes a deterministic FNV-1a digest of the inode fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&self.i_ino.to_le_bytes());
        hasher.write_u32(self.i_sblock);
        hasher.write_u32(self.i_eblock);
        hasher.write_u32(self.i_eoffset);
        hasher.write_u32(self.i_vtype);
        hasher.write_u32(self.i_mode);
        hasher.write_u32(self.i_uid);
        hasher.write_u32(self.i_gid);
        hasher.write_u32(self.i_nlink);
        hasher.write_u32(self.i_atime);
        hasher.write_u32(self.i_mtime);
        hasher.write_u32(self.i_ctime);
        hasher.finish()
    }
}
