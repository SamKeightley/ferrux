//! Deterministic, zero-allocation CramFS 76-byte superblock codec and validator.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`CRAMFS_MAGIC`] (`0x28CD_3D45`), [`CRAMFS_SIGNATURE`] (`"Compressed ROMFS"`),
//!   and [`CRAMFS_SUPER_LEN`] (`76`).
//! - [`CramfsFsid`] and [`CramfsSuperblock`] little-endian encode/decode enforcing
//!   magic, signature, and `size >= 76` (`Errno::Einval`).
//! - Standard `FLAG_*` constants and helper methods.
//! - Deterministic [`CramfsSuperblock::hash_state`] helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// CramFS little-endian superblock magic number.
pub const CRAMFS_MAGIC: u32 = 0x28cd_3d45;
/// Required 16-byte CramFS superblock signature.
pub const CRAMFS_SIGNATURE: [u8; 16] = *b"Compressed ROMFS";
/// Byte length of the CramFS superblock including the 12-byte root inode (`struct cramfs_super`).
pub const CRAMFS_SUPER_LEN: usize = 76;

/// Flag: fsid version 2 (`crc`, `edition`, `blocks`, `files` populated).
pub const FLAG_FSID_VERSION_2: u32 = 0x0000_0001;
/// Flag: directory entries are sorted.
pub const FLAG_SORTED_DIRS: u32 = 0x0000_0002;
/// Flag: filesystem contains holes.
pub const FLAG_HOLES: u32 = 0x0000_0100;
/// Flag: wrong signature recorded.
pub const FLAG_WRONG_SIGNATURE: u32 = 0x0000_0200;
/// Flag: shifted root offset encoding.
pub const FLAG_SHIFTED_ROOT_OFFSET: u32 = 0x0000_0400;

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

/// CramFS filesystem ID metadata (`struct cramfs_info`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct CramfsFsid {
    pub crc: u32,
    pub edition: u32,
    pub blocks: u32,
    pub files: u32,
}

/// 76-byte little-endian CramFS superblock (`struct cramfs_super`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CramfsSuperblock {
    pub magic: u32,
    pub size: u32,
    pub flags: u32,
    pub future: u32,
    pub signature: [u8; 16],
    pub fsid: CramfsFsid,
    pub name: [u8; 16],
    pub root: [u8; 12],
}

impl Default for CramfsSuperblock {
    fn default() -> Self {
        Self {
            magic: CRAMFS_MAGIC,
            size: CRAMFS_SUPER_LEN as u32,
            flags: 0,
            future: 0,
            signature: CRAMFS_SIGNATURE,
            fsid: CramfsFsid::default(),
            name: [0u8; 16],
            root: [0u8; 12],
        }
    }
}

impl CramfsSuperblock {
    /// Validates `magic`, `signature`, and `size >= CRAMFS_SUPER_LEN`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.magic != CRAMFS_MAGIC {
            return Err(Errno::Einval);
        }
        if (self.size as usize) < CRAMFS_SUPER_LEN {
            return Err(Errno::Einval);
        }
        if u128::from_le_bytes(self.signature) != u128::from_le_bytes(CRAMFS_SIGNATURE) {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns `true` if all bits in `flag` are set.
    #[must_use]
    pub const fn has_flag(&self, flag: u32) -> bool {
        (self.flags & flag) == flag
    }

    /// Returns `true` if `FLAG_FSID_VERSION_2` is set.
    #[must_use]
    pub const fn is_fsid_v2(&self) -> bool {
        self.has_flag(FLAG_FSID_VERSION_2)
    }

    /// Returns `true` if `FLAG_SORTED_DIRS` is set.
    #[must_use]
    pub const fn has_sorted_dirs(&self) -> bool {
        self.has_flag(FLAG_SORTED_DIRS)
    }

    /// Returns `true` if `FLAG_HOLES` is set.
    #[must_use]
    pub const fn has_holes(&self) -> bool {
        self.has_flag(FLAG_HOLES)
    }

    /// Returns `true` if `FLAG_SHIFTED_ROOT_OFFSET` is set.
    #[must_use]
    pub const fn has_shifted_root_offset(&self) -> bool {
        self.has_flag(FLAG_SHIFTED_ROOT_OFFSET)
    }

    /// Encodes the validated 76-byte superblock into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        if dst.len() < CRAMFS_SUPER_LEN {
            return Err(Errno::Enospc);
        }
        write_u32_le(dst, 0, self.magic)?;
        write_u32_le(dst, 4, self.size)?;
        write_u32_le(dst, 8, self.flags)?;
        write_u32_le(dst, 12, self.future)?;
        let sig_dst = dst.get_mut(16..32).ok_or(Errno::Enospc)?;
        sig_dst.copy_from_slice(&self.signature);
        write_u32_le(dst, 32, self.fsid.crc)?;
        write_u32_le(dst, 36, self.fsid.edition)?;
        write_u32_le(dst, 40, self.fsid.blocks)?;
        write_u32_le(dst, 44, self.fsid.files)?;
        let name_dst = dst.get_mut(48..64).ok_or(Errno::Enospc)?;
        name_dst.copy_from_slice(&self.name);
        let root_dst = dst.get_mut(64..76).ok_or(Errno::Enospc)?;
        root_dst.copy_from_slice(&self.root);
        Ok(CRAMFS_SUPER_LEN)
    }

    /// Decodes and validates a 76-byte little-endian CramFS superblock from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < CRAMFS_SUPER_LEN {
            return Err(Errno::Einval);
        }
        let mut signature = [0u8; 16];
        signature.copy_from_slice(src.get(16..32).ok_or(Errno::Einval)?);
        let mut name = [0u8; 16];
        name.copy_from_slice(src.get(48..64).ok_or(Errno::Einval)?);
        let mut root = [0u8; 12];
        root.copy_from_slice(src.get(64..76).ok_or(Errno::Einval)?);
        let sb = Self {
            magic: read_u32_le(src, 0)?,
            size: read_u32_le(src, 4)?,
            flags: read_u32_le(src, 8)?,
            future: read_u32_le(src, 12)?,
            signature,
            fsid: CramfsFsid {
                crc: read_u32_le(src, 32)?,
                edition: read_u32_le(src, 36)?,
                blocks: read_u32_le(src, 40)?,
                files: read_u32_le(src, 44)?,
            },
            name,
            root,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Computes a deterministic FNV-1a digest of the superblock.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.magic);
        hasher.write_u32(self.size);
        hasher.write_u32(self.flags);
        hasher.write_u32(self.future);
        hasher.write_bytes(&self.signature);
        hasher.write_u32(self.fsid.crc);
        hasher.write_u32(self.fsid.edition);
        hasher.write_u32(self.fsid.blocks);
        hasher.write_u32(self.fsid.files);
        hasher.write_bytes(&self.name);
        hasher.write_bytes(&self.root);
        hasher.finish()
    }
}
