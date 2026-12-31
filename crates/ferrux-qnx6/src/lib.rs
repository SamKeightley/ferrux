#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// QNX6 Power-Safe Filesystem superblock magic number (little-endian).
pub const QNX6_SUPER_MAGIC: u32 = 0x6819_1122;

/// Minimum valid QNX6 block size in bytes.
pub const QNX6_MIN_BLOCKSIZE: u32 = 512;

/// Maximum valid QNX6 block size in bytes.
pub const QNX6_MAX_BLOCKSIZE: u32 = 32768;

/// Encoded byte length of the core `Qnx6Superblock` representation.
pub const QNX6_SUPERBLOCK_SIZE: usize = 92;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(arr))
}

fn read_bytes_16(bytes: &[u8], offset: usize) -> Result<[u8; 16], Errno> {
    let end = offset.checked_add(16).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    slice.try_into().map_err(|_| Errno::Einval)
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    target.copy_from_slice(src);
    Ok(())
}

/// Core little-endian QNX6 (Power-Safe Filesystem) superblock.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Qnx6Superblock {
    pub sb_magic: u32,
    pub sb_checksum: u32,
    pub sb_serial: u64,
    pub sb_ctime: u32,
    pub sb_atime: u32,
    pub sb_flags: u32,
    pub sb_version1: u16,
    pub sb_version2: u16,
    pub sb_volumeid: [u8; 16],
    pub sb_hostname: [u8; 16],
    pub sb_blocksize: u32,
    pub sb_num_inodes: u32,
    pub sb_free_inodes: u32,
    pub sb_num_blocks: u32,
    pub sb_free_blocks: u32,
    pub sb_allocgroup: u32,
    pub sb_num_groups: u32,
}

impl Qnx6Superblock {
    /// Validates magic, blocksize, and count invariants.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.sb_magic != QNX6_SUPER_MAGIC {
            return Err(Errno::Einval);
        }
        if !self.sb_blocksize.is_power_of_two()
            || self.sb_blocksize < QNX6_MIN_BLOCKSIZE
            || self.sb_blocksize > QNX6_MAX_BLOCKSIZE
        {
            return Err(Errno::Einval);
        }
        if self.sb_num_inodes == 0 || self.sb_num_blocks == 0 || self.sb_num_groups == 0 {
            return Err(Errno::Einval);
        }
        if self.sb_free_blocks > self.sb_num_blocks {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Validates invariants and encodes the core superblock into 92 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; QNX6_SUPERBLOCK_SIZE], Errno> {
        self.validate()?;
        let mut out = [0u8; QNX6_SUPERBLOCK_SIZE];
        write_slice(&mut out, 0, &self.sb_magic.to_le_bytes())?;
        write_slice(&mut out, 4, &self.sb_checksum.to_le_bytes())?;
        write_slice(&mut out, 8, &self.sb_serial.to_le_bytes())?;
        write_slice(&mut out, 16, &self.sb_ctime.to_le_bytes())?;
        write_slice(&mut out, 20, &self.sb_atime.to_le_bytes())?;
        write_slice(&mut out, 24, &self.sb_flags.to_le_bytes())?;
        write_slice(&mut out, 28, &self.sb_version1.to_le_bytes())?;
        write_slice(&mut out, 30, &self.sb_version2.to_le_bytes())?;
        write_slice(&mut out, 32, &self.sb_volumeid)?;
        write_slice(&mut out, 48, &self.sb_hostname)?;
        write_slice(&mut out, 64, &self.sb_blocksize.to_le_bytes())?;
        write_slice(&mut out, 68, &self.sb_num_inodes.to_le_bytes())?;
        write_slice(&mut out, 72, &self.sb_free_inodes.to_le_bytes())?;
        write_slice(&mut out, 76, &self.sb_num_blocks.to_le_bytes())?;
        write_slice(&mut out, 80, &self.sb_free_blocks.to_le_bytes())?;
        write_slice(&mut out, 84, &self.sb_allocgroup.to_le_bytes())?;
        write_slice(&mut out, 88, &self.sb_num_groups.to_le_bytes())?;
        Ok(out)
    }

    /// Decodes a core QNX6 superblock from little-endian bytes and validates invariants.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..QNX6_SUPERBLOCK_SIZE).ok_or(Errno::Einval)?;
        let sb = Self {
            sb_magic: read_u32_le(slice, 0)?,
            sb_checksum: read_u32_le(slice, 4)?,
            sb_serial: read_u64_le(slice, 8)?,
            sb_ctime: read_u32_le(slice, 16)?,
            sb_atime: read_u32_le(slice, 20)?,
            sb_flags: read_u32_le(slice, 24)?,
            sb_version1: read_u16_le(slice, 28)?,
            sb_version2: read_u16_le(slice, 30)?,
            sb_volumeid: read_bytes_16(slice, 32)?,
            sb_hostname: read_bytes_16(slice, 48)?,
            sb_blocksize: read_u32_le(slice, 64)?,
            sb_num_inodes: read_u32_le(slice, 68)?,
            sb_free_inodes: read_u32_le(slice, 72)?,
            sb_num_blocks: read_u32_le(slice, 76)?,
            sb_free_blocks: read_u32_le(slice, 80)?,
            sb_allocgroup: read_u32_le(slice, 84)?,
            sb_num_groups: read_u32_le(slice, 88)?,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all core superblock fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.sb_magic.to_le_bytes());
        h = fnv1a_update(h, &self.sb_checksum.to_le_bytes());
        h = fnv1a_update(h, &self.sb_serial.to_le_bytes());
        h = fnv1a_update(h, &self.sb_ctime.to_le_bytes());
        h = fnv1a_update(h, &self.sb_atime.to_le_bytes());
        h = fnv1a_update(h, &self.sb_flags.to_le_bytes());
        h = fnv1a_update(h, &self.sb_version1.to_le_bytes());
        h = fnv1a_update(h, &self.sb_version2.to_le_bytes());
        h = fnv1a_update(h, &self.sb_volumeid);
        h = fnv1a_update(h, &self.sb_hostname);
        h = fnv1a_update(h, &self.sb_blocksize.to_le_bytes());
        h = fnv1a_update(h, &self.sb_num_inodes.to_le_bytes());
        h = fnv1a_update(h, &self.sb_free_inodes.to_le_bytes());
        h = fnv1a_update(h, &self.sb_num_blocks.to_le_bytes());
        h = fnv1a_update(h, &self.sb_free_blocks.to_le_bytes());
        h = fnv1a_update(h, &self.sb_allocgroup.to_le_bytes());
        h = fnv1a_update(h, &self.sb_num_groups.to_le_bytes());
        h
    }
}