//! Deterministic, zero-allocation QNX4 filesystem superblock and inode entry codec (little-endian).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// QNX4 superblock magic number (`0x002F`, little-endian at offset 496).
pub const QNX4_SUPER_MAGIC: u16 = 0x002F;

/// Size of a QNX4 superblock sector in bytes.
pub const QNX4_SUPER_SIZE: usize = 512;

/// Byte offset of `QNX4_SUPER_MAGIC` inside the 512-byte superblock sector.
pub const QNX4_MAGIC_OFFSET: usize = 496;

/// Size of a QNX4 inode/directory entry in bytes.
pub const QNX4_INODE_SIZE: usize = 64;

/// Maximum filename length in a QNX4 directory entry (`di_fname`).
pub const QNX4_NAME_MAX: usize = 48;

// Superblock LE core field offsets inside the 512-byte sector.
const SB_OFF_NUM_INODES: usize = 0x00;
const SB_OFF_NUM_BLOCKS: usize = 0x04;
const SB_OFF_FIRST_BLK: usize = 0x08;

// Inode/directory entry LE field offsets inside the 64-byte record.
const DI_OFF_FNAME: usize = 0x00;
const DI_OFF_SIZE: usize = 0x30;
const DI_OFF_FIRST_XTNT: usize = 0x34;
const DI_OFF_NUM_XTNTS: usize = 0x38;
const DI_OFF_MODE: usize = 0x3A;
const DI_OFF_UID: usize = 0x3C;
const DI_OFF_GID: usize = 0x3E;
const DI_OFF_STATUS: usize = 0x3F;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// QNX4 superblock core fields (encoded in a 512-byte LE sector with magic at offset 496).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qnx4SuperBlock {
    /// Total number of inodes (`> 0`).
    pub num_inodes: u32,
    /// Total number of blocks (`> 0`).
    pub num_blocks: u32,
    /// First data block (`<= num_blocks`).
    pub first_blk: u32,
    /// Superblock magic (`QNX4_SUPER_MAGIC = 0x002F`).
    pub magic: u16,
}

/// 64-byte QNX4 directory/inode entry (little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qnx4InodeEntry {
    /// Null-padded filename bytes.
    pub di_fname: [u8; QNX4_NAME_MAX],
    /// File size in bytes.
    pub di_size: u32,
    /// First extent block number.
    pub di_first_xtnt: u32,
    /// Number of extents.
    pub di_num_xtnts: u16,
    /// File mode bits.
    pub di_mode: u16,
    /// Owner user ID.
    pub di_uid: u16,
    /// Owner group ID.
    pub di_gid: u8,
    /// Entry status flags.
    pub di_status: u8,
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let bytes: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let bytes: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u8(buf: &[u8], offset: usize) -> Result<u8, Errno> {
    buf.get(offset).copied().ok_or(Errno::Einval)
}

fn write_bytes(buf: &mut [u8], offset: usize, data: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(data.len()).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(offset..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(data);
    Ok(())
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

impl Qnx4SuperBlock {
    /// Validate core QNX4 superblock invariants.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.magic != QNX4_SUPER_MAGIC {
            return Err(Errno::Einval);
        }
        if self.num_inodes == 0 || self.num_blocks == 0 {
            return Err(Errno::Einval);
        }
        if self.first_blk > self.num_blocks {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Decode and validate a QNX4 superblock from a 512-byte little-endian sector.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < QNX4_SUPER_SIZE {
            return Err(Errno::Einval);
        }
        let sb = Self {
            num_inodes: read_u32_le(buf, SB_OFF_NUM_INODES)?,
            num_blocks: read_u32_le(buf, SB_OFF_NUM_BLOCKS)?,
            first_blk: read_u32_le(buf, SB_OFF_FIRST_BLK)?,
            magic: read_u16_le(buf, QNX4_MAGIC_OFFSET)?,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Validate and encode this superblock into a 512-byte little-endian sector buffer.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Errno> {
        self.validate()?;
        if out.len() < QNX4_SUPER_SIZE {
            return Err(Errno::Einval);
        }
        write_bytes(out, SB_OFF_NUM_INODES, &self.num_inodes.to_le_bytes())?;
        write_bytes(out, SB_OFF_NUM_BLOCKS, &self.num_blocks.to_le_bytes())?;
        write_bytes(out, SB_OFF_FIRST_BLK, &self.first_blk.to_le_bytes())?;
        write_bytes(out, QNX4_MAGIC_OFFSET, &self.magic.to_le_bytes())?;
        Ok(())
    }

    /// Compute a deterministic 64-bit FNV-1a hash of the superblock fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.num_inodes.to_le_bytes());
        h = fnv1a_update(h, &self.num_blocks.to_le_bytes());
        h = fnv1a_update(h, &self.first_blk.to_le_bytes());
        h = fnv1a_update(h, &self.magic.to_le_bytes());
        h
    }
}

impl Qnx4InodeEntry {
    /// Return `di_fname` trimmed at the first NUL byte.
    pub fn fname_trimmed(&self) -> &[u8] {
        let len = self
            .di_fname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.di_fname.len());
        self.di_fname.get(..len).unwrap_or(&[])
    }

    /// Decode a 64-byte little-endian inode/directory entry.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < QNX4_INODE_SIZE {
            return Err(Errno::Einval);
        }
        let fname_end = DI_OFF_FNAME
            .checked_add(QNX4_NAME_MAX)
            .ok_or(Errno::Einval)?;
        let fname_slice = buf.get(DI_OFF_FNAME..fname_end).ok_or(Errno::Einval)?;
        let di_fname: [u8; QNX4_NAME_MAX] = fname_slice.try_into().map_err(|_| Errno::Einval)?;

        Ok(Self {
            di_fname,
            di_size: read_u32_le(buf, DI_OFF_SIZE)?,
            di_first_xtnt: read_u32_le(buf, DI_OFF_FIRST_XTNT)?,
            di_num_xtnts: read_u16_le(buf, DI_OFF_NUM_XTNTS)?,
            di_mode: read_u16_le(buf, DI_OFF_MODE)?,
            di_uid: read_u16_le(buf, DI_OFF_UID)?,
            di_gid: read_u8(buf, DI_OFF_GID)?,
            di_status: read_u8(buf, DI_OFF_STATUS)?,
        })
    }

    /// Encode this inode/directory entry into a 64-byte little-endian buffer.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Errno> {
        if out.len() < QNX4_INODE_SIZE {
            return Err(Errno::Einval);
        }
        write_bytes(out, DI_OFF_FNAME, &self.di_fname)?;
        write_bytes(out, DI_OFF_SIZE, &self.di_size.to_le_bytes())?;
        write_bytes(out, DI_OFF_FIRST_XTNT, &self.di_first_xtnt.to_le_bytes())?;
        write_bytes(out, DI_OFF_NUM_XTNTS, &self.di_num_xtnts.to_le_bytes())?;
        write_bytes(out, DI_OFF_MODE, &self.di_mode.to_le_bytes())?;
        write_bytes(out, DI_OFF_UID, &self.di_uid.to_le_bytes())?;
        write_bytes(out, DI_OFF_GID, &[self.di_gid])?;
        write_bytes(out, DI_OFF_STATUS, &[self.di_status])?;
        Ok(())
    }

    /// Compute a deterministic 64-bit FNV-1a hash of the inode entry fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.di_fname);
        h = fnv1a_update(h, &self.di_size.to_le_bytes());
        h = fnv1a_update(h, &self.di_first_xtnt.to_le_bytes());
        h = fnv1a_update(h, &self.di_num_xtnts.to_le_bytes());
        h = fnv1a_update(h, &self.di_mode.to_le_bytes());
        h = fnv1a_update(h, &self.di_uid.to_le_bytes());
        h = fnv1a_update(h, &[self.di_gid, self.di_status]);
        h
    }
}
