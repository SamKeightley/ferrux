//! Deterministic, zero-allocation F2FS superblock core codec and validator.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// F2FS superblock magic number (`0xF2F5_2010`, little-endian on disk).
pub const F2FS_MAGIC: u32 = 0xF2F5_2010;

/// Byte offset of the primary F2FS superblock inside a volume.
pub const F2FS_SUPER_OFFSET: usize = 1024;

/// Minimum encoded byte length covering all core fields through `uuid` (`0x7C`).
pub const F2FS_SUPER_CORE_LEN: usize = 0x7C;

/// Minimum allowed `log_sectorsize` (`512` bytes).
pub const F2FS_MIN_LOG_SECTORSIZE: u32 = 9;

/// Maximum allowed `log_sectorsize` (`4096` bytes).
pub const F2FS_MAX_LOG_SECTORSIZE: u32 = 12;

/// Maximum allowed `log_sectors_per_block` (`8` sectors per block).
pub const F2FS_MAX_LOG_SECTORS_PER_BLOCK: u32 = 3;

/// Size of the 128-bit volume UUID in bytes.
pub const F2FS_UUID_LEN: usize = 16;

// Fixed little-endian field offsets inside `struct f2fs_super_block`.
const OFF_MAGIC: usize = 0x00;
const OFF_MAJOR_VER: usize = 0x04;
const OFF_MINOR_VER: usize = 0x06;
const OFF_LOG_SECTORSIZE: usize = 0x08;
const OFF_LOG_SECTORS_PER_BLOCK: usize = 0x0C;
const OFF_LOG_BLOCKSIZE: usize = 0x10;
const OFF_LOG_BLOCKS_PER_SEG: usize = 0x14;
const OFF_SEGS_PER_SEC: usize = 0x18;
const OFF_SECS_PER_ZONE: usize = 0x1C;
const OFF_CHECKSUM_OFFSET: usize = 0x20;
const OFF_BLOCK_COUNT: usize = 0x24;
const OFF_SECTION_COUNT: usize = 0x2C;
const OFF_SEGMENT_COUNT: usize = 0x30;
const OFF_SEGMENT_COUNT_CKPT: usize = 0x34;
const OFF_SEGMENT_COUNT_SIT: usize = 0x38;
const OFF_SEGMENT_COUNT_NAT: usize = 0x3C;
const OFF_SEGMENT_COUNT_SSA: usize = 0x40;
const OFF_SEGMENT_COUNT_MAIN: usize = 0x44;
const OFF_ROOT_INO: usize = 0x60;
const OFF_NODE_INO: usize = 0x64;
const OFF_META_INO: usize = 0x68;
const OFF_UUID: usize = 0x6C;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Core fields of the on-disk F2FS superblock (`struct f2fs_super_block`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct F2fsSuperblock {
    /// Magic number (`F2FS_MAGIC`).
    pub magic: u32,
    /// Major format version.
    pub major_ver: u16,
    /// Minor format version.
    pub minor_ver: u16,
    /// Base-2 log of sector size in bytes (`9..=12`).
    pub log_sectorsize: u32,
    /// Base-2 log of sectors per block (`0..=3`).
    pub log_sectors_per_block: u32,
    /// Base-2 log of block size in bytes (`log_sectorsize + log_sectors_per_block`).
    pub log_blocksize: u32,
    /// Base-2 log of blocks per segment.
    pub log_blocks_per_seg: u32,
    /// Number of segments per section.
    pub segs_per_sec: u32,
    /// Number of sections per zone.
    pub secs_per_zone: u32,
    /// Checksum offset within the superblock.
    pub checksum_offset: u32,
    /// Total number of user blocks.
    pub block_count: u64,
    /// Total number of sections.
    pub section_count: u32,
    /// Total number of segments.
    pub segment_count: u32,
    /// Number of segments for checkpoint area.
    pub segment_count_ckpt: u32,
    /// Number of segments for SIT area.
    pub segment_count_sit: u32,
    /// Number of segments for NAT area.
    pub segment_count_nat: u32,
    /// Number of segments for SSA area.
    pub segment_count_ssa: u32,
    /// Number of segments for main area.
    pub segment_count_main: u32,
    /// Root inode number.
    pub root_ino: u32,
    /// Node inode number.
    pub node_ino: u32,
    /// Meta inode number.
    pub meta_ino: u32,
    /// 128-bit volume UUID.
    pub uuid: [u8; F2FS_UUID_LEN],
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

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let bytes: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(bytes))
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

impl F2fsSuperblock {
    /// Validate core F2FS superblock invariants.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic != F2FS_MAGIC {
            return Err(Errno::Einval);
        }
        if !(F2FS_MIN_LOG_SECTORSIZE..=F2FS_MAX_LOG_SECTORSIZE).contains(&self.log_sectorsize) {
            return Err(Errno::Einval);
        }
        if self.log_sectors_per_block > F2FS_MAX_LOG_SECTORS_PER_BLOCK {
            return Err(Errno::Einval);
        }
        let expected_log_blocksize = self
            .log_sectorsize
            .checked_add(self.log_sectors_per_block)
            .ok_or(Errno::Einval)?;
        if self.log_blocksize != expected_log_blocksize {
            return Err(Errno::Einval);
        }
        if self.root_ino == 0 {
            return Err(Errno::Einval);
        }
        if self.block_count == 0 {
            return Err(Errno::Einval);
        }
        if self.segment_count == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Return sector size in bytes (`1u32 << log_sectorsize`).
    pub fn sector_size(&self) -> Result<u32, Errno> {
        if !(F2FS_MIN_LOG_SECTORSIZE..=F2FS_MAX_LOG_SECTORSIZE).contains(&self.log_sectorsize) {
            return Err(Errno::Einval);
        }
        1u32.checked_shl(self.log_sectorsize).ok_or(Errno::Einval)
    }

    /// Return block size in bytes (`1u32 << (log_sectorsize + log_sectors_per_block)`).
    pub fn block_size(&self) -> Result<u32, Errno> {
        if !(F2FS_MIN_LOG_SECTORSIZE..=F2FS_MAX_LOG_SECTORSIZE).contains(&self.log_sectorsize) {
            return Err(Errno::Einval);
        }
        if self.log_sectors_per_block > F2FS_MAX_LOG_SECTORS_PER_BLOCK {
            return Err(Errno::Einval);
        }
        let shift = self
            .log_sectorsize
            .checked_add(self.log_sectors_per_block)
            .ok_or(Errno::Einval)?;
        1u32.checked_shl(shift).ok_or(Errno::Einval)
    }

    /// Decode and validate a superblock from a buffer starting at byte offset 0 of the superblock.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < F2FS_SUPER_CORE_LEN {
            return Err(Errno::Einval);
        }
        let uuid_end = OFF_UUID.checked_add(F2FS_UUID_LEN).ok_or(Errno::Einval)?;
        let uuid_slice = buf.get(OFF_UUID..uuid_end).ok_or(Errno::Einval)?;
        let uuid: [u8; F2FS_UUID_LEN] = uuid_slice.try_into().map_err(|_| Errno::Einval)?;

        let sb = Self {
            magic: read_u32_le(buf, OFF_MAGIC)?,
            major_ver: read_u16_le(buf, OFF_MAJOR_VER)?,
            minor_ver: read_u16_le(buf, OFF_MINOR_VER)?,
            log_sectorsize: read_u32_le(buf, OFF_LOG_SECTORSIZE)?,
            log_sectors_per_block: read_u32_le(buf, OFF_LOG_SECTORS_PER_BLOCK)?,
            log_blocksize: read_u32_le(buf, OFF_LOG_BLOCKSIZE)?,
            log_blocks_per_seg: read_u32_le(buf, OFF_LOG_BLOCKS_PER_SEG)?,
            segs_per_sec: read_u32_le(buf, OFF_SEGS_PER_SEC)?,
            secs_per_zone: read_u32_le(buf, OFF_SECS_PER_ZONE)?,
            checksum_offset: read_u32_le(buf, OFF_CHECKSUM_OFFSET)?,
            block_count: read_u64_le(buf, OFF_BLOCK_COUNT)?,
            section_count: read_u32_le(buf, OFF_SECTION_COUNT)?,
            segment_count: read_u32_le(buf, OFF_SEGMENT_COUNT)?,
            segment_count_ckpt: read_u32_le(buf, OFF_SEGMENT_COUNT_CKPT)?,
            segment_count_sit: read_u32_le(buf, OFF_SEGMENT_COUNT_SIT)?,
            segment_count_nat: read_u32_le(buf, OFF_SEGMENT_COUNT_NAT)?,
            segment_count_ssa: read_u32_le(buf, OFF_SEGMENT_COUNT_SSA)?,
            segment_count_main: read_u32_le(buf, OFF_SEGMENT_COUNT_MAIN)?,
            root_ino: read_u32_le(buf, OFF_ROOT_INO)?,
            node_ino: read_u32_le(buf, OFF_NODE_INO)?,
            meta_ino: read_u32_le(buf, OFF_META_INO)?,
            uuid,
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Decode and validate the primary superblock from a full volume image at `F2FS_SUPER_OFFSET`.
    pub fn decode_from_volume(volume: &[u8]) -> Result<Self, Errno> {
        let end = F2FS_SUPER_OFFSET
            .checked_add(F2FS_SUPER_CORE_LEN)
            .ok_or(Errno::Einval)?;
        let slice = volume.get(F2FS_SUPER_OFFSET..end).ok_or(Errno::Einval)?;
        Self::decode(slice)
    }

    /// Validate and encode the core superblock fields into `out` (at least `F2FS_SUPER_CORE_LEN` bytes).
    ///
    /// Note: bytes `0x48..0x60` (`segment0_blkaddr` .. `main_blkaddr`) are left untouched by `encode`.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Errno> {
        self.validate()?;
        if out.len() < F2FS_SUPER_CORE_LEN {
            return Err(Errno::Einval);
        }
        write_bytes(out, OFF_MAGIC, &self.magic.to_le_bytes())?;
        write_bytes(out, OFF_MAJOR_VER, &self.major_ver.to_le_bytes())?;
        write_bytes(out, OFF_MINOR_VER, &self.minor_ver.to_le_bytes())?;
        write_bytes(out, OFF_LOG_SECTORSIZE, &self.log_sectorsize.to_le_bytes())?;
        write_bytes(
            out,
            OFF_LOG_SECTORS_PER_BLOCK,
            &self.log_sectors_per_block.to_le_bytes(),
        )?;
        write_bytes(out, OFF_LOG_BLOCKSIZE, &self.log_blocksize.to_le_bytes())?;
        write_bytes(
            out,
            OFF_LOG_BLOCKS_PER_SEG,
            &self.log_blocks_per_seg.to_le_bytes(),
        )?;
        write_bytes(out, OFF_SEGS_PER_SEC, &self.segs_per_sec.to_le_bytes())?;
        write_bytes(out, OFF_SECS_PER_ZONE, &self.secs_per_zone.to_le_bytes())?;
        write_bytes(
            out,
            OFF_CHECKSUM_OFFSET,
            &self.checksum_offset.to_le_bytes(),
        )?;
        write_bytes(out, OFF_BLOCK_COUNT, &self.block_count.to_le_bytes())?;
        write_bytes(out, OFF_SECTION_COUNT, &self.section_count.to_le_bytes())?;
        write_bytes(out, OFF_SEGMENT_COUNT, &self.segment_count.to_le_bytes())?;
        write_bytes(
            out,
            OFF_SEGMENT_COUNT_CKPT,
            &self.segment_count_ckpt.to_le_bytes(),
        )?;
        write_bytes(
            out,
            OFF_SEGMENT_COUNT_SIT,
            &self.segment_count_sit.to_le_bytes(),
        )?;
        write_bytes(
            out,
            OFF_SEGMENT_COUNT_NAT,
            &self.segment_count_nat.to_le_bytes(),
        )?;
        write_bytes(
            out,
            OFF_SEGMENT_COUNT_SSA,
            &self.segment_count_ssa.to_le_bytes(),
        )?;
        write_bytes(
            out,
            OFF_SEGMENT_COUNT_MAIN,
            &self.segment_count_main.to_le_bytes(),
        )?;
        write_bytes(out, OFF_ROOT_INO, &self.root_ino.to_le_bytes())?;
        write_bytes(out, OFF_NODE_INO, &self.node_ino.to_le_bytes())?;
        write_bytes(out, OFF_META_INO, &self.meta_ino.to_le_bytes())?;
        write_bytes(out, OFF_UUID, &self.uuid)?;
        Ok(())
    }

    /// Compute a deterministic 64-bit FNV-1a hash across all core superblock fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.magic.to_le_bytes());
        h = fnv1a_update(h, &self.major_ver.to_le_bytes());
        h = fnv1a_update(h, &self.minor_ver.to_le_bytes());
        h = fnv1a_update(h, &self.log_sectorsize.to_le_bytes());
        h = fnv1a_update(h, &self.log_sectors_per_block.to_le_bytes());
        h = fnv1a_update(h, &self.log_blocksize.to_le_bytes());
        h = fnv1a_update(h, &self.log_blocks_per_seg.to_le_bytes());
        h = fnv1a_update(h, &self.segs_per_sec.to_le_bytes());
        h = fnv1a_update(h, &self.secs_per_zone.to_le_bytes());
        h = fnv1a_update(h, &self.checksum_offset.to_le_bytes());
        h = fnv1a_update(h, &self.block_count.to_le_bytes());
        h = fnv1a_update(h, &self.section_count.to_le_bytes());
        h = fnv1a_update(h, &self.segment_count.to_le_bytes());
        h = fnv1a_update(h, &self.segment_count_ckpt.to_le_bytes());
        h = fnv1a_update(h, &self.segment_count_sit.to_le_bytes());
        h = fnv1a_update(h, &self.segment_count_nat.to_le_bytes());
        h = fnv1a_update(h, &self.segment_count_ssa.to_le_bytes());
        h = fnv1a_update(h, &self.segment_count_main.to_le_bytes());
        h = fnv1a_update(h, &self.root_ino.to_le_bytes());
        h = fnv1a_update(h, &self.node_ino.to_le_bytes());
        h = fnv1a_update(h, &self.meta_ino.to_le_bytes());
        h = fnv1a_update(h, &self.uuid);
        h
    }
}
