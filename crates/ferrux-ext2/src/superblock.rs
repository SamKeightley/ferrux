//! Ext2 superblock and block group descriptor parsing, validation, and hashing.

use ferrux_types::DeterministicHasher;

use crate::{Ext2Error, read_u16_le, read_u32_le, subslice};

/// Ext2 superblock magic number (`0xEF53`).
pub const EXT2_SUPER_MAGIC: u16 = 0xEF53;

/// Byte offset of the primary superblock from the start of the filesystem image.
pub const EXT2_SUPERBLOCK_OFFSET: usize = 1024;

/// Size in bytes of the on-disk Ext2 superblock structure.
pub const EXT2_SUPERBLOCK_SIZE: usize = 1024;

/// Size in bytes of a classic on-disk Ext2 block group descriptor.
pub const EXT2_BLOCK_GROUP_DESC_SIZE: usize = 32;

/// Inode size in bytes for Ext2 revision 0 (`EXT2_GOOD_OLD_REV`).
pub const EXT2_INODE_SIZE_REV0: u16 = 128;

/// Maximum supported `log_block_size` (6 => 64 KiB blocks).
pub const EXT2_MAX_LOG_BLOCK_SIZE: u32 = 6;

/// Well-known inode number for the root directory (`/`).
pub const EXT2_ROOT_INO: u32 = 2;

/// Revision level for original Ext2 format.
pub const EXT2_GOOD_OLD_REV: u32 = 0;

/// Revision level for dynamic Ext2 format (variable inode size, feature flags).
pub const EXT2_DYNAMIC_REV: u32 = 1;

/// Filesystem state: cleanly unmounted.
pub const EXT2_VALID_FS: u16 = 1;

/// Filesystem state: errors detected.
pub const EXT2_ERROR_FS: u16 = 2;

/// Incompatible feature flag: directory entries contain file type byte.
pub const EXT2_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;

/// Bitmask of `s_feature_incompat` flags supported by this driver.
pub const EXT2_FEATURE_INCOMPAT_SUPP: u32 = EXT2_FEATURE_INCOMPAT_FILETYPE;

/// Parsed and validated Ext2 superblock metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Superblock {
    pub inodes_count: u32,
    pub blocks_count: u32,
    pub r_blocks_count: u32,
    pub free_blocks_count: u32,
    pub free_inodes_count: u32,
    pub first_data_block: u32,
    pub log_block_size: u32,
    pub log_frag_size: u32,
    pub blocks_per_group: u32,
    pub frags_per_group: u32,
    pub inodes_per_group: u32,
    pub mtime: u32,
    pub wtime: u32,
    pub mnt_count: u16,
    pub max_mnt_count: u16,
    pub magic: u16,
    pub state: u16,
    pub errors: u16,
    pub minor_rev_level: u16,
    pub lastcheck: u32,
    pub checkinterval: u32,
    pub creator_os: u32,
    pub rev_level: u32,
    pub def_resuid: u16,
    pub def_resgid: u16,
    pub first_ino: u32,
    pub inode_size: u16,
    pub block_group_nr: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: [u8; 16],
    pub volume_name: [u8; 16],
}

impl Superblock {
    /// Parses and validates the primary superblock from a full disk image (at byte offset 1024).
    pub fn parse_at_offset(image: &[u8]) -> Result<Self, Ext2Error> {
        let raw = subslice(image, EXT2_SUPERBLOCK_OFFSET, EXT2_SUPERBLOCK_SIZE)?;
        Self::parse(raw)
    }

    /// Parses and validates a superblock from a 1024-byte slice.
    pub fn parse(raw: &[u8]) -> Result<Self, Ext2Error> {
        if raw.len() < EXT2_SUPERBLOCK_SIZE {
            return Err(Ext2Error::BufferTooShort);
        }

        let rev_level = read_u32_le(raw, 76)?;
        let (
            first_ino,
            inode_size,
            block_group_nr,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            volume_name,
        ) = if rev_level >= EXT2_DYNAMIC_REV {
            let uuid_slice = subslice(raw, 104, 16)?;
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(uuid_slice);
            let vol_slice = subslice(raw, 120, 16)?;
            let mut volume_name = [0u8; 16];
            volume_name.copy_from_slice(vol_slice);
            (
                read_u32_le(raw, 84)?,
                read_u16_le(raw, 88)?,
                read_u16_le(raw, 90)?,
                read_u32_le(raw, 92)?,
                read_u32_le(raw, 96)?,
                read_u32_le(raw, 100)?,
                uuid,
                volume_name,
            )
        } else {
            (11, EXT2_INODE_SIZE_REV0, 0, 0, 0, 0, [0u8; 16], [0u8; 16])
        };

        let sb = Self {
            inodes_count: read_u32_le(raw, 0)?,
            blocks_count: read_u32_le(raw, 4)?,
            r_blocks_count: read_u32_le(raw, 8)?,
            free_blocks_count: read_u32_le(raw, 12)?,
            free_inodes_count: read_u32_le(raw, 16)?,
            first_data_block: read_u32_le(raw, 20)?,
            log_block_size: read_u32_le(raw, 24)?,
            log_frag_size: read_u32_le(raw, 28)?,
            blocks_per_group: read_u32_le(raw, 32)?,
            frags_per_group: read_u32_le(raw, 36)?,
            inodes_per_group: read_u32_le(raw, 40)?,
            mtime: read_u32_le(raw, 44)?,
            wtime: read_u32_le(raw, 48)?,
            mnt_count: read_u16_le(raw, 52)?,
            max_mnt_count: read_u16_le(raw, 54)?,
            magic: read_u16_le(raw, 56)?,
            state: read_u16_le(raw, 58)?,
            errors: read_u16_le(raw, 60)?,
            minor_rev_level: read_u16_le(raw, 62)?,
            lastcheck: read_u32_le(raw, 64)?,
            checkinterval: read_u32_le(raw, 68)?,
            creator_os: read_u32_le(raw, 72)?,
            rev_level,
            def_resuid: read_u16_le(raw, 80)?,
            def_resgid: read_u16_le(raw, 82)?,
            first_ino,
            inode_size,
            block_group_nr,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            volume_name,
        };

        sb.validate()?;
        Ok(sb)
    }

    /// Validates structural invariants of this superblock.
    pub fn validate(&self) -> Result<(), Ext2Error> {
        if self.magic != EXT2_SUPER_MAGIC {
            return Err(Ext2Error::InvalidMagic(self.magic));
        }

        if self.log_block_size > EXT2_MAX_LOG_BLOCK_SIZE {
            return Err(Ext2Error::InvalidBlockSize(self.log_block_size));
        }

        if self.blocks_count == 0
            || self.inodes_count == 0
            || self.blocks_per_group == 0
            || self.inodes_per_group == 0
            || self.free_blocks_count > self.blocks_count
            || self.free_inodes_count > self.inodes_count
            || self.first_data_block >= self.blocks_count
        {
            return Err(Ext2Error::InvalidSuperblock);
        }

        let block_size = self.block_size()?;
        let expected_first_data_block = if block_size == 1024 { 1 } else { 0 };
        if self.first_data_block != expected_first_data_block {
            return Err(Ext2Error::InvalidSuperblock);
        }

        if (self.feature_incompat & !EXT2_FEATURE_INCOMPAT_SUPP) != 0 {
            return Err(Ext2Error::InvalidSuperblock);
        }

        let inode_size_u32 = u32::from(self.inode_size);
        if self.inode_size < EXT2_INODE_SIZE_REV0
            || !self.inode_size.is_power_of_two()
            || inode_size_u32 > block_size
        {
            return Err(Ext2Error::InvalidInodeSize(self.inode_size));
        }

        Ok(())
    }

    /// Returns the filesystem block size in bytes (`1024 << log_block_size`).
    pub fn block_size(&self) -> Result<u32, Ext2Error> {
        if self.log_block_size > EXT2_MAX_LOG_BLOCK_SIZE {
            return Err(Ext2Error::InvalidBlockSize(self.log_block_size));
        }
        1024u32
            .checked_shl(self.log_block_size)
            .ok_or(Ext2Error::InvalidBlockSize(self.log_block_size))
    }

    /// Returns the filesystem block size as `usize`.
    pub fn block_size_usize(&self) -> Result<usize, Ext2Error> {
        usize::try_from(self.block_size()?).map_err(|_| Ext2Error::ArithmeticOverflow)
    }

    /// Returns the number of 32-bit block pointers stored in a single indirect block.
    pub fn ptrs_per_block(&self) -> Result<u32, Ext2Error> {
        self.block_size()?
            .checked_div(4)
            .ok_or(Ext2Error::ArithmeticOverflow)
    }

    /// Returns the block index containing the start of the block group descriptor table.
    pub fn bgdt_block(&self) -> Result<u32, Ext2Error> {
        self.first_data_block
            .checked_add(1)
            .ok_or(Ext2Error::ArithmeticOverflow)
    }

    /// Computes the number of block groups using checked ceiling division.
    pub fn block_group_count(&self) -> Result<u32, Ext2Error> {
        if self.blocks_per_group == 0 || self.inodes_per_group == 0 {
            return Err(Ext2Error::InvalidSuperblock);
        }
        let usable_blocks = self
            .blocks_count
            .checked_sub(self.first_data_block)
            .ok_or(Ext2Error::InvalidSuperblock)?;
        let by_blocks = div_ceil_u32(usable_blocks, self.blocks_per_group)?;
        let by_inodes = div_ceil_u32(self.inodes_count, self.inodes_per_group)?;
        if by_blocks == 0 || by_blocks != by_inodes {
            return Err(Ext2Error::InvalidSuperblock);
        }
        Ok(by_blocks)
    }

    /// Computes the byte offset of a validated physical block number within the image.
    pub fn block_offset(&self, block_num: u32) -> Result<usize, Ext2Error> {
        if block_num >= self.blocks_count {
            return Err(Ext2Error::BlockOutOfBounds(block_num));
        }
        let bsize = self.block_size_usize()?;
        let bnum = usize::try_from(block_num).map_err(|_| Ext2Error::ArithmeticOverflow)?;
        bnum.checked_mul(bsize).ok_or(Ext2Error::ArithmeticOverflow)
    }

    /// Returns `true` if the superblock uses the dynamic revision format (`rev_level >= 1`).
    #[must_use]
    pub const fn is_dynamic_rev(&self) -> bool {
        self.rev_level >= EXT2_DYNAMIC_REV
    }

    /// Returns `true` if directory entries carry a valid `file_type` byte.
    #[must_use]
    pub const fn has_filetype(&self) -> bool {
        (self.feature_incompat & EXT2_FEATURE_INCOMPAT_FILETYPE) != 0
    }

    /// Returns the volume label bytes trimmed at the first NUL byte.
    #[must_use]
    pub fn volume_name_bytes(&self) -> &[u8] {
        let len = self
            .volume_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.volume_name.len());
        self.volume_name.get(..len).unwrap_or(&[])
    }

    /// Feeds canonical superblock metadata into a deterministic hasher.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.inodes_count);
        hasher.write_u32(self.blocks_count);
        hasher.write_u32(self.r_blocks_count);
        hasher.write_u32(self.free_blocks_count);
        hasher.write_u32(self.free_inodes_count);
        hasher.write_u32(self.first_data_block);
        hasher.write_u32(self.log_block_size);
        hasher.write_u32(self.log_frag_size);
        hasher.write_u32(self.blocks_per_group);
        hasher.write_u32(self.frags_per_group);
        hasher.write_u32(self.inodes_per_group);
        hasher.write_bytes(&self.magic.to_le_bytes());
        hasher.write_bytes(&self.state.to_le_bytes());
        hasher.write_bytes(&self.errors.to_le_bytes());
        hasher.write_u32(self.rev_level);
        hasher.write_u32(self.first_ino);
        hasher.write_bytes(&self.inode_size.to_le_bytes());
        hasher.write_u32(self.feature_compat);
        hasher.write_u32(self.feature_incompat);
        hasher.write_u32(self.feature_ro_compat);
        hasher.write_bytes(&self.uuid);
        hasher.write_bytes(&self.volume_name);
    }
}

/// Checked ceiling division for `u32`.
#[inline]
fn div_ceil_u32(num: u32, den: u32) -> Result<u32, Ext2Error> {
    if den == 0 {
        return Err(Ext2Error::ArithmeticOverflow);
    }
    let q = num.checked_div(den).ok_or(Ext2Error::ArithmeticOverflow)?;
    let r = num.checked_rem(den).ok_or(Ext2Error::ArithmeticOverflow)?;
    if r == 0 {
        Ok(q)
    } else {
        q.checked_add(1).ok_or(Ext2Error::ArithmeticOverflow)
    }
}

/// Parsed 32-byte Ext2 block group descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct BlockGroupDesc {
    pub block_bitmap: u32,
    pub inode_bitmap: u32,
    pub inode_table: u32,
    pub free_blocks_count: u16,
    pub free_inodes_count: u16,
    pub used_dirs_count: u16,
    pub pad: u16,
}

impl BlockGroupDesc {
    /// Parses a 32-byte block group descriptor from `raw`.
    pub fn parse(raw: &[u8]) -> Result<Self, Ext2Error> {
        if raw.len() < EXT2_BLOCK_GROUP_DESC_SIZE {
            return Err(Ext2Error::BufferTooShort);
        }
        Ok(Self {
            block_bitmap: read_u32_le(raw, 0)?,
            inode_bitmap: read_u32_le(raw, 4)?,
            inode_table: read_u32_le(raw, 8)?,
            free_blocks_count: read_u16_le(raw, 12)?,
            free_inodes_count: read_u16_le(raw, 14)?,
            used_dirs_count: read_u16_le(raw, 16)?,
            pad: read_u16_le(raw, 18)?,
        })
    }

    /// Validates descriptor block pointers against the parent superblock.
    pub fn validate(&self, sb: &Superblock) -> Result<(), Ext2Error> {
        if self.block_bitmap >= sb.blocks_count {
            return Err(Ext2Error::BlockOutOfBounds(self.block_bitmap));
        }
        if self.inode_bitmap >= sb.blocks_count {
            return Err(Ext2Error::BlockOutOfBounds(self.inode_bitmap));
        }
        if self.inode_table >= sb.blocks_count {
            return Err(Ext2Error::BlockOutOfBounds(self.inode_table));
        }
        Ok(())
    }

    /// Feeds canonical descriptor state into a deterministic hasher.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.block_bitmap);
        hasher.write_u32(self.inode_bitmap);
        hasher.write_u32(self.inode_table);
        hasher.write_bytes(&self.free_blocks_count.to_le_bytes());
        hasher.write_bytes(&self.free_inodes_count.to_le_bytes());
        hasher.write_bytes(&self.used_dirs_count.to_le_bytes());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_superblock_validate_and_block_offset_bounds() {
        let sb = Superblock {
            inodes_count: kani::any(),
            blocks_count: kani::any(),
            r_blocks_count: 0,
            free_blocks_count: kani::any(),
            free_inodes_count: kani::any(),
            first_data_block: kani::any(),
            log_block_size: kani::any(),
            log_frag_size: 0,
            blocks_per_group: kani::any(),
            frags_per_group: 0,
            inodes_per_group: kani::any(),
            mtime: 0,
            wtime: 0,
            mnt_count: 0,
            max_mnt_count: 0,
            magic: kani::any(),
            state: EXT2_VALID_FS,
            errors: 0,
            minor_rev_level: 0,
            lastcheck: 0,
            checkinterval: 0,
            creator_os: 0,
            rev_level: EXT2_DYNAMIC_REV,
            def_resuid: 0,
            def_resgid: 0,
            first_ino: 11,
            inode_size: kani::any(),
            block_group_nr: 0,
            feature_compat: 0,
            feature_incompat: 0,
            feature_ro_compat: 0,
            uuid: [0u8; 16],
            volume_name: [0u8; 16],
        };
        let block_num: u32 = kani::any();

        if sb.validate().is_ok() {
            kani::assert(
                sb.magic == EXT2_SUPER_MAGIC,
                "magic must be EXT2_SUPER_MAGIC",
            );
            kani::assert(
                sb.log_block_size <= EXT2_MAX_LOG_BLOCK_SIZE,
                "log_block_size must be <= EXT2_MAX_LOG_BLOCK_SIZE",
            );
            let Ok(bsize) = sb.block_size() else {
                kani::assert(false, "validated superblock must have valid block_size");
                return;
            };
            kani::assert(
                (1024..=65536).contains(&bsize),
                "block size must be within 1 KiB..=64 KiB",
            );
            kani::assert(
                sb.inode_size >= EXT2_INODE_SIZE_REV0
                    && sb.inode_size.is_power_of_two()
                    && u32::from(sb.inode_size) <= bsize,
                "inode size must be power-of-two within [128, block_size]",
            );
            if block_num >= sb.blocks_count {
                kani::assert(
                    sb.block_offset(block_num) == Err(Ext2Error::BlockOutOfBounds(block_num)),
                    "out-of-bounds block must return BlockOutOfBounds",
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superblock_validate_and_block_offset_bounds() {
        let mut sb = Superblock {
            inodes_count: 16,
            blocks_count: 64,
            r_blocks_count: 0,
            free_blocks_count: 32,
            free_inodes_count: 14,
            first_data_block: 1,
            log_block_size: 0,
            log_frag_size: 0,
            blocks_per_group: 64,
            frags_per_group: 64,
            inodes_per_group: 16,
            mtime: 0,
            wtime: 0,
            mnt_count: 0,
            max_mnt_count: 0,
            magic: EXT2_SUPER_MAGIC,
            state: EXT2_VALID_FS,
            errors: 0,
            minor_rev_level: 0,
            lastcheck: 0,
            checkinterval: 0,
            creator_os: 0,
            rev_level: EXT2_DYNAMIC_REV,
            def_resuid: 0,
            def_resgid: 0,
            first_ino: 11,
            inode_size: EXT2_INODE_SIZE_REV0,
            block_group_nr: 0,
            feature_compat: 0,
            feature_incompat: 0,
            feature_ro_compat: 0,
            uuid: [0u8; 16],
            volume_name: [0u8; 16],
        };
        assert_eq!(sb.validate(), Ok(()));
        assert_eq!(sb.block_offset(64), Err(Ext2Error::BlockOutOfBounds(64)));
        assert_eq!(sb.block_offset(2), Ok(2048));
        sb.inode_size = 192;
        assert_eq!(sb.validate(), Err(Ext2Error::InvalidInodeSize(192)));
    }
}
