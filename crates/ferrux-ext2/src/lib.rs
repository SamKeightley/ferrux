#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` Ext2 filesystem metadata and layout
//! core.
//!
//! Provides zero-allocation, bounds- and overflow-checked parsers and validators for Ext2
//! superblocks, block group descriptors, inodes, direct/indirect/double-indirect/triple-indirect
//! block mapping, directory entry iteration, and deterministic state hashing (`hash_state`).
//!
//! Zero external crates.io dependencies — depends on `ferrux-types` and `ferrux-vfs`.
//!
//! See [`vfs_adapter`] for POSIX path resolution (`fs/namei.c`-style walk), `FileStat`
//! conversion, and bounded `VfsState` loading.

use core::fmt;
use ferrux_types::{DeterministicHasher, Errno};

pub mod vfs_adapter;
pub use vfs_adapter::file_type_to_vfs_mode;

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

/// Number of direct block pointers in an Ext2 inode.
pub const EXT2_NDIR_BLOCKS: usize = 12;

/// Index of the singly-indirect block pointer in `Inode::block`.
pub const EXT2_IND_BLOCK: usize = 12;

/// Index of the doubly-indirect block pointer in `Inode::block`.
pub const EXT2_DIND_BLOCK: usize = 13;

/// Index of the triply-indirect block pointer in `Inode::block`.
pub const EXT2_TIND_BLOCK: usize = 14;

/// Total number of block pointers in `Inode::block`.
pub const EXT2_N_BLOCKS: usize = 15;

/// Fixed header size in bytes of an Ext2 directory entry.
pub const EXT2_DIR_ENTRY_HEADER_SIZE: usize = 8;

/// Maximum filename length in bytes for an Ext2 directory entry.
pub const EXT2_DIR_NAME_MAX: usize = 255;

/// Incompatible feature flag: directory entries contain file type byte.
pub const EXT2_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
/// Bitmask of `s_feature_incompat` flags supported by this driver.
pub const EXT2_FEATURE_INCOMPAT_SUPP: u32 = EXT2_FEATURE_INCOMPAT_FILETYPE;
/// Maximum logical directory blocks scanned during a single `lookup_in_dir` (prevents sparse-dir DoS).
pub const EXT2_MAX_DIR_BLOCKS: u32 = 1024;

/// Inode mode bitmask for file type (`S_IFMT`).
pub const S_IFMT: u16 = 0xF000;
/// FIFO (named pipe).
pub const S_IFIFO: u16 = 0x1000;
/// Character device.
pub const S_IFCHR: u16 = 0x2000;
/// Directory.
pub const S_IFDIR: u16 = 0x4000;
/// Block device.
pub const S_IFBLK: u16 = 0x6000;
/// Regular file.
pub const S_IFREG: u16 = 0x8000;
/// Symbolic link.
pub const S_IFLNK: u16 = 0xA000;
/// Unix domain socket.
pub const S_IFSOCK: u16 = 0xC000;

/// Directory entry file type: unknown.
pub const EXT2_FT_UNKNOWN: u8 = 0;
/// Directory entry file type: regular file.
pub const EXT2_FT_REG_FILE: u8 = 1;
/// Directory entry file type: directory.
pub const EXT2_FT_DIR: u8 = 2;
/// Directory entry file type: character device.
pub const EXT2_FT_CHRDEV: u8 = 3;
/// Directory entry file type: block device.
pub const EXT2_FT_BLKDEV: u8 = 4;
/// Directory entry file type: FIFO.
pub const EXT2_FT_FIFO: u8 = 5;
/// Directory entry file type: socket.
pub const EXT2_FT_SOCK: u8 = 6;
/// Directory entry file type: symbolic link.
pub const EXT2_FT_SYMLINK: u8 = 7;

/// Errors returned by Ext2 parsing, validation, and layout traversal routines.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum Ext2Error {
    /// Input buffer is shorter than required for the requested structure or range.
    BufferTooShort,
    /// Superblock magic does not equal `0xEF53`.
    InvalidMagic(u16),
    /// `log_block_size` exceeds the supported maximum (`6`, i.e. 64 KiB).
    InvalidBlockSize(u32),
    /// Superblock field violates structural invariants.
    InvalidSuperblock,
    /// Inode size is too small, not a power of two, or exceeds the block size.
    InvalidInodeSize(u16),
    /// Block group descriptor index is out of range.
    InvalidBlockGroup(u32),
    /// Block number is out of bounds (`>= blocks_count`).
    BlockOutOfBounds(u32),
    /// Inode number is zero or exceeds `inodes_count`.
    InodeOutOfBounds(u32),
    /// Logical file block index exceeds the maximum addressable range.
    LogicalBlockOutOfRange(u32),
    /// Directory entry record length or name length is malformed.
    InvalidDirEntry,
    /// Checked integer arithmetic overflowed or underflowed.
    ArithmeticOverflow,
    /// Target inode is not a directory.
    NotADirectory,
    /// Target inode is a directory where a regular file was expected.
    IsADirectory,
    /// Named path or directory entry was not found.
    NotFound,
    /// Lookup path was empty or contained invalid bytes (e.g. interior NUL).
    InvalidPath,
}

impl Ext2Error {
    /// Maps this error to the closest canonical Linux `Errno`.
    #[must_use]
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::BufferTooShort
            | Self::InvalidMagic(_)
            | Self::InvalidBlockSize(_)
            | Self::InvalidSuperblock
            | Self::InvalidInodeSize(_)
            | Self::InvalidBlockGroup(_)
            | Self::BlockOutOfBounds(_)
            | Self::InodeOutOfBounds(_)
            | Self::LogicalBlockOutOfRange(_)
            | Self::InvalidDirEntry => Errno::Einval,
            Self::ArithmeticOverflow => Errno::Eoverflow,
            Self::NotADirectory => Errno::Enotdir,
            Self::IsADirectory => Errno::Eisdir,
            Self::NotFound => Errno::Enoent,
            Self::InvalidPath => Errno::Einval,
        }
    }
}

impl From<Ext2Error> for Errno {
    fn from(err: Ext2Error) -> Self {
        err.to_errno()
    }
}

impl fmt::Display for Ext2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("ext2 buffer too short"),
            Self::InvalidMagic(m) => write!(f, "invalid ext2 magic: 0x{m:04x}"),
            Self::InvalidBlockSize(log) => write!(f, "invalid ext2 log_block_size: {log}"),
            Self::InvalidSuperblock => f.write_str("invalid ext2 superblock"),
            Self::InvalidInodeSize(sz) => write!(f, "invalid ext2 inode size: {sz}"),
            Self::InvalidBlockGroup(g) => write!(f, "invalid ext2 block group: {g}"),
            Self::BlockOutOfBounds(b) => write!(f, "ext2 block out of bounds: {b}"),
            Self::InodeOutOfBounds(i) => write!(f, "ext2 inode out of bounds: {i}"),
            Self::LogicalBlockOutOfRange(lb) => {
                write!(f, "ext2 logical block out of range: {lb}")
            }
            Self::InvalidDirEntry => f.write_str("malformed ext2 directory entry"),
            Self::ArithmeticOverflow => f.write_str("ext2 arithmetic overflow"),
            Self::NotADirectory => f.write_str("ext2 inode is not a directory"),
            Self::IsADirectory => f.write_str("ext2 inode is a directory"),
            Self::NotFound => f.write_str("ext2 path not found"),
            Self::InvalidPath => f.write_str("invalid ext2 lookup path"),
        }
    }
}

/// Canonical Ext2 file type decoded from either `Inode::mode` or a directory entry byte.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum FileType {
    Unknown,
    RegularFile,
    Directory,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
    Symlink,
}

impl FileType {
    /// Decodes a file type from an inode `i_mode` field.
    #[must_use]
    pub const fn from_mode(mode: u16) -> Self {
        match mode & S_IFMT {
            S_IFREG => Self::RegularFile,
            S_IFDIR => Self::Directory,
            S_IFCHR => Self::CharDevice,
            S_IFBLK => Self::BlockDevice,
            S_IFIFO => Self::Fifo,
            S_IFSOCK => Self::Socket,
            S_IFLNK => Self::Symlink,
            _ => Self::Unknown,
        }
    }

    /// Decodes a file type from a directory entry `file_type` byte.
    #[must_use]
    pub const fn from_dir_byte(byte: u8) -> Self {
        match byte {
            EXT2_FT_REG_FILE => Self::RegularFile,
            EXT2_FT_DIR => Self::Directory,
            EXT2_FT_CHRDEV => Self::CharDevice,
            EXT2_FT_BLKDEV => Self::BlockDevice,
            EXT2_FT_FIFO => Self::Fifo,
            EXT2_FT_SOCK => Self::Socket,
            EXT2_FT_SYMLINK => Self::Symlink,
            _ => Self::Unknown,
        }
    }

    /// Encodes this file type as a deterministic `u8` tag for hashing.
    #[must_use]
    pub const fn as_dir_byte(self) -> u8 {
        match self {
            Self::Unknown => EXT2_FT_UNKNOWN,
            Self::RegularFile => EXT2_FT_REG_FILE,
            Self::Directory => EXT2_FT_DIR,
            Self::CharDevice => EXT2_FT_CHRDEV,
            Self::BlockDevice => EXT2_FT_BLKDEV,
            Self::Fifo => EXT2_FT_FIFO,
            Self::Socket => EXT2_FT_SOCK,
            Self::Symlink => EXT2_FT_SYMLINK,
        }
    }
}

/// Bounds-checked slice extraction helper.
#[inline]
fn subslice(buf: &[u8], offset: usize, len: usize) -> Result<&[u8], Ext2Error> {
    let end = offset
        .checked_add(len)
        .ok_or(Ext2Error::ArithmeticOverflow)?;
    buf.get(offset..end).ok_or(Ext2Error::BufferTooShort)
}

/// Bounds-checked little-endian `u16` reader.
#[inline]
fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, Ext2Error> {
    let bytes = subslice(buf, offset, 2)?;
    let arr: [u8; 2] = bytes.try_into().map_err(|_| Ext2Error::BufferTooShort)?;
    Ok(u16::from_le_bytes(arr))
}

/// Bounds-checked little-endian `u32` reader.
#[inline]
fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, Ext2Error> {
    let bytes = subslice(buf, offset, 4)?;
    let arr: [u8; 4] = bytes.try_into().map_err(|_| Ext2Error::BufferTooShort)?;
    Ok(u32::from_le_bytes(arr))
}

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

/// Parsed Ext2 on-disk inode structure.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Inode {
    pub mode: u16,
    pub uid: u16,
    pub size_lo: u32,
    pub atime: u32,
    pub ctime: u32,
    pub mtime: u32,
    pub dtime: u32,
    pub gid: u16,
    pub links_count: u16,
    pub blocks_512: u32,
    pub flags: u32,
    pub osd1: u32,
    pub block: [u32; EXT2_N_BLOCKS],
    pub generation: u32,
    pub file_acl: u32,
    pub dir_acl_or_size_hi: u32,
    pub faddr: u32,
    pub uid_hi: u16,
    pub gid_hi: u16,
}

impl Inode {
    /// Parses an inode from `raw` with the filesystem's configured `inode_size`.
    pub fn parse(raw: &[u8], inode_size: u16) -> Result<Self, Ext2Error> {
        let min_len = usize::from(inode_size);
        if inode_size < EXT2_INODE_SIZE_REV0 || !inode_size.is_power_of_two() {
            return Err(Ext2Error::InvalidInodeSize(inode_size));
        }
        if raw.len() < min_len {
            return Err(Ext2Error::BufferTooShort);
        }

        let mut block = [0u32; EXT2_N_BLOCKS];
        for (i, slot) in block.iter_mut().enumerate() {
            let rel = i
                .checked_mul(4)
                .and_then(|v| v.checked_add(40))
                .ok_or(Ext2Error::ArithmeticOverflow)?;
            *slot = read_u32_le(raw, rel)?;
        }

        Ok(Self {
            mode: read_u16_le(raw, 0)?,
            uid: read_u16_le(raw, 2)?,
            size_lo: read_u32_le(raw, 4)?,
            atime: read_u32_le(raw, 8)?,
            ctime: read_u32_le(raw, 12)?,
            mtime: read_u32_le(raw, 16)?,
            dtime: read_u32_le(raw, 20)?,
            gid: read_u16_le(raw, 24)?,
            links_count: read_u16_le(raw, 26)?,
            blocks_512: read_u32_le(raw, 28)?,
            flags: read_u32_le(raw, 32)?,
            osd1: read_u32_le(raw, 36)?,
            block,
            generation: read_u32_le(raw, 100)?,
            file_acl: read_u32_le(raw, 104)?,
            dir_acl_or_size_hi: read_u32_le(raw, 108)?,
            faddr: read_u32_le(raw, 112)?,
            uid_hi: read_u16_le(raw, 120)?,
            gid_hi: read_u16_le(raw, 122)?,
        })
    }

    /// Returns the decoded file type from `mode`.
    #[must_use]
    pub const fn file_type(&self) -> FileType {
        FileType::from_mode(self.mode)
    }

    /// Returns `true` if this inode is a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    /// Returns `true` if this inode is a regular file.
    #[must_use]
    pub const fn is_regular_file(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    /// Returns `true` if this inode is a symbolic link.
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    /// Returns the POSIX permission and special bits (`mode & 0x0FFF`).
    #[must_use]
    pub const fn permissions(&self) -> u16 {
        self.mode & 0x0FFF
    }

    /// Returns the full file size in bytes (combining `dir_acl_or_size_hi` for regular files).
    #[must_use]
    pub const fn size(&self) -> u64 {
        let lo = self.size_lo as u64;
        if self.is_regular_file() {
            ((self.dir_acl_or_size_hi as u64) << 32) | lo
        } else {
            lo
        }
    }

    /// Returns the full 32-bit owner UID.
    #[must_use]
    pub const fn full_uid(&self) -> u32 {
        ((self.uid_hi as u32) << 16) | (self.uid as u32)
    }

    /// Returns the full 32-bit owner GID.
    #[must_use]
    pub const fn full_gid(&self) -> u32 {
        ((self.gid_hi as u32) << 16) | (self.gid as u32)
    }

    /// Feeds canonical inode metadata into a deterministic hasher.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.mode.to_le_bytes());
        hasher.write_u32(self.full_uid());
        hasher.write_u32(self.full_gid());
        hasher.write_u64(self.size());
        hasher.write_bytes(&self.links_count.to_le_bytes());
        hasher.write_u32(self.blocks_512);
        hasher.write_u32(self.flags);
        hasher.write_u32(self.generation);
        for &ptr in &self.block {
            hasher.write_u32(ptr);
        }
    }
}

/// Reads a single validated block slice from `image`.
pub fn read_block<'a>(
    image: &'a [u8],
    sb: &Superblock,
    block_num: u32,
) -> Result<&'a [u8], Ext2Error> {
    let offset = sb.block_offset(block_num)?;
    let bsize = sb.block_size_usize()?;
    subslice(image, offset, bsize)
}

/// Reads a single 32-bit block pointer at `index` inside an indirect pointer block.
fn read_indirect_ptr(
    image: &[u8],
    sb: &Superblock,
    table_block: u32,
    index: u32,
) -> Result<u32, Ext2Error> {
    let ptrs_per_block = sb.ptrs_per_block()?;
    if index >= ptrs_per_block {
        return Err(Ext2Error::LogicalBlockOutOfRange(index));
    }
    let block_data = read_block(image, sb, table_block)?;
    let byte_off = usize::try_from(index)
        .ok()
        .and_then(|i| i.checked_mul(4))
        .ok_or(Ext2Error::ArithmeticOverflow)?;
    let ptr = read_u32_le(block_data, byte_off)?;
    if ptr != 0 && ptr >= sb.blocks_count {
        return Err(Ext2Error::BlockOutOfBounds(ptr));
    }
    Ok(ptr)
}

/// Resolves a file's logical block index to its physical block number.
///
/// Returns `Ok(None)` for a sparse hole (zero block pointer at any indirection level),
/// `Ok(Some(phys))` for an allocated physical block validated to be `< sb.blocks_count`,
/// or `Err(...)` for out-of-range indices, corrupted pointers, or arithmetic overflow.
pub fn resolve_block(
    image: &[u8],
    sb: &Superblock,
    inode: &Inode,
    logical_block: u32,
) -> Result<Option<u32>, Ext2Error> {
    let ndir = u32::try_from(EXT2_NDIR_BLOCKS).map_err(|_| Ext2Error::ArithmeticOverflow)?;
    if logical_block < ndir {
        let idx = usize::try_from(logical_block).map_err(|_| Ext2Error::ArithmeticOverflow)?;
        let ptr = inode
            .block
            .get(idx)
            .copied()
            .ok_or(Ext2Error::LogicalBlockOutOfRange(logical_block))?;
        return validate_optional_block(sb, ptr);
    }

    let ppb = sb.ptrs_per_block()?;
    let rel1 = logical_block
        .checked_sub(ndir)
        .ok_or(Ext2Error::ArithmeticOverflow)?;

    // Singly indirect block
    if rel1 < ppb {
        let ind_ptr = inode
            .block
            .get(EXT2_IND_BLOCK)
            .copied()
            .ok_or(Ext2Error::LogicalBlockOutOfRange(logical_block))?;
        if ind_ptr == 0 {
            return Ok(None);
        }
        let target = read_indirect_ptr(image, sb, ind_ptr, rel1)?;
        return validate_optional_block(sb, target);
    }

    let rel2 = rel1.checked_sub(ppb).ok_or(Ext2Error::ArithmeticOverflow)?;
    let ppb_sq = ppb.checked_mul(ppb);

    // Doubly indirect block
    if let Some(span2) = ppb_sq {
        if rel2 < span2 {
            let dind_ptr = inode
                .block
                .get(EXT2_DIND_BLOCK)
                .copied()
                .ok_or(Ext2Error::LogicalBlockOutOfRange(logical_block))?;
            if dind_ptr == 0 {
                return Ok(None);
            }
            let l1 = rel2.checked_div(ppb).ok_or(Ext2Error::ArithmeticOverflow)?;
            let l2 = rel2.checked_rem(ppb).ok_or(Ext2Error::ArithmeticOverflow)?;
            let ind_ptr = read_indirect_ptr(image, sb, dind_ptr, l1)?;
            if ind_ptr == 0 {
                return Ok(None);
            }
            let target = read_indirect_ptr(image, sb, ind_ptr, l2)?;
            return validate_optional_block(sb, target);
        }

        let rel3 = rel2
            .checked_sub(span2)
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let tind_ptr = inode
            .block
            .get(EXT2_TIND_BLOCK)
            .copied()
            .ok_or(Ext2Error::LogicalBlockOutOfRange(logical_block))?;
        if tind_ptr == 0 {
            return Ok(None);
        }

        // Check bounds if ppb^3 fits in u32; otherwise rel3 is always < ppb^3.
        if let Some(span3) = span2.checked_mul(ppb)
            && rel3 >= span3
        {
            return Err(Ext2Error::LogicalBlockOutOfRange(logical_block));
        }

        let l1 = rel3
            .checked_div(span2)
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let rem1 = rel3
            .checked_rem(span2)
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let l2 = rem1.checked_div(ppb).ok_or(Ext2Error::ArithmeticOverflow)?;
        let l3 = rem1.checked_rem(ppb).ok_or(Ext2Error::ArithmeticOverflow)?;

        let dind_ptr = read_indirect_ptr(image, sb, tind_ptr, l1)?;
        if dind_ptr == 0 {
            return Ok(None);
        }
        let ind_ptr = read_indirect_ptr(image, sb, dind_ptr, l2)?;
        if ind_ptr == 0 {
            return Ok(None);
        }
        let target = read_indirect_ptr(image, sb, ind_ptr, l3)?;
        return validate_optional_block(sb, target);
    }

    // `ppb * ppb` overflowed `u32`: any `rel2: u32` falls inside the doubly-indirect span.
    let dind_ptr = inode
        .block
        .get(EXT2_DIND_BLOCK)
        .copied()
        .ok_or(Ext2Error::LogicalBlockOutOfRange(logical_block))?;
    if dind_ptr == 0 {
        return Ok(None);
    }
    let l1 = rel2.checked_div(ppb).ok_or(Ext2Error::ArithmeticOverflow)?;
    let l2 = rel2.checked_rem(ppb).ok_or(Ext2Error::ArithmeticOverflow)?;
    let ind_ptr = read_indirect_ptr(image, sb, dind_ptr, l1)?;
    if ind_ptr == 0 {
        return Ok(None);
    }
    let target = read_indirect_ptr(image, sb, ind_ptr, l2)?;
    validate_optional_block(sb, target)
}

#[inline]
fn validate_optional_block(sb: &Superblock, ptr: u32) -> Result<Option<u32>, Ext2Error> {
    if ptr == 0 {
        Ok(None)
    } else if ptr >= sb.blocks_count {
        Err(Ext2Error::BlockOutOfBounds(ptr))
    } else {
        Ok(Some(ptr))
    }
}

/// A parsed Ext2 directory entry borrowing its name bytes from the underlying block slice.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DirEntry<'a> {
    pub inode: u32,
    pub rec_len: u16,
    pub name_len: u8,
    pub file_type: FileType,
    pub name: &'a [u8],
}

impl<'a> DirEntry<'a> {
    /// Returns the entry name as UTF-8 if valid.
    #[must_use]
    pub const fn name_str(&self) -> Option<&'a str> {
        match core::str::from_utf8(self.name) {
            Ok(s) => Some(s),
            Err(_) => None,
        }
    }

    /// Feeds canonical directory entry fields into a deterministic hasher.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.inode);
        hasher.write_bytes(&[self.file_type.as_dir_byte(), self.name_len]);
        hasher.write_bytes(self.name);
    }
}

/// Safe, bounds-checked iterator over Ext2 directory entries inside a single directory block.
#[derive(Debug, Clone)]
pub struct DirEntryIter<'a> {
    data: &'a [u8],
    offset: usize,
    has_filetype: bool,
    failed: bool,
}

impl<'a> DirEntryIter<'a> {
    /// Creates a new iterator over `block_data`.
    #[must_use]
    pub const fn new(block_data: &'a [u8], has_filetype: bool) -> Self {
        Self {
            data: block_data,
            offset: 0,
            has_filetype,
            failed: false,
        }
    }
}

impl<'a> Iterator for DirEntryIter<'a> {
    type Item = Result<DirEntry<'a>, Ext2Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }

        while self.offset < self.data.len() {
            let remaining = match self.data.len().checked_sub(self.offset) {
                Some(r) => r,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::ArithmeticOverflow));
                }
            };
            if remaining < EXT2_DIR_ENTRY_HEADER_SIZE {
                self.failed = true;
                return Some(Err(Ext2Error::InvalidDirEntry));
            }

            let entry_slice = match self.data.get(self.offset..) {
                Some(s) => s,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::BufferTooShort));
                }
            };

            let inode = match read_u32_le(entry_slice, 0) {
                Ok(v) => v,
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            };
            let rec_len = match read_u16_le(entry_slice, 4) {
                Ok(v) => v,
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            };
            let name_len = match entry_slice.get(6).copied() {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::InvalidDirEntry));
                }
            };
            let ft_byte = match entry_slice.get(7).copied() {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::InvalidDirEntry));
                }
            };

            let rec_len_usize = usize::from(rec_len);
            let name_len_usize = usize::from(name_len);
            let min_rec_len = match EXT2_DIR_ENTRY_HEADER_SIZE.checked_add(name_len_usize) {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::ArithmeticOverflow));
                }
            };

            if rec_len_usize < EXT2_DIR_ENTRY_HEADER_SIZE
                || rec_len_usize % 4 != 0
                || rec_len_usize > remaining
            {
                self.failed = true;
                return Some(Err(Ext2Error::InvalidDirEntry));
            }

            let next_offset = match self.offset.checked_add(rec_len_usize) {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Some(Err(Ext2Error::ArithmeticOverflow));
                }
            };

            if inode == 0 {
                self.offset = next_offset;
                continue;
            }

            if rec_len_usize < min_rec_len || name_len_usize > EXT2_DIR_NAME_MAX {
                self.failed = true;
                return Some(Err(Ext2Error::InvalidDirEntry));
            }

            let name = match subslice(entry_slice, EXT2_DIR_ENTRY_HEADER_SIZE, name_len_usize) {
                Ok(n) => n,
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            };

            self.offset = next_offset;
            let file_type = if self.has_filetype {
                FileType::from_dir_byte(ft_byte)
            } else {
                FileType::Unknown
            };

            return Some(Ok(DirEntry {
                inode,
                rec_len,
                name_len,
                file_type,
                name,
            }));
        }

        None
    }
}

/// High-level, read-only, Sans-IO Ext2 filesystem view over a borrowed byte image.
#[derive(Debug, Clone)]
pub struct Ext2Fs<'a> {
    image: &'a [u8],
    sb: Superblock,
    group_count: u32,
}

impl<'a> Ext2Fs<'a> {
    /// Mounts and validates an Ext2 image in memory (superblock + block group count checks).
    pub fn mount(image: &'a [u8]) -> Result<Self, Ext2Error> {
        let sb = Superblock::parse_at_offset(image)?;
        let group_count = sb.block_group_count()?;
        let bgdt_block = sb.bgdt_block()?;
        let bgdt_offset = sb.block_offset(bgdt_block)?;
        let bgdt_bytes = usize::try_from(group_count)
            .ok()
            .and_then(|c| c.checked_mul(EXT2_BLOCK_GROUP_DESC_SIZE))
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let _ = subslice(image, bgdt_offset, bgdt_bytes)?;
        Ok(Self {
            image,
            sb,
            group_count,
        })
    }

    /// Returns a reference to the validated superblock.
    #[must_use]
    pub const fn superblock(&self) -> &Superblock {
        &self.sb
    }

    /// Returns the number of block groups in the filesystem.
    #[must_use]
    pub const fn group_count(&self) -> u32 {
        self.group_count
    }

    /// Parses and validates the block group descriptor at `group_index`.
    pub fn block_group_desc(&self, group_index: u32) -> Result<BlockGroupDesc, Ext2Error> {
        if group_index >= self.group_count {
            return Err(Ext2Error::InvalidBlockGroup(group_index));
        }
        let bgdt_block = self.sb.bgdt_block()?;
        let bgdt_base = self.sb.block_offset(bgdt_block)?;
        let desc_rel = usize::try_from(group_index)
            .ok()
            .and_then(|g| g.checked_mul(EXT2_BLOCK_GROUP_DESC_SIZE))
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let desc_off = bgdt_base
            .checked_add(desc_rel)
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let raw = subslice(self.image, desc_off, EXT2_BLOCK_GROUP_DESC_SIZE)?;
        let desc = BlockGroupDesc::parse(raw)?;
        desc.validate(&self.sb)?;
        Ok(desc)
    }

    /// Reads and parses the inode with 1-based inode number `ino`.
    pub fn read_inode(&self, ino: u32) -> Result<Inode, Ext2Error> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(Ext2Error::InodeOutOfBounds(ino));
        }
        let zero_based = ino.checked_sub(1).ok_or(Ext2Error::ArithmeticOverflow)?;
        let group = zero_based
            .checked_div(self.sb.inodes_per_group)
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let index_in_group = zero_based
            .checked_rem(self.sb.inodes_per_group)
            .ok_or(Ext2Error::ArithmeticOverflow)?;

        let desc = self.block_group_desc(group)?;
        let table_base = self.sb.block_offset(desc.inode_table)?;
        let inode_sz = usize::from(self.sb.inode_size);
        let inode_rel = usize::try_from(index_in_group)
            .ok()
            .and_then(|i| i.checked_mul(inode_sz))
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let inode_off = table_base
            .checked_add(inode_rel)
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let raw = subslice(self.image, inode_off, inode_sz)?;
        Inode::parse(raw, self.sb.inode_size)
    }

    /// Reads a validated physical block slice from the image.
    pub fn read_block(&self, block_num: u32) -> Result<&'a [u8], Ext2Error> {
        read_block(self.image, &self.sb, block_num)
    }

    /// Resolves a logical block number of `inode` to an optional physical block number.
    pub fn resolve_block(
        &self,
        inode: &Inode,
        logical_block: u32,
    ) -> Result<Option<u32>, Ext2Error> {
        resolve_block(self.image, &self.sb, inode, logical_block)
    }

    /// Returns a directory entry iterator for a specific logical block of a directory inode.
    pub fn dir_entries(
        &self,
        dir_inode: &Inode,
        logical_block: u32,
    ) -> Result<DirEntryIter<'a>, Ext2Error> {
        if !dir_inode.is_dir() {
            return Err(Ext2Error::NotADirectory);
        }
        match self.resolve_block(dir_inode, logical_block)? {
            Some(phys) => {
                let data = self.read_block(phys)?;
                Ok(DirEntryIter::new(data, self.sb.has_filetype()))
            }
            None => Ok(DirEntryIter::new(&[], self.sb.has_filetype())),
        }
    }

    /// Looks up a direct child entry by exact byte name inside `dir_inode`.
    pub fn lookup_in_dir(
        &self,
        dir_inode: &Inode,
        target_name: &[u8],
    ) -> Result<Option<u32>, Ext2Error> {
        if !dir_inode.is_dir() {
            return Err(Ext2Error::NotADirectory);
        }
        let bsize = u64::from(self.sb.block_size()?);
        let dir_size = dir_inode.size();
        if dir_size == 0 {
            return Ok(None);
        }
        let num_blocks_u64 = dir_size
            .checked_add(bsize.checked_sub(1).ok_or(Ext2Error::ArithmeticOverflow)?)
            .and_then(|v| v.checked_div(bsize))
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let num_blocks =
            u32::try_from(num_blocks_u64).map_err(|_| Ext2Error::ArithmeticOverflow)?;
        let max_blocks = self.sb.blocks_count.min(EXT2_MAX_DIR_BLOCKS);
        if num_blocks > max_blocks {
            return Err(Ext2Error::InvalidDirEntry);
        }

        for lb in 0..num_blocks {
            for entry_res in self.dir_entries(dir_inode, lb)? {
                let entry = entry_res?;
                if entry.name == target_name {
                    return Ok(Some(entry.inode));
                }
            }
        }
        Ok(None)
    }

    /// Reads file bytes starting at `offset` into `dst`, filling sparse holes with zeroes.
    pub fn read_file_data(
        &self,
        inode: &Inode,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, Ext2Error> {
        if inode.is_dir() {
            return Err(Ext2Error::IsADirectory);
        }
        let file_size = inode.size();
        if offset >= file_size || dst.is_empty() {
            return Ok(0);
        }

        let remaining_in_file = file_size
            .checked_sub(offset)
            .ok_or(Ext2Error::ArithmeticOverflow)?;
        let to_read_u64 = (dst.len() as u64).min(remaining_in_file);
        let to_read = usize::try_from(to_read_u64).map_err(|_| Ext2Error::ArithmeticOverflow)?;

        let bsize = u64::from(self.sb.block_size()?);
        let mut copied = 0usize;
        let mut cursor = offset;

        while copied < to_read {
            let lb_u64 = cursor
                .checked_div(bsize)
                .ok_or(Ext2Error::ArithmeticOverflow)?;
            let lb =
                u32::try_from(lb_u64).map_err(|_| Ext2Error::LogicalBlockOutOfRange(u32::MAX))?;
            let in_block_u64 = cursor
                .checked_rem(bsize)
                .ok_or(Ext2Error::ArithmeticOverflow)?;
            let in_block =
                usize::try_from(in_block_u64).map_err(|_| Ext2Error::ArithmeticOverflow)?;
            let bsize_usize = usize::try_from(bsize).map_err(|_| Ext2Error::ArithmeticOverflow)?;
            let block_avail = bsize_usize
                .checked_sub(in_block)
                .ok_or(Ext2Error::ArithmeticOverflow)?;
            let left = to_read
                .checked_sub(copied)
                .ok_or(Ext2Error::ArithmeticOverflow)?;
            let chunk_len = block_avail.min(left);

            let dst_end = copied
                .checked_add(chunk_len)
                .ok_or(Ext2Error::ArithmeticOverflow)?;
            let dst_slice = dst
                .get_mut(copied..dst_end)
                .ok_or(Ext2Error::BufferTooShort)?;

            match self.resolve_block(inode, lb)? {
                Some(phys) => {
                    let block = self.read_block(phys)?;
                    let src = subslice(block, in_block, chunk_len)?;
                    dst_slice.copy_from_slice(src);
                }
                None => {
                    dst_slice.fill(0);
                }
            }

            copied = dst_end;
            cursor = cursor
                .checked_add(chunk_len as u64)
                .ok_or(Ext2Error::ArithmeticOverflow)?;
        }

        Ok(copied)
    }

    /// Feeds canonical filesystem metadata state (superblock + all block group descriptors +
    /// image size) into `hasher` for deterministic simulation testing.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) -> Result<(), Ext2Error> {
        self.sb.hash_state(hasher);
        hasher.write_u64(self.image.len() as u64);
        for g in 0..self.group_count {
            let desc = self.block_group_desc(g)?;
            desc.hash_state(hasher);
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a fingerprint of the mounted filesystem metadata.
    pub fn state_fingerprint(&self) -> Result<u64, Ext2Error> {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher)?;
        Ok(hasher.finish())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_dir_entry_iter_bounded_no_panic() {
        let data: [u8; 32] = kani::any();
        let len: usize = kani::any();
        let has_filetype: bool = kani::any();
        kani::assume(len <= data.len());
        let Some(slice) = data.get(..len) else {
            return;
        };

        let mut iter = DirEntryIter::new(slice, has_filetype);
        let mut steps = 0usize;
        while steps < 8 {
            let Some(item) = iter.next() else {
                break;
            };
            match item {
                Ok(entry) => {
                    kani::assert(
                        entry.inode != 0,
                        "yielded dir entry must have non-zero inode",
                    );
                    kani::assert(
                        usize::from(entry.rec_len) >= EXT2_DIR_ENTRY_HEADER_SIZE,
                        "rec_len must be at least header size",
                    );
                    kani::assert(entry.rec_len % 4 == 0, "rec_len must be 4-byte aligned");
                    kani::assert(
                        entry.name.len() == usize::from(entry.name_len),
                        "name slice length must match name_len",
                    );
                    kani::assert(
                        entry.name.len() <= EXT2_DIR_NAME_MAX,
                        "name length must not exceed EXT2_DIR_NAME_MAX",
                    );
                }
                Err(_) => break,
            }
            steps = steps.saturating_add(1);
        }
    }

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

    #[kani::proof]
    fn proof_inode_parse_and_file_type_bounds() {
        let raw: [u8; 128] = kani::any();
        let len: usize = kani::any();
        let inode_size: u16 = kani::any();
        kani::assume(len <= raw.len());
        let Some(slice) = raw.get(..len) else {
            return;
        };

        let res = Inode::parse(slice, inode_size);
        if inode_size < EXT2_INODE_SIZE_REV0 || !inode_size.is_power_of_two() {
            kani::assert(
                res == Err(Ext2Error::InvalidInodeSize(inode_size)),
                "invalid inode size must be rejected",
            );
            return;
        }
        if len < usize::from(inode_size) {
            kani::assert(
                res == Err(Ext2Error::BufferTooShort),
                "short buffer must return BufferTooShort",
            );
            return;
        }
        if let Ok(inode) = res {
            kani::assert(
                inode.permissions() <= 0x0FFF,
                "permissions must fit in 12 bits",
            );
            kani::assert(
                inode.is_dir() == (inode.file_type() == FileType::Directory),
                "is_dir must match FileType::Directory",
            );
        }
    }
}

#[cfg(test)]
mod kani_invariant_tests {
    use super::*;

    #[test]
    fn dir_entry_iter_rejects_malformed_and_bounds_names() {
        // Too short for header
        let short = [0u8; 4];
        let mut iter = DirEntryIter::new(&short, true);
        assert_eq!(iter.next(), Some(Err(Ext2Error::InvalidDirEntry)));
        assert_eq!(iter.next(), None);

        // Unaligned rec_len (10)
        let mut bad_align = [0u8; 12];
        if let Some(slot) = bad_align.get_mut(4..6) {
            slot.copy_from_slice(&10u16.to_le_bytes());
        }
        let mut iter2 = DirEntryIter::new(&bad_align, true);
        assert_eq!(iter2.next(), Some(Err(Ext2Error::InvalidDirEntry)));

        // Valid entry "ok"
        let mut valid = [0u8; 12];
        if let Some(slot) = valid.get_mut(0..4) {
            slot.copy_from_slice(&2u32.to_le_bytes());
        }
        if let Some(slot) = valid.get_mut(4..6) {
            slot.copy_from_slice(&12u16.to_le_bytes());
        }
        if let Some(slot) = valid.get_mut(6) {
            *slot = 2;
        }
        if let Some(slot) = valid.get_mut(7) {
            *slot = EXT2_FT_REG_FILE;
        }
        if let Some(slot) = valid.get_mut(8..10) {
            slot.copy_from_slice(b"ok");
        }
        let mut iter3 = DirEntryIter::new(&valid, true);
        match iter3.next() {
            Some(Ok(entry)) => {
                assert_eq!(entry.inode, 2);
                assert_eq!(entry.name, b"ok");
                assert_eq!(entry.file_type, FileType::RegularFile);
                assert_eq!(entry.rec_len % 4, 0);
            }
            other => {
                assert!(other.is_some());
            }
        }
        assert_eq!(iter3.next(), None);
    }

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

    #[test]
    fn inode_parse_and_file_type_bounds() {
        let mut raw = [0u8; 128];
        if let Some(slot) = raw.get_mut(0..2) {
            slot.copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        }
        assert_eq!(
            Inode::parse(&raw, 100),
            Err(Ext2Error::InvalidInodeSize(100))
        );
        if let Some(short) = raw.get(..64) {
            assert_eq!(Inode::parse(short, 128), Err(Ext2Error::BufferTooShort));
        }
        if let Ok(inode) = Inode::parse(&raw, 128) {
            assert!(inode.is_dir());
            assert_eq!(inode.file_type(), FileType::Directory);
            assert_eq!(inode.permissions(), 0o755);
        }
    }
}
