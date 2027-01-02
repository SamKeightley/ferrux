#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` Ext2 filesystem metadata and layout
//! core.
//!
//! Provides zero-allocation, bounds- and overflow-checked parsers and validators for Ext2
//! superblocks, block group descriptors, inodes, direct/indirect/double-indirect/triple-indirect
//! block mapping, directory entry iteration, and deterministic state hashing (`hash_state`).
//!
//! Zero external crates.io dependencies — depends on `ferrux-traits`, `ferrux-types`, and
//! `ferrux-vfs`.
//!
//! See [`vfs_adapter`] for POSIX path resolution (`fs/namei.c`-style walk), `FileStat`
//! conversion, `ferrux_traits::FileSystem` integration, and bounded `VfsState` loading.

use core::fmt;
use ferrux_types::Errno;

pub mod dir;
pub mod fs;
pub mod inode;
pub mod superblock;
pub mod vfs_adapter;

pub use dir::{
    DirEntry, DirEntryIter, EXT2_DIR_ENTRY_HEADER_SIZE, EXT2_DIR_NAME_MAX, EXT2_FT_BLKDEV,
    EXT2_FT_CHRDEV, EXT2_FT_DIR, EXT2_FT_FIFO, EXT2_FT_REG_FILE, EXT2_FT_SOCK, EXT2_FT_SYMLINK,
    EXT2_FT_UNKNOWN, EXT2_MAX_DIR_BLOCKS,
};
pub use fs::Ext2Fs;
pub use inode::{
    EXT2_DIND_BLOCK, EXT2_IND_BLOCK, EXT2_N_BLOCKS, EXT2_NDIR_BLOCKS, EXT2_TIND_BLOCK, FileType,
    Inode, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK, read_block,
    resolve_block,
};
pub use superblock::{
    BlockGroupDesc, EXT2_BLOCK_GROUP_DESC_SIZE, EXT2_DYNAMIC_REV, EXT2_ERROR_FS,
    EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FEATURE_INCOMPAT_SUPP, EXT2_GOOD_OLD_REV,
    EXT2_INODE_SIZE_REV0, EXT2_MAX_LOG_BLOCK_SIZE, EXT2_ROOT_INO, EXT2_SUPER_MAGIC,
    EXT2_SUPERBLOCK_OFFSET, EXT2_SUPERBLOCK_SIZE, EXT2_VALID_FS, Superblock,
};
pub use vfs_adapter::file_type_to_vfs_mode;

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

/// Bounds-checked slice extraction helper.
#[inline]
pub(crate) fn subslice(buf: &[u8], offset: usize, len: usize) -> Result<&[u8], Ext2Error> {
    let end = offset
        .checked_add(len)
        .ok_or(Ext2Error::ArithmeticOverflow)?;
    buf.get(offset..end).ok_or(Ext2Error::BufferTooShort)
}

/// Bounds-checked little-endian `u16` reader.
#[inline]
pub(crate) fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, Ext2Error> {
    let bytes = subslice(buf, offset, 2)?;
    let arr: [u8; 2] = bytes.try_into().map_err(|_| Ext2Error::BufferTooShort)?;
    Ok(u16::from_le_bytes(arr))
}

/// Bounds-checked little-endian `u32` reader.
#[inline]
pub(crate) fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, Ext2Error> {
    let bytes = subslice(buf, offset, 4)?;
    let arr: [u8; 4] = bytes.try_into().map_err(|_| Ext2Error::BufferTooShort)?;
    Ok(u32::from_le_bytes(arr))
}
