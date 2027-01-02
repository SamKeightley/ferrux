//! Ext2 inode metadata, file-type decoding, and direct/indirect block resolution.

use ferrux_types::DeterministicHasher;

use crate::dir::{
    EXT2_FT_BLKDEV, EXT2_FT_CHRDEV, EXT2_FT_DIR, EXT2_FT_FIFO, EXT2_FT_REG_FILE, EXT2_FT_SOCK,
    EXT2_FT_SYMLINK, EXT2_FT_UNKNOWN,
};
use crate::superblock::{EXT2_INODE_SIZE_REV0, Superblock};
use crate::{Ext2Error, read_u16_le, read_u32_le, subslice};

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

#[cfg(kani)]
mod kani_proofs {
    use super::*;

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
mod tests {
    use super::*;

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
