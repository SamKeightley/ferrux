//! High-level, read-only, Sans-IO Ext2 filesystem view (`Ext2Fs`).

use ferrux_types::DeterministicHasher;

use crate::dir::{DirEntryIter, EXT2_MAX_DIR_BLOCKS};
use crate::inode::{Inode, read_block, resolve_block};
use crate::superblock::{BlockGroupDesc, EXT2_BLOCK_GROUP_DESC_SIZE, Superblock};
use crate::{Ext2Error, subslice};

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

    /// Computes the validated logical block count for `dir_inode`, enforcing `EXT2_MAX_DIR_BLOCKS`.
    pub(crate) fn dir_block_count(&self, dir_inode: &Inode) -> Result<u32, Ext2Error> {
        if !dir_inode.is_dir() {
            return Err(Ext2Error::NotADirectory);
        }
        let bsize = u64::from(self.sb.block_size()?);
        let dir_size = dir_inode.size();
        if dir_size == 0 {
            return Ok(0);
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
        Ok(num_blocks)
    }

    /// Looks up a direct child entry by exact byte name inside `dir_inode`.
    pub fn lookup_in_dir(
        &self,
        dir_inode: &Inode,
        target_name: &[u8],
    ) -> Result<Option<u32>, Ext2Error> {
        let num_blocks = self.dir_block_count(dir_inode)?;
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
