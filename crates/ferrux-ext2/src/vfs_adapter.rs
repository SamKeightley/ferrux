//! Adapter layer mapping `ferrux-ext2` metadata and paths onto `ferrux-vfs` types.
//!
//! Provides `#![no_std]`, zero-allocation path resolution (`fs/namei.c`-style walk),
//! `FileStat` conversion, and bounded file/directory loading into `VfsState`.

use ferrux_types::{Errno, GenId};
use ferrux_vfs::{FileStat, Inode as VfsInode, InodeKind, MAX_FILE_BYTES, MAX_PATH_LEN, VfsState};

use crate::{EXT2_ROOT_INO, Ext2Error, Ext2Fs, FileType, Inode};

/// Encodes a Linux-compatible `rdev` value from a major/minor pair.
#[inline]
const fn makedev(major: u64, minor: u64) -> u64 {
    (major << 8) | minor
}

/// Converts an Ext2 [`FileType`] to its POSIX `S_IF*` mode bits (`u32`).
#[must_use]
pub const fn file_type_to_vfs_mode(ft: FileType) -> u32 {
    match ft {
        FileType::Unknown => 0,
        FileType::RegularFile => ferrux_vfs::S_IFREG,
        FileType::Directory => ferrux_vfs::S_IFDIR,
        FileType::CharDevice => ferrux_vfs::S_IFCHR,
        FileType::BlockDevice => crate::S_IFBLK as u32,
        FileType::Fifo => ferrux_vfs::S_IFIFO,
        FileType::Socket => crate::S_IFSOCK as u32,
        FileType::Symlink => crate::S_IFLNK as u32,
    }
}

impl FileType {
    /// Returns the POSIX `S_IF*` file-type mode bits aligned with `ferrux-vfs`.
    #[must_use]
    pub const fn to_vfs_mode_bits(self) -> u32 {
        file_type_to_vfs_mode(self)
    }
}

impl Inode {
    /// Converts this Ext2 inode metadata into a deterministic `ferrux_vfs::FileStat`.
    #[must_use]
    pub const fn to_file_stat(&self, ino: u32, block_size: u32) -> FileStat {
        let mode = file_type_to_vfs_mode(self.file_type()) | (self.permissions() as u32);
        let rdev = match self.file_type() {
            FileType::CharDevice | FileType::BlockDevice => {
                let raw = self.block[0];
                let major = ((raw >> 8) & 0xFF) as u64;
                let minor = (raw & 0xFF) as u64;
                makedev(major, minor)
            }
            _ => 0,
        };
        FileStat {
            ino: ino as u64,
            mode,
            nlink: self.links_count as u32,
            size: self.size(),
            rdev,
            blksize: block_size as u64,
            blocks: self.blocks_512 as u64,
        }
    }
}

/// Validates a path string and rejects empty or interior-NUL inputs.
fn validate_lookup_path(path: &str) -> Result<&str, Ext2Error> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(Ext2Error::InvalidPath);
    }
    Ok(path)
}

impl<'a> Ext2Fs<'a> {
    /// Resolves a POSIX path (absolute or relative to the Ext2 root directory) to `(ino, Inode)`.
    ///
    /// Handles repeated slashes, trailing slashes, `.` components, and clamps `..` at root
    /// (`EXT2_ROOT_INO`). Rejects empty paths and paths containing interior NUL bytes.
    pub fn resolve_path(&self, path: &str) -> Result<(u32, Inode), Ext2Error> {
        let validated = validate_lookup_path(path)?;
        let mut current_ino = EXT2_ROOT_INO;
        let mut current_inode = self.read_inode(current_ino)?;

        let trailing_slash = validated.ends_with('/');
        for component in validated.split('/') {
            if component.is_empty() {
                continue;
            }
            if !current_inode.is_dir() {
                return Err(Ext2Error::NotADirectory);
            }
            if component == "." {
                continue;
            }
            if component == ".." {
                if current_ino == EXT2_ROOT_INO {
                    continue;
                }
                let parent_ino = self
                    .lookup_in_dir(&current_inode, b"..")?
                    .unwrap_or(EXT2_ROOT_INO);
                current_ino = parent_ino;
                current_inode = self.read_inode(current_ino)?;
                continue;
            }
            let next_ino = self
                .lookup_in_dir(&current_inode, component.as_bytes())?
                .ok_or(Ext2Error::NotFound)?;
            current_ino = next_ino;
            current_inode = self.read_inode(current_ino)?;
        }

        if trailing_slash && !current_inode.is_dir() {
            return Err(Ext2Error::NotADirectory);
        }

        Ok((current_ino, current_inode))
    }

    /// Resolves `path` and returns its metadata as a `ferrux_vfs::FileStat`.
    pub fn lookup_stat(&self, path: &str) -> Result<FileStat, Ext2Error> {
        let (ino, inode) = self.resolve_path(path)?;
        let block_size = self.superblock().block_size()?;
        Ok(inode.to_file_stat(ino, block_size))
    }

    /// Reads bytes from the file at `path` starting at `offset` into `dst`.
    pub fn read_path(&self, path: &str, offset: u64, dst: &mut [u8]) -> Result<usize, Ext2Error> {
        let (_ino, inode) = self.resolve_path(path)?;
        self.read_file_data(&inode, offset, dst)
    }

    /// Materializes a directory or bounded regular file from this Ext2 image into `vfs` at
    /// `vfs_path`.
    ///
    /// Files larger than `ferrux_vfs::MAX_FILE_BYTES` are rejected with `Errno::Enospc` rather
    /// than silently truncated.
    pub fn load_into_vfs(
        &self,
        vfs: &mut VfsState,
        ext2_path: &str,
        vfs_path: &str,
    ) -> Result<GenId<VfsInode>, Errno> {
        let vfs_bytes = vfs_path.as_bytes();
        if vfs_bytes.is_empty()
            || vfs_bytes.len() > MAX_PATH_LEN
            || vfs_bytes.first() != Some(&b'/')
        {
            return Err(Errno::Einval);
        }

        let (_ino, inode) = self.resolve_path(ext2_path).map_err(Ext2Error::to_errno)?;
        match inode.file_type() {
            FileType::Directory => vfs.create_inode(vfs_bytes, InodeKind::Directory),
            FileType::RegularFile => {
                let file_size = inode.size();
                let max_bytes = u64::try_from(MAX_FILE_BYTES).map_err(|_| Errno::Eoverflow)?;
                if file_size > max_bytes {
                    return Err(Errno::Enospc);
                }
                let target_len = usize::try_from(file_size).map_err(|_| Errno::Enospc)?;
                let mut buf = [0u8; MAX_FILE_BYTES];
                let slice = buf.get_mut(..target_len).ok_or(Errno::Enospc)?;
                let read_len = self
                    .read_file_data(&inode, 0, slice)
                    .map_err(Ext2Error::to_errno)?;
                let content = buf.get(..read_len).ok_or(Errno::Eio)?;
                vfs.create_static_file(vfs_bytes, content)
            }
            _ => Err(Errno::Einval),
        }
    }
}
