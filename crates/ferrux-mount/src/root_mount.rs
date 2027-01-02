//! Unified root-mount and path-resolution adapter ready for `ferrux-kernel`.
//!
//! Binds a deterministic [`MountTable`] to optional `ferrux-ext2` and `ferrux-initramfs`
//! backing stores alongside `ferrux-vfs` (`VfsState`), providing a single entry point for
//! `fs/namei.c` / `fs/namespace.c`-style path dispatch, `MS_RDONLY` enforcement, `FileStat`
//! lookup, and bounded reads.

use ferrux_ext2::{Ext2Error, Ext2Fs};
use ferrux_pseudofs::initramfs::{CpioArchive, PopulateReport};
use ferrux_types::{DeterministicHasher, Errno};
use ferrux_vfs::{FileStat, VfsState};

use crate::{FsId, MS_RDONLY, MountFlags, MountId, MountTable};

/// Well-known filesystem identifier for the built-in `ferrux-vfs` RamFS mount.
pub const RAMFS_FS_ID: FsId = FsId(1);
/// Well-known filesystem identifier for an attached `ferrux-initramfs` CPIO archive.
pub const INITRAMFS_FS_ID: FsId = FsId(2);
/// Well-known filesystem identifier for an attached `ferrux-ext2` filesystem image.
pub const EXT2_FS_ID: FsId = FsId(3);

/// Backing filesystem kind selected by [`RootMount::resolve_path`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum RootFsKind {
    Ramfs,
    Initramfs,
    Ext2,
    Other,
}

/// Result of resolving an absolute POSIX path through [`RootMount`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ResolvedMount<'a> {
    pub mount_id: MountId,
    pub fs_id: FsId,
    pub kind: RootFsKind,
    pub relative_path: &'a str,
    pub effective_flags: MountFlags,
}

impl<'a> ResolvedMount<'a> {
    /// Returns `true` if effective mount flags mark this path read-only (`MS_RDONLY`).
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.effective_flags.contains(MS_RDONLY)
    }
}

/// Unified, `#![no_std]`, zero-allocation root-mount adapter combining `MountTable` with
/// `ferrux-vfs`, `ferrux-ext2`, and `ferrux-initramfs`.
#[derive(Debug)]
pub struct RootMount<'a, const MAX_MOUNTS: usize, const MAX_PATH: usize> {
    mounts: MountTable<MAX_MOUNTS, MAX_PATH>,
    initramfs: Option<CpioArchive<'a>>,
    ext2: Option<Ext2Fs<'a>>,
}

impl<'a, const MAX_MOUNTS: usize, const MAX_PATH: usize> RootMount<'a, MAX_MOUNTS, MAX_PATH> {
    /// Creates a root mount backed by `ferrux-vfs` RamFS at `/`.
    pub fn new_ramfs(flags: MountFlags) -> Result<Self, Errno> {
        let mut mounts = MountTable::new();
        mounts.mount(RAMFS_FS_ID, "/", flags)?;
        Ok(Self {
            mounts,
            initramfs: None,
            ext2: None,
        })
    }

    /// Creates a root mount backed by a validated CPIO `newc` initramfs archive at `/`.
    pub fn new_with_initramfs_root(
        archive: CpioArchive<'a>,
        flags: MountFlags,
    ) -> Result<Self, Errno> {
        let mut mounts = MountTable::new();
        mounts.mount(INITRAMFS_FS_ID, "/", flags)?;
        Ok(Self {
            mounts,
            initramfs: Some(archive),
            ext2: None,
        })
    }

    /// Creates a root mount backed by a validated read-only Ext2 image at `/`.
    pub fn new_with_ext2_root(fs: Ext2Fs<'a>, flags: MountFlags) -> Result<Self, Errno> {
        let mut mounts = MountTable::new();
        mounts.mount(EXT2_FS_ID, "/", flags)?;
        Ok(Self {
            mounts,
            initramfs: None,
            ext2: Some(fs),
        })
    }

    /// Returns a shared reference to the underlying [`MountTable`].
    #[must_use]
    pub const fn mount_table(&self) -> &MountTable<MAX_MOUNTS, MAX_PATH> {
        &self.mounts
    }

    /// Returns a mutable reference to the underlying [`MountTable`].
    pub fn mount_table_mut(&mut self) -> &mut MountTable<MAX_MOUNTS, MAX_PATH> {
        &mut self.mounts
    }

    /// Attaches and mounts a validated CPIO `newc` initramfs archive at `target`.
    pub fn mount_initramfs(
        &mut self,
        target: &str,
        archive: CpioArchive<'a>,
        flags: MountFlags,
    ) -> Result<MountId, Errno> {
        let id = self.mounts.mount(INITRAMFS_FS_ID, target, flags)?;
        self.initramfs = Some(archive);
        Ok(id)
    }

    /// Attaches and mounts a validated Ext2 filesystem image at `target`.
    pub fn mount_ext2(
        &mut self,
        target: &str,
        fs: Ext2Fs<'a>,
        flags: MountFlags,
    ) -> Result<MountId, Errno> {
        let id = self.mounts.mount(EXT2_FS_ID, target, flags)?;
        self.ext2 = Some(fs);
        Ok(id)
    }

    /// Resolves an absolute POSIX path against active mounts and classifies its backing store.
    pub fn resolve_path<'p>(&self, path: &'p str) -> Result<ResolvedMount<'p>, Errno> {
        let (mount_id, relative_path) = self.mounts.resolve(path)?;
        let fs_id = self.mounts.fs_id_of(mount_id)?;
        let effective_flags = self.mounts.effective_flags_of(mount_id)?;
        let kind = match fs_id {
            RAMFS_FS_ID => RootFsKind::Ramfs,
            INITRAMFS_FS_ID => RootFsKind::Initramfs,
            EXT2_FS_ID => RootFsKind::Ext2,
            _ => RootFsKind::Other,
        };
        Ok(ResolvedMount {
            mount_id,
            fs_id,
            kind,
            relative_path,
            effective_flags,
        })
    }

    /// Rejects writes targeting a path covered by an effective `MS_RDONLY` mount with `EROFS`.
    pub fn check_writable(&self, path: &str) -> Result<(), Errno> {
        let resolved = self.resolve_path(path)?;
        if resolved.is_read_only() {
            return Err(Errno::Erofs);
        }
        Ok(())
    }

    /// Looks up metadata (`FileStat`) for an absolute path across Ext2 or initramfs mounts.
    ///
    /// For `RootFsKind::Ramfs`, returns `Errno::Enosys` when the inode exists so `ferrux-kernel`
    /// can dispatch through `VfsState::sys_fstat` with an open FD, or `Errno::Enoent` when absent.
    pub fn stat_path(&self, path: &str, vfs: &VfsState) -> Result<FileStat, Errno> {
        let resolved = self.resolve_path(path)?;
        match resolved.kind {
            RootFsKind::Ext2 => {
                let fs = self.ext2.as_ref().ok_or(Errno::Enodev)?;
                let rel = if resolved.relative_path.is_empty() {
                    "/"
                } else {
                    resolved.relative_path
                };
                fs.lookup_stat(rel).map_err(Ext2Error::to_errno)
            }
            RootFsKind::Initramfs => {
                let archive = self.initramfs.as_ref().ok_or(Errno::Enodev)?;
                archive.lookup_stat(resolved.relative_path)
            }
            RootFsKind::Ramfs => {
                if vfs.find_inode(path.as_bytes()).is_some() {
                    Err(Errno::Enosys)
                } else {
                    Err(Errno::Enoent)
                }
            }
            RootFsKind::Other => Err(Errno::Enodev),
        }
    }

    /// Reads file bytes from an Ext2 or initramfs mount at `path` starting at `offset`.
    ///
    /// For `RootFsKind::Ramfs`, returns `Err(Errno::Enosys)` so `ferrux-kernel` reads through
    /// `VfsState::sys_read`.
    pub fn read_file(&self, path: &str, offset: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        let resolved = self.resolve_path(path)?;
        match resolved.kind {
            RootFsKind::Ext2 => {
                let fs = self.ext2.as_ref().ok_or(Errno::Enodev)?;
                let rel = if resolved.relative_path.is_empty() {
                    "/"
                } else {
                    resolved.relative_path
                };
                fs.read_path(rel, offset, dst).map_err(Ext2Error::to_errno)
            }
            RootFsKind::Initramfs => {
                let archive = self.initramfs.as_ref().ok_or(Errno::Enodev)?;
                archive.read_path(resolved.relative_path, offset, dst)
            }
            RootFsKind::Ramfs => Err(Errno::Enosys),
            RootFsKind::Other => Err(Errno::Enodev),
        }
    }

    /// Populates `vfs` from the attached initramfs archive (if present).
    pub fn populate_vfs_from_initramfs(&self, vfs: &mut VfsState) -> Result<PopulateReport, Errno> {
        let archive = self.initramfs.as_ref().ok_or(Errno::Enodev)?;
        archive.populate_vfs(vfs)
    }

    /// Computes a deterministic 64-bit FNV-1a hash covering the mount table and any attached
    /// Ext2 or initramfs backing stores.
    pub fn hash_state(&self) -> Result<u64, Errno> {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.mounts.hash_state());
        match self.initramfs.as_ref() {
            Some(archive) => {
                h.write_u32(1);
                h.write_u64(archive.digest());
            }
            None => h.write_u32(0),
        }
        match self.ext2.as_ref() {
            Some(fs) => {
                h.write_u32(1);
                let fp = fs.state_fingerprint().map_err(Ext2Error::to_errno)?;
                h.write_u64(fp);
            }
            None => h.write_u32(0),
        }
        Ok(h.finish())
    }
}
