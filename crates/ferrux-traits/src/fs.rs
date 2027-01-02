// SPDX-License-Identifier: GPL-2.0-only
//! Decoupled VFS filesystem mount contract.

use ferrux_types::{DevId, Errno, Gid, Uid};

/// Filesystem node kind independent of any concrete VFS table.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum VfsNodeKind {
    RegularFile,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

/// Portable filesystem node metadata (`struct stat` core fields).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VfsStat {
    pub ino: u64,
    pub kind: VfsNodeKind,
    pub mode: u32,
    pub nlink: u32,
    pub uid: Uid,
    pub gid: Gid,
    pub size: u64,
    pub rdev: DevId,
}

/// Mountable filesystem trait implemented by ramfs, tmpfs, devtmpfs, procfs, sysfs, ext2, initramfs.
pub trait FileSystem {
    fn fs_type(&self) -> &'static str;
    fn stat(&self, rel_path: &str) -> Result<VfsStat, Errno>;
    fn read(&self, rel_path: &str, offset: u64, dst: &mut [u8]) -> Result<usize, Errno>;

    fn write(&mut self, _rel_path: &str, _offset: u64, _src: &[u8]) -> Result<usize, Errno> {
        Err(Errno::Erofs)
    }

    fn readdir(
        &self,
        rel_path: &str,
        sink: &mut dyn FnMut(&str, VfsNodeKind, u64) -> bool,
    ) -> Result<(), Errno>;
}
