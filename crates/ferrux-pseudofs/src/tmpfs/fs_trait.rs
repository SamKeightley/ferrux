// SPDX-License-Identifier: GPL-2.0-only
//! `ferrux_traits::FileSystem` implementation for [`Tmpfs`].

use ferrux_traits::{FileSystem, VfsNodeKind, VfsStat};
use ferrux_types::{DevId, Errno};

use super::{FileKind, S_IFDIR, S_IFLNK, S_IFREG, Tmpfs, TmpfsError, VFS_FSTYPE};

const fn map_node_kind(kind: FileKind) -> VfsNodeKind {
    match kind {
        FileKind::Regular => VfsNodeKind::RegularFile,
        FileKind::Directory => VfsNodeKind::Directory,
        FileKind::Symlink => VfsNodeKind::Symlink,
    }
}

const fn map_mode(kind: FileKind, perm: u16) -> u32 {
    let ftype = match kind {
        FileKind::Regular => S_IFREG,
        FileKind::Directory => S_IFDIR,
        FileKind::Symlink => S_IFLNK,
    };
    ftype | (perm as u32 & 0o7777)
}

fn normalize_path(rel_path: &str) -> &str {
    if rel_path.is_empty() { "/" } else { rel_path }
}

impl<
    const MAX_INODES: usize,
    const MAX_DIR_ENTRIES: usize,
    const MAX_BLOCKS: usize,
    const BLOCK_SIZE: usize,
> FileSystem for Tmpfs<MAX_INODES, MAX_DIR_ENTRIES, MAX_BLOCKS, BLOCK_SIZE>
{
    fn fs_type(&self) -> &'static str {
        VFS_FSTYPE
    }

    fn stat(&self, rel_path: &str) -> Result<VfsStat, Errno> {
        let st = Tmpfs::stat(self, normalize_path(rel_path)).map_err(TmpfsError::into_errno)?;
        Ok(VfsStat {
            ino: st.ino,
            kind: map_node_kind(st.kind),
            mode: map_mode(st.kind, st.mode),
            nlink: st.nlink,
            uid: st.uid,
            gid: st.gid,
            size: st.size,
            rdev: DevId(0),
        })
    }

    fn read(&self, rel_path: &str, offset: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        let off = usize::try_from(offset).map_err(|_| Errno::Eoverflow)?;
        Tmpfs::read(self, normalize_path(rel_path), off, dst).map_err(TmpfsError::into_errno)
    }

    fn write(&mut self, rel_path: &str, offset: u64, src: &[u8]) -> Result<usize, Errno> {
        let off = usize::try_from(offset).map_err(|_| Errno::Eoverflow)?;
        Tmpfs::write(self, normalize_path(rel_path), off, src).map_err(TmpfsError::into_errno)
    }

    fn readdir(
        &self,
        rel_path: &str,
        sink: &mut dyn FnMut(&str, VfsNodeKind, u64) -> bool,
    ) -> Result<(), Errno> {
        let dir_id = self
            .resolve_path(normalize_path(rel_path), true)
            .map_err(TmpfsError::into_errno)?;
        self.ensure_dir(dir_id).map_err(TmpfsError::into_errno)?;
        for (_, entry) in self.entries.iter() {
            if entry.parent != dir_id {
                continue;
            }
            let Ok(name) = entry.name.as_str() else {
                continue;
            };
            let Some(target) = self.inodes.get(entry.target) else {
                continue;
            };
            if !sink(name, map_node_kind(target.kind), target.ino) {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use ferrux_traits::{FileSystem, VfsNodeKind};

    #[test]
    fn vfs_stat_and_lstat_map_file_kinds_and_modes() -> Result<(), Errno> {
        let mut fs: Tmpfs<16, 32, 16, 64> = Tmpfs::new().map_err(TmpfsError::into_errno)?;
        fs.mkdir("/run", 0o755).map_err(TmpfsError::into_errno)?;
        fs.create("/run/pid", 0o640)
            .map_err(TmpfsError::into_errno)?;
        let written = fs.vfs_write("/run/pid", 0, b"1234\n")?;
        assert_eq!(written, 5);
        fs.symlink("/run/pid", "/run/current")
            .map_err(TmpfsError::into_errno)?;

        let dir_st = fs.vfs_stat("/run")?;
        assert_eq!(dir_st.mode, S_IFDIR | 0o755);
        assert_eq!(dir_st.rdev, 0);
        assert_eq!(dir_st.blksize, 64);

        let file_st = fs.vfs_stat("/run/pid")?;
        assert_eq!(file_st.mode, S_IFREG | 0o640);
        assert_eq!(file_st.size, 5);
        assert_eq!(file_st.blocks, 1);

        let link_st = fs.vfs_lstat("/run/current")?;
        assert_eq!(link_st.mode, S_IFLNK | 0o777);

        let followed_st = fs.vfs_stat("/run/current")?;
        assert_eq!(followed_st.ino, file_st.ino);
        assert_eq!(followed_st.mode, S_IFREG | 0o640);
        Ok(())
    }

    #[test]
    fn vfs_read_caps_at_256_and_matches_offset_semantics() -> Result<(), Errno> {
        let mut fs: Tmpfs<8, 16, 8, 64> = Tmpfs::new().map_err(TmpfsError::into_errno)?;
        fs.create("/blob", 0o644).map_err(TmpfsError::into_errno)?;
        let payload = [0x5Au8; 300];
        assert_eq!(fs.vfs_write("/blob", 0, &payload)?, 300);

        let (buf1, n1) = fs.vfs_read("/blob", 0, 512)?;
        assert_eq!(n1, 256);
        assert_eq!(buf1.get(..256), Some([0x5Au8; 256].as_slice()));

        let (buf2, n2) = fs.vfs_read("/blob", 256, 256)?;
        assert_eq!(n2, 44);
        assert_eq!(buf2.get(..44), Some([0x5Au8; 44].as_slice()));

        assert_eq!(fs.vfs_read("/blob", 300, 16)?.1, 0);
        Ok(())
    }

    #[test]
    fn export_inode_to_vfs_copies_dir_and_regular_file() -> Result<(), Errno> {
        let mut fs: Tmpfs<8, 16, 16, 64> = Tmpfs::new().map_err(TmpfsError::into_errno)?;
        fs.mkdir("/etc", 0o755).map_err(TmpfsError::into_errno)?;
        fs.create("/etc/note", 0o644)
            .map_err(TmpfsError::into_errno)?;
        fs.vfs_write("/etc/note", 0, b"tmpfs-adapter")?;

        let mut vfs = VfsState::new();
        let _ = fs.export_inode_to_vfs(&mut vfs, "/etc", b"/tmp/etc")?;
        let _ = fs.export_inode_to_vfs(&mut vfs, "/etc/note", b"/tmp/note")?;
        let table = vfs.create_fd_table()?;
        let fd = vfs.sys_openat(
            table,
            b"/tmp/note",
            ferrux_abi::OpenFlags {
                readable: true,
                writable: false,
                create: false,
                truncate: false,
                append: false,
            },
        )?;
        let (buf, n) = vfs.sys_read(table, fd, 64)?;
        assert_eq!(n, 13);
        assert_eq!(buf.get(..13), Some(b"tmpfs-adapter".as_slice()));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn tmpfs_error_into_errno_maps_all_variants() {
        assert_eq!(TmpfsError::Enoent.into_errno(), Errno::Enoent);
        assert_eq!(TmpfsError::Enospc.into_errno(), Errno::Enospc);
        assert_eq!(TmpfsError::Enametoolong.into_errno(), Errno::Enametoolong);
        assert_eq!(TmpfsError::Enotempty.into_errno(), Errno::Enotempty);
        assert_eq!(TmpfsError::Eloop.into_errno(), Errno::Eloop);
    }

    #[test]
    fn tmpfs_implements_filesystem_trait() -> Result<(), Errno> {
        let mut fs: Tmpfs<8, 16, 8, 64> = Tmpfs::new().map_err(TmpfsError::into_errno)?;
        fs.mkdir("/dir", 0o755).map_err(TmpfsError::into_errno)?;
        fs.create("/dir/hello", 0o644)
            .map_err(TmpfsError::into_errno)?;

        let iface: &mut dyn FileSystem = &mut fs;
        assert_eq!(iface.fs_type(), "tmpfs");
        assert_eq!(iface.write("/dir/hello", 0, b"world")?, 5);

        let st = iface.stat("/dir/hello")?;
        assert_eq!(st.kind, VfsNodeKind::RegularFile);
        assert_eq!(st.size, 5);

        let mut buf = [0u8; 16];
        let n = iface.read("/dir/hello", 0, &mut buf)?;
        assert_eq!(buf.get(..n), Some(b"world".as_slice()));

        let mut count = 0usize;
        iface.readdir("/dir", &mut |name, kind, _| {
            assert_eq!(name, "hello");
            assert_eq!(kind, VfsNodeKind::RegularFile);
            count = count.saturating_add(1);
            true
        })?;
        assert_eq!(count, 1);
        Ok(())
    }
}
