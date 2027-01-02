// SPDX-License-Identifier: GPL-2.0-only
//! Adapter layer mapping validated CPIO `newc` initramfs entries onto `ferrux-vfs` types.
//!
//! Provides `#![no_std]`, zero-allocation conversion to `FileStat`, path lookup accepting
//! either absolute (`/bin/init`) or archive-relative (`bin/init`) paths, and deterministic
//! population into `VfsState`.

use ferrux_traits::{FileSystem, VfsNodeKind, VfsStat};
use ferrux_types::{DevId, Errno, Gid, Uid};
use ferrux_vfs::{FileStat, InodeKind, MAX_FILE_BYTES, MAX_PATH_LEN, VfsState};

use super::{CpioArchive, CpioEntry, EntryKind, InitramfsError, S_IFDIR, validate_path};

/// Summary counts returned by [`CpioArchive::populate_vfs`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct PopulateReport {
    pub dirs_created: usize,
    pub files_loaded: usize,
    pub skipped_existing: usize,
    pub skipped_special: usize,
}

impl PopulateReport {
    /// Total number of directories created and regular files loaded into `VfsState`.
    #[must_use]
    pub const fn total_loaded(&self) -> usize {
        self.dirs_created.saturating_add(self.files_loaded)
    }
}

/// Encodes Linux major/minor device numbers deterministically.
#[inline]
const fn makedev(major: u32, minor: u32) -> u64 {
    ((major as u64) << 8) | (minor as u64)
}

impl<'a> CpioEntry<'a> {
    /// Converts this entry's metadata into a deterministic `ferrux_vfs::FileStat`.
    #[must_use]
    pub const fn to_file_stat(&self) -> FileStat {
        let size = self.header.filesize as u64;
        let rdev = match self.kind {
            EntryKind::CharDevice | EntryKind::BlockDevice => {
                makedev(self.header.rdevmajor, self.header.rdevminor)
            }
            _ => 0,
        };
        FileStat {
            ino: self.header.ino as u64,
            mode: self.header.mode,
            nlink: self.header.nlink,
            size,
            rdev,
            blksize: MAX_FILE_BYTES as u64,
            blocks: size.div_ceil(512),
        }
    }
}

/// Normalizes an archive lookup path by stripping a single leading `/` if present and
/// validating against empty, interior-NUL, and `..` traversal components.
fn normalize_lookup_path(path: &str) -> Result<&str, InitramfsError> {
    let stripped = path.strip_prefix('/').unwrap_or(path);
    validate_path(stripped)
}

/// Formats an archive-relative entry name as an absolute POSIX path inside `out`.
fn write_abs_path<'b>(rel: &str, out: &'b mut [u8; MAX_PATH_LEN]) -> Result<&'b [u8], Errno> {
    let rel_bytes = rel.as_bytes();
    let total_len = rel_bytes.len().checked_add(1).ok_or(Errno::Einval)?;
    if total_len > MAX_PATH_LEN {
        return Err(Errno::Einval);
    }
    if let Some(first) = out.get_mut(0) {
        *first = b'/';
    }
    if let Some(dst) = out.get_mut(1..total_len) {
        dst.copy_from_slice(rel_bytes);
    }
    out.get(..total_len).ok_or(Errno::Einval)
}

impl<'a> CpioArchive<'a> {
    /// Looks up a validated entry by either relative (`etc/motd`) or absolute (`/etc/motd`) path.
    ///
    /// Returns `None` if the path is invalid or no matching entry exists.
    #[must_use]
    pub fn resolve_entry(&self, path: &str) -> Option<CpioEntry<'a>> {
        let trimmed = if path == "/" || path == "." {
            return None;
        } else {
            normalize_lookup_path(path).ok()?
        };
        self.find(trimmed)
    }

    /// Resolves `path` and returns its metadata as a `ferrux_vfs::FileStat`.
    pub fn lookup_stat(&self, path: &str) -> Result<FileStat, Errno> {
        let rel = normalize_lookup_path(path).map_err(InitramfsError::to_errno)?;
        let entry = self.find(rel).ok_or(Errno::Enoent)?;
        Ok(entry.to_file_stat())
    }

    /// Reads bytes from the regular file at `path` starting at `offset` into `dst`.
    pub fn read_path(&self, path: &str, offset: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        let rel = normalize_lookup_path(path).map_err(InitramfsError::to_errno)?;
        let entry = self.find(rel).ok_or(Errno::Enoent)?;
        if entry.is_dir() {
            return Err(Errno::Eisdir);
        }
        if !entry.is_file() {
            return Err(Errno::Einval);
        }
        let data_len = u64::try_from(entry.data.len()).map_err(|_| Errno::Eoverflow)?;
        if offset >= data_len || dst.is_empty() {
            return Ok(0);
        }
        let start = usize::try_from(offset).map_err(|_| Errno::Eoverflow)?;
        let avail = entry.data.len().saturating_sub(start).min(dst.len());
        let end = start.checked_add(avail).ok_or(Errno::Eoverflow)?;
        let src = entry.data.get(start..end).ok_or(Errno::Eio)?;
        let out = dst.get_mut(..avail).ok_or(Errno::Eio)?;
        out.copy_from_slice(src);
        Ok(avail)
    }

    /// Populates directories and regular files from this validated archive into `vfs`.
    ///
    /// Existing paths (such as pre-mounted `/` or `/etc/hostname` from `VfsState::new()`) are
    /// counted in `PopulateReport::skipped_existing` rather than failing. Non-regular/non-dir
    /// POSIX node types are counted in `PopulateReport::skipped_special` until `ferrux-vfs`
    /// grows matching `InodeKind` variants.
    pub fn populate_vfs(&self, vfs: &mut VfsState) -> Result<PopulateReport, Errno> {
        let mut report = PopulateReport::default();
        let mut path_buf = [0u8; MAX_PATH_LEN];

        for entry in self.entries() {
            if entry.name == "." {
                report.skipped_existing = report.skipped_existing.saturating_add(1);
                continue;
            }
            let abs_path = write_abs_path(entry.name, &mut path_buf)?;
            match entry.kind {
                EntryKind::Directory => match vfs.create_inode(abs_path, InodeKind::Directory) {
                    Ok(_) => report.dirs_created = report.dirs_created.saturating_add(1),
                    Err(Errno::Eexist) => {
                        report.skipped_existing = report.skipped_existing.saturating_add(1);
                    }
                    Err(err) => return Err(err),
                },
                EntryKind::File => match vfs.create_static_file(abs_path, entry.data) {
                    Ok(_) => report.files_loaded = report.files_loaded.saturating_add(1),
                    Err(Errno::Eexist) => {
                        report.skipped_existing = report.skipped_existing.saturating_add(1);
                    }
                    Err(err) => return Err(err),
                },
                EntryKind::Symlink
                | EntryKind::CharDevice
                | EntryKind::BlockDevice
                | EntryKind::Fifo
                | EntryKind::Socket => {
                    report.skipped_special = report.skipped_special.saturating_add(1);
                }
            }
        }

        Ok(report)
    }
}

const fn map_entry_kind(kind: EntryKind) -> VfsNodeKind {
    match kind {
        EntryKind::File => VfsNodeKind::RegularFile,
        EntryKind::Directory => VfsNodeKind::Directory,
        EntryKind::Symlink => VfsNodeKind::Symlink,
        EntryKind::CharDevice => VfsNodeKind::CharDevice,
        EntryKind::BlockDevice => VfsNodeKind::BlockDevice,
        EntryKind::Fifo => VfsNodeKind::Fifo,
        EntryKind::Socket => VfsNodeKind::Socket,
    }
}

impl FileSystem for CpioArchive<'_> {
    fn fs_type(&self) -> &'static str {
        "initramfs"
    }

    fn stat(&self, rel_path: &str) -> Result<VfsStat, Errno> {
        if rel_path.is_empty() || rel_path == "/" || rel_path == "." {
            if let Some(root) = self.find(".") {
                let rdev = match root.kind {
                    EntryKind::CharDevice | EntryKind::BlockDevice => {
                        DevId::makedev(root.header.rdevmajor, root.header.rdevminor)
                    }
                    _ => DevId(0),
                };
                return Ok(VfsStat {
                    ino: u64::from(root.header.ino),
                    kind: map_entry_kind(root.kind),
                    mode: root.header.mode,
                    nlink: root.header.nlink,
                    uid: root.header.uid,
                    gid: root.header.gid,
                    size: u64::from(root.header.filesize),
                    rdev,
                });
            }
            return Ok(VfsStat {
                ino: 1,
                kind: VfsNodeKind::Directory,
                mode: S_IFDIR | 0o755,
                nlink: 2,
                uid: Uid(0),
                gid: Gid(0),
                size: 0,
                rdev: DevId(0),
            });
        }
        let rel = normalize_lookup_path(rel_path).map_err(InitramfsError::to_errno)?;
        let entry = self.find(rel).ok_or(Errno::Enoent)?;
        let rdev = match entry.kind {
            EntryKind::CharDevice | EntryKind::BlockDevice => {
                DevId::makedev(entry.header.rdevmajor, entry.header.rdevminor)
            }
            _ => DevId(0),
        };
        Ok(VfsStat {
            ino: u64::from(entry.header.ino),
            kind: map_entry_kind(entry.kind),
            mode: entry.header.mode,
            nlink: entry.header.nlink,
            uid: entry.header.uid,
            gid: entry.header.gid,
            size: u64::from(entry.header.filesize),
            rdev,
        })
    }

    fn read(&self, rel_path: &str, offset: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        if rel_path.is_empty() || rel_path == "/" || rel_path == "." {
            return Err(Errno::Eisdir);
        }
        self.read_path(rel_path, offset, dst)
    }

    fn readdir(
        &self,
        rel_path: &str,
        sink: &mut dyn FnMut(&str, VfsNodeKind, u64) -> bool,
    ) -> Result<(), Errno> {
        let dir_prefix = if rel_path.is_empty() || rel_path == "/" || rel_path == "." {
            ""
        } else {
            let trimmed = rel_path.trim_end_matches('/');
            if trimmed.is_empty() || trimmed == "." {
                ""
            } else {
                let rel = normalize_lookup_path(trimmed).map_err(InitramfsError::to_errno)?;
                if let Some(entry) = self.find(rel)
                    && !entry.is_dir()
                {
                    return Err(Errno::Enotdir);
                }
                rel
            }
        };

        let mut found_dir = dir_prefix.is_empty() || self.find(dir_prefix).is_some();
        for entry in self.entries() {
            let child = if dir_prefix.is_empty() {
                if entry.name == "." {
                    continue;
                }
                entry.name
            } else {
                let Some(rest) = entry.name.strip_prefix(dir_prefix) else {
                    continue;
                };
                let Some(rest) = rest.strip_prefix('/') else {
                    continue;
                };
                if rest.is_empty() {
                    continue;
                }
                found_dir = true;
                rest
            };
            if child.contains('/') {
                continue;
            }
            if !sink(
                child,
                map_entry_kind(entry.kind),
                u64::from(entry.header.ino),
            ) {
                break;
            }
        }
        if !found_dir {
            return Err(Errno::Enoent);
        }
        Ok(())
    }
}
