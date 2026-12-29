#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::{EffectBatch, HardwareEffect, OpenFlags, Whence};
use ferrux_types::{Arena, DeterministicHasher, Errno, Fd, GenId};

pub const MAX_INODES: usize = 32;
pub const MAX_OPEN_FILES: usize = 64;
pub const MAX_FD_TABLES: usize = 16;
pub const MAX_FDS_PER_PROC: usize = 16;
pub const MAX_FILE_BYTES: usize = 512;
pub const MAX_PATH_LEN: usize = 64;

/// Algebraic Data Type replacing function-pointer tables (`struct file_operations`).
/// Inline fixed-size storage avoids heap `Box` allocation in `#![no_std]`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum InodeKind {
    Directory,
    Regular {
        data: [u8; MAX_FILE_BYTES],
        len: usize,
    },
    DevNull,
    DevZero,
    DevConsole,
}

#[derive(Debug, Clone)]
pub struct Inode {
    pub path: [u8; MAX_PATH_LEN],
    pub path_len: usize,
    pub kind: InodeKind,
}

impl Inode {
    #[must_use]
    pub fn path_bytes(&self) -> &[u8] {
        self.path.get(..self.path_len).unwrap_or(&[])
    }
}

#[derive(Debug, Clone)]
pub struct OpenFile {
    pub inode: GenId<Inode>,
    pub flags: OpenFlags,
    pub offset: usize,
    pub ref_count: u32,
}

#[derive(Debug)]
pub struct FdTable {
    pub slots: [Option<GenId<OpenFile>>; MAX_FDS_PER_PROC],
}

/// Deterministic Virtual Filesystem (`fs/`) with pre-mounted RamFS and character devices.
#[derive(Debug)]
pub struct VfsState {
    inodes: Arena<Inode, MAX_INODES>,
    open_files: Arena<OpenFile, MAX_OPEN_FILES>,
    fd_tables: Arena<FdTable, MAX_FD_TABLES>,
    console_id: Option<GenId<Inode>>,
}

impl Default for VfsState {
    fn default() -> Self {
        Self::new()
    }
}

impl VfsState {
    #[must_use]
    pub fn new() -> Self {
        let mut vfs = Self {
            inodes: Arena::new(),
            open_files: Arena::new(),
            fd_tables: Arena::new(),
            console_id: None,
        };
        let _ = vfs.create_inode(b"/", InodeKind::Directory);
        let _ = vfs.create_inode(b"/dev/null", InodeKind::DevNull);
        let _ = vfs.create_inode(b"/dev/zero", InodeKind::DevZero);
        vfs.console_id = vfs
            .create_inode(b"/dev/console", InodeKind::DevConsole)
            .ok();
        let _ = vfs.create_static_file(
            b"/etc/hostname",
            b"ferrux
",
        );
        let _ = vfs.create_static_file(
            b"/proc/version",
            b"Linux version 6.12.0-ferrux-0.1 (safe-rust deterministic)
",
        );
        vfs
    }

    pub fn create_inode(&mut self, path: &[u8], kind: InodeKind) -> Result<GenId<Inode>, Errno> {
        if path.is_empty() || path.len() > MAX_PATH_LEN {
            return Err(Errno::Einval);
        }
        if self.find_inode(path).is_some() {
            return Err(Errno::Eexist);
        }
        let mut buf = [0u8; MAX_PATH_LEN];
        for (dst, &b) in buf.iter_mut().zip(path.iter()) {
            *dst = b;
        }
        self.inodes.insert(Inode {
            path: buf,
            path_len: path.len(),
            kind,
        })
    }

    pub fn create_static_file(
        &mut self,
        path: &[u8],
        content: &[u8],
    ) -> Result<GenId<Inode>, Errno> {
        if content.len() > MAX_FILE_BYTES {
            return Err(Errno::Enospc);
        }
        let mut data = [0u8; MAX_FILE_BYTES];
        for (dst, &b) in data.iter_mut().zip(content.iter()) {
            *dst = b;
        }
        self.create_inode(
            path,
            InodeKind::Regular {
                data,
                len: content.len(),
            },
        )
    }

    /// Allocates a new process FD table pre-populated with POSIX `stdin` (0), `stdout` (1), `stderr` (2)
    /// bound to `/dev/console`.
    pub fn create_fd_table(&mut self) -> Result<GenId<FdTable>, Errno> {
        let mut slots: [Option<GenId<OpenFile>>; MAX_FDS_PER_PROC] = [None; MAX_FDS_PER_PROC];
        if let Some(console) = self.console_id {
            let stdin_file = self.open_files.insert(OpenFile {
                inode: console,
                flags: OpenFlags {
                    readable: true,
                    writable: false,
                    create: false,
                    truncate: false,
                    append: false,
                },
                offset: 0,
                ref_count: 1,
            })?;
            let stdout_file = self.open_files.insert(OpenFile {
                inode: console,
                flags: OpenFlags {
                    readable: false,
                    writable: true,
                    create: false,
                    truncate: false,
                    append: false,
                },
                offset: 0,
                ref_count: 2,
            })?;
            if let Some(s0) = slots.get_mut(0) {
                *s0 = Some(stdin_file);
            }
            if let Some(s1) = slots.get_mut(1) {
                *s1 = Some(stdout_file);
            }
            if let Some(s2) = slots.get_mut(2) {
                *s2 = Some(stdout_file);
            }
        }
        self.fd_tables.insert(FdTable { slots })
    }

    pub fn destroy_fd_table(&mut self, table_id: GenId<FdTable>) -> Result<(), Errno> {
        let table = self.fd_tables.remove(table_id).ok_or(Errno::Ebadf)?;
        for file_id in table.slots.into_iter().flatten() {
            self.decrement_open_file(file_id);
        }
        Ok(())
    }

    #[must_use]
    pub fn find_inode(&self, path: &[u8]) -> Option<GenId<Inode>> {
        self.inodes
            .iter()
            .find(|(_, node)| node.path_bytes() == path)
            .map(|(id, _)| id)
    }

    /// POSIX lowest-available file descriptor allocation (`sys_openat`).
    pub fn sys_openat(
        &mut self,
        table_id: GenId<FdTable>,
        path: &[u8],
        flags: OpenFlags,
    ) -> Result<Fd, Errno> {
        let has_free_slot = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .iter()
            .any(Option::is_none);
        if !has_free_slot {
            return Err(Errno::Emfile);
        }
        if self.open_files.len() >= self.open_files.capacity() {
            return Err(Errno::Enomem);
        }

        let inode_id = match self.find_inode(path) {
            Some(id) => id,
            None if flags.create => self.create_static_file(path, &[])?,
            None => return Err(Errno::Enoent),
        };

        {
            let inode = self.inodes.get_mut(inode_id).ok_or(Errno::Enoent)?;
            if matches!(inode.kind, InodeKind::Directory) && flags.writable {
                return Err(Errno::Eisdir);
            }
            if flags.truncate
                && flags.writable
                && let InodeKind::Regular { data, len } = &mut inode.kind
            {
                data.fill(0);
                *len = 0;
            }
        }

        let open_id = self.open_files.insert(OpenFile {
            inode: inode_id,
            flags,
            offset: 0,
            ref_count: 1,
        })?;

        let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
        for (idx, slot) in table.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(open_id);
                let fd_u32 = u32::try_from(idx).map_err(|_| Errno::Emfile)?;
                return Ok(Fd(fd_u32));
            }
        }
        let _ = self.open_files.remove(open_id);
        Err(Errno::Emfile)
    }

    pub fn sys_close(&mut self, table_id: GenId<FdTable>, fd: Fd) -> Result<(), Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = {
            let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
            let slot = table.slots.get_mut(idx).ok_or(Errno::Ebadf)?;
            slot.take().ok_or(Errno::Ebadf)?
        };
        self.decrement_open_file(file_id);
        Ok(())
    }

    pub fn sys_read(
        &mut self,
        table_id: GenId<FdTable>,
        fd: Fd,
        max_len: usize,
    ) -> Result<([u8; 256], usize), Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;

        let (inode_id, offset, readable) = {
            let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
            (of.inode, of.offset, of.flags.readable)
        };
        if !readable {
            return Err(Errno::Ebadf);
        }

        let capped = max_len.min(256);
        let mut out = [0u8; 256];
        let inode = self.inodes.get(inode_id).ok_or(Errno::Eio)?;
        let read_count = match &inode.kind {
            InodeKind::Directory => return Err(Errno::Eisdir),
            InodeKind::DevNull | InodeKind::DevConsole => 0,
            InodeKind::DevZero => capped,
            InodeKind::Regular { data, len } => {
                if offset >= *len {
                    0
                } else {
                    let avail = len.saturating_sub(offset).min(capped);
                    let end = offset.saturating_add(avail);
                    if let (Some(src), Some(dst)) = (data.get(offset..end), out.get_mut(..avail)) {
                        dst.copy_from_slice(src);
                        avail
                    } else {
                        0
                    }
                }
            }
        };

        if let Some(of) = self.open_files.get_mut(file_id) {
            of.offset = of.offset.saturating_add(read_count);
        }
        Ok((out, read_count))
    }

    pub fn sys_write(
        &mut self,
        table_id: GenId<FdTable>,
        fd: Fd,
        src: &[u8],
        effects: &mut EffectBatch,
    ) -> Result<usize, Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;

        let (inode_id, offset, writable, append) = {
            let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
            (of.inode, of.offset, of.flags.writable, of.flags.append)
        };
        if !writable {
            return Err(Errno::Ebadf);
        }

        let inode = self.inodes.get_mut(inode_id).ok_or(Errno::Eio)?;
        let mut new_offset = offset;
        let written = match &mut inode.kind {
            InodeKind::Directory => return Err(Errno::Eisdir),
            InodeKind::DevNull | InodeKind::DevZero => src.len(),
            InodeKind::DevConsole => {
                let take_len = src.len().min(128);
                let mut console_buf = [0u8; 128];
                for (dst, &b) in console_buf.iter_mut().zip(src.iter().take(take_len)) {
                    *dst = b;
                }
                effects
                    .push(HardwareEffect::ConsoleWrite {
                        bytes: console_buf,
                        len: take_len,
                    })
                    .map_err(|_| Errno::Eio)?;
                take_len
            }
            InodeKind::Regular { data, len } => {
                if src.is_empty() {
                    return Ok(0);
                }
                let write_pos = if append { *len } else { offset };
                if write_pos >= MAX_FILE_BYTES {
                    return Err(Errno::Enospc);
                }
                let space_left = MAX_FILE_BYTES.saturating_sub(write_pos);
                let count = src.len().min(space_left);
                let end = write_pos.saturating_add(count);
                if let (Some(dst), Some(in_slice)) =
                    (data.get_mut(write_pos..end), src.get(..count))
                {
                    dst.copy_from_slice(in_slice);
                    if end > *len {
                        *len = end;
                    }
                    new_offset = end;
                    count
                } else {
                    return Err(Errno::Enospc);
                }
            }
        };

        if let Some(of) = self.open_files.get_mut(file_id) {
            of.offset = new_offset;
        }
        Ok(written)
    }

    pub fn sys_lseek(
        &mut self,
        table_id: GenId<FdTable>,
        fd: Fd,
        delta: i64,
        whence: Whence,
    ) -> Result<u64, Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;

        let (inode_id, current_offset) = {
            let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
            (of.inode, of.offset)
        };
        let inode = self.inodes.get(inode_id).ok_or(Errno::Eio)?;
        let file_len = match &inode.kind {
            InodeKind::Regular { len, .. } => *len,
            InodeKind::DevConsole => return Err(Errno::Espipe),
            InodeKind::Directory | InodeKind::DevNull | InodeKind::DevZero => 0,
        };

        let base_i64: i64 = match whence {
            Whence::SeekSet => 0,
            Whence::SeekCur => i64::try_from(current_offset).map_err(|_| Errno::Eoverflow)?,
            Whence::SeekEnd => i64::try_from(file_len).map_err(|_| Errno::Eoverflow)?,
        };
        let target_i64 = base_i64.checked_add(delta).ok_or(Errno::Eoverflow)?;
        if target_i64 < 0 {
            return Err(Errno::Einval);
        }
        let target_usize = usize::try_from(target_i64).map_err(|_| Errno::Eoverflow)?;
        let target_u64 = u64::try_from(target_i64).map_err(|_| Errno::Eoverflow)?;
        if let Some(of) = self.open_files.get_mut(file_id) {
            of.offset = target_usize;
        }
        Ok(target_u64)
    }

    fn decrement_open_file(&mut self, file_id: GenId<OpenFile>) {
        let should_remove = if let Some(of) = self.open_files.get_mut(file_id) {
            of.ref_count = of.ref_count.saturating_sub(1);
            of.ref_count == 0
        } else {
            false
        };
        if should_remove {
            let _ = self.open_files.remove(file_id);
        }
    }

    /// Formal invariant check: verifies every open FD references a valid `OpenFile` and live `Inode`.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (_tid, table) in self.fd_tables.iter() {
            for file_id in table.slots.iter().flatten() {
                let of = self.open_files.get(*file_id).ok_or(Errno::Ebadf)?;
                if of.ref_count == 0 {
                    return Err(Errno::Einval);
                }
                if self.inodes.get(of.inode).is_none() {
                    return Err(Errno::Eio);
                }
            }
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::try_from(self.inodes.len()).unwrap_or(0));
        for (id, inode) in self.inodes.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            hasher.write_bytes(inode.path_bytes());
            let kind_tag = match &inode.kind {
                InodeKind::Directory => 1u32,
                InodeKind::Regular { .. } => 2u32,
                InodeKind::DevNull => 3u32,
                InodeKind::DevZero => 4u32,
                InodeKind::DevConsole => 5u32,
            };
            hasher.write_u32(kind_tag);
            if let InodeKind::Regular { data, len } = &inode.kind {
                hasher.write_u32(u32::try_from(*len).unwrap_or(0));
                if let Some(slice) = data.get(..*len) {
                    hasher.write_bytes(slice);
                }
            }
        }
        hasher.write_u32(u32::try_from(self.open_files.len()).unwrap_or(0));
        for (id, of) in self.open_files.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            hasher.write_u32(of.inode.index());
            hasher.write_u32(of.inode.generation());
            hasher.write_bytes(&[
                u8::from(of.flags.readable),
                u8::from(of.flags.writable),
                u8::from(of.flags.create),
                u8::from(of.flags.truncate),
                u8::from(of.flags.append),
            ]);
            hasher.write_u64(u64::try_from(of.offset).unwrap_or(0));
            hasher.write_u32(of.ref_count);
        }
        hasher.write_u32(u32::try_from(self.fd_tables.len()).unwrap_or(0));
        for (id, table) in self.fd_tables.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            for (slot_idx, slot) in table.slots.iter().enumerate() {
                if let Some(file_id) = slot {
                    hasher.write_u32(u32::try_from(slot_idx).unwrap_or(0));
                    hasher.write_u32(file_id.index());
                    hasher.write_u32(file_id.generation());
                } else {
                    hasher.write_u32(u32::MAX);
                }
            }
        }
    }
}
