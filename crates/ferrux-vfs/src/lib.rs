#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::{EffectBatch, HardwareEffect, OpenFlags, Whence};
use ferrux_ipc::Pipe;
use ferrux_types::{Arena, DeterministicHasher, Errno, Fd, GenId};

pub const MAX_INODES: usize = 32;
pub const MAX_OPEN_FILES: usize = 64;
pub const MAX_FD_TABLES: usize = 16;
pub const MAX_FDS_PER_PROC: usize = 16;
pub const MAX_FILE_BYTES: usize = 512;
pub const MAX_PATH_LEN: usize = 64;

/// POSIX file type bits for `FileStat::mode`.
pub const S_IFIFO: u32 = 0o010_000;
pub const S_IFCHR: u32 = 0o020_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFREG: u32 = 0o100_000;

/// Supported `dup3(2)` flag bit (`include/uapi/asm-generic/fcntl.h`).
pub const O_CLOEXEC: u32 = 0o2_000_000;

/// Supported `fcntl(2)` command codes (`include/uapi/asm-generic/fcntl.h`).
pub const F_DUPFD: u32 = 0;
pub const F_GETFL: u32 = 3;
pub const F_SETFL: u32 = 4;

/// Encodes Linux major/minor character device numbers deterministically.
#[inline]
const fn makedev(major: u64, minor: u64) -> u64 {
    (major << 8) | minor
}

/// Encodes the POSIX status flags exposed by `fcntl(F_GETFL)`.
#[inline]
const fn encode_status_flags(flags: OpenFlags) -> u32 {
    let mut raw = if flags.readable && flags.writable {
        OpenFlags::O_RDWR
    } else if flags.writable {
        OpenFlags::O_WRONLY
    } else {
        OpenFlags::O_RDONLY
    };
    if flags.append {
        raw |= OpenFlags::O_APPEND;
    }
    raw
}

/// Deterministic metadata snapshot returned by `sys_fstat`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FileStat {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub size: u64,
    pub rdev: u64,
    pub blksize: u64,
    pub blocks: u64,
}

/// Validated `fcntl(2)` command subset supported by `ferrux-vfs`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FcntlCmd {
    DupFd(Fd),
    GetFl,
    SetFl(u32),
}

impl FcntlCmd {
    /// Decodes a raw `(cmd, arg)` pair into a validated `FcntlCmd`.
    pub const fn decode(cmd: u32, arg: u32) -> Result<Self, Errno> {
        match cmd {
            F_DUPFD => Ok(Self::DupFd(Fd(arg))),
            F_GETFL => Ok(Self::GetFl),
            F_SETFL => Ok(Self::SetFl(arg)),
            _ => Err(Errno::Einval),
        }
    }
}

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
    Pipe {
        pipe_id: GenId<Pipe>,
    },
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
        let _ = vfs.create_static_file(b"/etc/hostname", b"ferrux\n");
        let _ = vfs.create_static_file(
            b"/proc/version",
            b"Linux version 7.4.0-ferrux (safe-rust deterministic)\n",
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
        if path.is_empty() {
            return None;
        }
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
            let inode = self.inodes.get(inode_id).ok_or(Errno::Enoent)?;
            if matches!(inode.kind, InodeKind::Directory) && flags.writable {
                return Err(Errno::Eisdir);
            }
        }

        let open_id = self.open_files.insert(OpenFile {
            inode: inode_id,
            flags,
            offset: 0,
            ref_count: 1,
        })?;

        let mut assigned_fd = None;
        if let Some(table) = self.fd_tables.get_mut(table_id) {
            for (idx, slot) in table.slots.iter_mut().enumerate() {
                if slot.is_none() {
                    if let Ok(fd_u32) = u32::try_from(idx) {
                        *slot = Some(open_id);
                        assigned_fd = Some(Fd(fd_u32));
                    }
                    break;
                }
            }
        }

        let Some(fd) = assigned_fd else {
            let _ = self.open_files.remove(open_id);
            return Err(Errno::Emfile);
        };

        // Defer O_TRUNC mutation until after capacity checks and FD slot assignment succeed.
        if flags.truncate
            && flags.writable
            && let Some(inode) = self.inodes.get_mut(inode_id)
            && let InodeKind::Regular { data, len } = &mut inode.kind
        {
            data.fill(0);
            *len = 0;
        }

        Ok(fd)
    }

    /// Allocates an anonymous pipe inode referencing `pipe_id` and binds a read/write
    /// FD pair (`pipe(2)` semantics) into `table_id` using the two lowest available FD slots.
    pub fn insert_pipe_pair(
        &mut self,
        table_id: GenId<FdTable>,
        pipe_id: GenId<Pipe>,
    ) -> Result<(Fd, Fd), Errno> {
        let free_slots = {
            let table = self.fd_tables.get(table_id).ok_or(Errno::Ebadf)?;
            let mut found = [0usize; 2];
            let mut count = 0usize;
            for (idx, slot) in table.slots.iter().enumerate() {
                if slot.is_none() {
                    if let Some(dst) = found.get_mut(count) {
                        *dst = idx;
                    }
                    count = count.saturating_add(1);
                    if count == 2 {
                        break;
                    }
                }
            }
            if count < 2 {
                return Err(Errno::Emfile);
            }
            found
        };

        let needed_open = self.open_files.len().checked_add(2).ok_or(Errno::Enomem)?;
        if needed_open > self.open_files.capacity() {
            return Err(Errno::Enomem);
        }

        let inode_id = self.inodes.insert(Inode {
            path: [0u8; MAX_PATH_LEN],
            path_len: 0,
            kind: InodeKind::Pipe { pipe_id },
        })?;

        let read_flags = OpenFlags {
            readable: true,
            writable: false,
            create: false,
            truncate: false,
            append: false,
        };
        let write_flags = OpenFlags {
            readable: false,
            writable: true,
            create: false,
            truncate: false,
            append: false,
        };

        let read_open = match self.open_files.insert(OpenFile {
            inode: inode_id,
            flags: read_flags,
            offset: 0,
            ref_count: 1,
        }) {
            Ok(id) => id,
            Err(e) => {
                let _ = self.inodes.remove(inode_id);
                return Err(e);
            }
        };

        let write_open = match self.open_files.insert(OpenFile {
            inode: inode_id,
            flags: write_flags,
            offset: 0,
            ref_count: 1,
        }) {
            Ok(id) => id,
            Err(e) => {
                let _ = self.open_files.remove(read_open);
                let _ = self.inodes.remove(inode_id);
                return Err(e);
            }
        };

        let read_idx = *free_slots.first().unwrap_or(&0);
        let write_idx = *free_slots.get(1).unwrap_or(&0);
        let (Ok(read_fd_u32), Ok(write_fd_u32)) =
            (u32::try_from(read_idx), u32::try_from(write_idx))
        else {
            let _ = self.open_files.remove(write_open);
            let _ = self.open_files.remove(read_open);
            let _ = self.inodes.remove(inode_id);
            return Err(Errno::Emfile);
        };

        if let Some(table) = self.fd_tables.get_mut(table_id) {
            if let Some(s) = table.slots.get_mut(read_idx) {
                *s = Some(read_open);
            }
            if let Some(s) = table.slots.get_mut(write_idx) {
                *s = Some(write_open);
            }
        } else {
            let _ = self.open_files.remove(write_open);
            let _ = self.open_files.remove(read_open);
            let _ = self.inodes.remove(inode_id);
            return Err(Errno::Ebadf);
        }

        Ok((Fd(read_fd_u32), Fd(write_fd_u32)))
    }

    /// Returns `(pipe_id, readable, writable)` if `fd` refers to a pipe inode.
    pub fn pipe_id_for_fd(
        &self,
        table_id: GenId<FdTable>,
        fd: Fd,
    ) -> Result<Option<(GenId<Pipe>, bool, bool)>, Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;
        let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
        let inode = self.inodes.get(of.inode).ok_or(Errno::Eio)?;
        match inode.kind {
            InodeKind::Pipe { pipe_id } => {
                Ok(Some((pipe_id, of.flags.readable, of.flags.writable)))
            }
            _ => Ok(None),
        }
    }

    /// Closes `fd` in `table_id`. When closing the final reference to a pipe `OpenFile`,
    /// returns `Some((pipe_id, readable, writable))` so the kernel can close the corresponding
    /// end in `PipeArena`.
    pub fn close_fd(
        &mut self,
        table_id: GenId<FdTable>,
        fd: Fd,
    ) -> Result<Option<(GenId<Pipe>, bool, bool)>, Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = {
            let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
            let slot = table.slots.get_mut(idx).ok_or(Errno::Ebadf)?;
            slot.take().ok_or(Errno::Ebadf)?
        };
        Ok(self.decrement_open_file(file_id))
    }

    pub fn sys_close(&mut self, table_id: GenId<FdTable>, fd: Fd) -> Result<(), Errno> {
        let _ = self.close_fd(table_id, fd)?;
        Ok(())
    }

    /// Returns a deterministic `FileStat` metadata snapshot for `fd` (`fstat(2)`).
    pub fn sys_fstat(&self, table_id: GenId<FdTable>, fd: Fd) -> Result<FileStat, Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;

        let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
        let inode = self.inodes.get(of.inode).ok_or(Errno::Eio)?;
        let ino = (u64::from(of.inode.generation()) << 32) | u64::from(of.inode.index());
        let blksize = u64::try_from(MAX_FILE_BYTES).unwrap_or(512);

        let (mode, nlink, size, rdev) = match &inode.kind {
            InodeKind::Directory => (S_IFDIR | 0o755, 2, 0, 0),
            InodeKind::Regular { len, .. } => {
                (S_IFREG | 0o644, 1, u64::try_from(*len).unwrap_or(0), 0)
            }
            InodeKind::DevNull => (S_IFCHR | 0o666, 1, 0, makedev(1, 3)),
            InodeKind::DevZero => (S_IFCHR | 0o666, 1, 0, makedev(1, 5)),
            InodeKind::DevConsole => (S_IFCHR | 0o620, 1, 0, makedev(5, 1)),
            InodeKind::Pipe { .. } => (S_IFIFO | 0o600, 1, 0, 0),
        };
        let blocks = size.div_ceil(512);

        Ok(FileStat {
            ino,
            mode,
            nlink,
            size,
            rdev,
            blksize,
            blocks,
        })
    }

    /// Duplicates `oldfd` onto `newfd` (`dup3(2)`), rejecting `oldfd == newfd` with `EINVAL`
    /// and atomically closing any previous `OpenFile` in `newfd` before replacing it.
    pub fn sys_dup3(
        &mut self,
        table_id: GenId<FdTable>,
        oldfd: Fd,
        newfd: Fd,
        flags: u32,
    ) -> Result<Fd, Errno> {
        if (flags & !O_CLOEXEC) != 0 {
            return Err(Errno::Einval);
        }
        if oldfd == newfd {
            return Err(Errno::Einval);
        }
        let old_idx = usize::try_from(oldfd.0).map_err(|_| Errno::Ebadf)?;
        let new_idx = usize::try_from(newfd.0).map_err(|_| Errno::Ebadf)?;
        if new_idx >= MAX_FDS_PER_PROC {
            return Err(Errno::Ebadf);
        }

        let old_file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(old_idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;

        // Pre-validate ref_count increment so slot replacement cannot fail afterward.
        let new_ref_count = {
            let of = self.open_files.get(old_file_id).ok_or(Errno::Ebadf)?;
            of.ref_count.checked_add(1).ok_or(Errno::Eoverflow)?
        };

        let prev_file_id = {
            let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
            let slot = table.slots.get_mut(new_idx).ok_or(Errno::Ebadf)?;
            slot.replace(old_file_id)
        };

        if let Some(of) = self.open_files.get_mut(old_file_id) {
            of.ref_count = new_ref_count;
        }
        if let Some(prev) = prev_file_id {
            self.decrement_open_file(prev);
        }
        Ok(newfd)
    }

    /// Subset of POSIX `fcntl(2)` supporting `F_DUPFD`, `F_GETFL`, and `F_SETFL`.
    pub fn sys_fcntl(
        &mut self,
        table_id: GenId<FdTable>,
        fd: Fd,
        cmd: FcntlCmd,
    ) -> Result<u32, Errno> {
        let idx = usize::try_from(fd.0).map_err(|_| Errno::Ebadf)?;
        let file_id = self
            .fd_tables
            .get(table_id)
            .ok_or(Errno::Ebadf)?
            .slots
            .get(idx)
            .and_then(|s| *s)
            .ok_or(Errno::Ebadf)?;

        match cmd {
            FcntlCmd::GetFl => {
                let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
                Ok(encode_status_flags(of.flags))
            }
            FcntlCmd::SetFl(raw) => {
                let of = self.open_files.get_mut(file_id).ok_or(Errno::Ebadf)?;
                // Per POSIX fcntl(2), F_SETFL updates only status flags (O_APPEND here);
                // access mode and creation flags are ignored.
                of.flags.append = (raw & OpenFlags::O_APPEND) != 0;
                Ok(0)
            }
            FcntlCmd::DupFd(min_fd) => {
                let min_idx = usize::try_from(min_fd.0).map_err(|_| Errno::Einval)?;
                if min_idx >= MAX_FDS_PER_PROC {
                    return Err(Errno::Einval);
                }
                let new_ref_count = {
                    let of = self.open_files.get(file_id).ok_or(Errno::Ebadf)?;
                    of.ref_count.checked_add(1).ok_or(Errno::Eoverflow)?
                };
                let target_idx = {
                    let table = self.fd_tables.get(table_id).ok_or(Errno::Ebadf)?;
                    table
                        .slots
                        .iter()
                        .enumerate()
                        .skip(min_idx)
                        .find_map(|(slot_idx, slot)| slot.is_none().then_some(slot_idx))
                        .ok_or(Errno::Emfile)?
                };
                let new_fd_u32 = u32::try_from(target_idx).map_err(|_| Errno::Emfile)?;
                {
                    let table = self.fd_tables.get_mut(table_id).ok_or(Errno::Ebadf)?;
                    let slot = table.slots.get_mut(target_idx).ok_or(Errno::Emfile)?;
                    *slot = Some(file_id);
                }
                if let Some(of) = self.open_files.get_mut(file_id) {
                    of.ref_count = new_ref_count;
                }
                Ok(new_fd_u32)
            }
        }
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
            InodeKind::Pipe { .. } => return Err(Errno::Einval),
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
            InodeKind::Pipe { .. } => return Err(Errno::Einval),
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
            InodeKind::DevConsole | InodeKind::Pipe { .. } => return Err(Errno::Espipe),
            InodeKind::Directory | InodeKind::DevNull | InodeKind::DevZero => 0,
        };

        let base_i64: i64 = match whence {
            Whence::SeekSet => 0,
            Whence::SeekCur => i64::try_from(current_offset).map_err(|_| Errno::Eoverflow)?,
            Whence::SeekEnd => i64::try_from(file_len).map_err(|_| Errno::Eoverflow)?,
            Whence::SeekData | Whence::SeekHole => return Err(Errno::Enxio),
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

    fn decrement_open_file(
        &mut self,
        file_id: GenId<OpenFile>,
    ) -> Option<(GenId<Pipe>, bool, bool)> {
        let closed_info = if let Some(of) = self.open_files.get_mut(file_id) {
            of.ref_count = of.ref_count.saturating_sub(1);
            if of.ref_count == 0 {
                Some((of.inode, of.flags.readable, of.flags.writable))
            } else {
                None
            }
        } else {
            None
        };
        let (inode_id, readable, writable) = closed_info?;
        let _ = self.open_files.remove(file_id);
        let pipe_id = match self.inodes.get(inode_id).map(|n| &n.kind) {
            Some(InodeKind::Pipe { pipe_id }) => *pipe_id,
            _ => return None,
        };
        // Reclaim the anonymous pipe inode once no live OpenFile references it.
        let still_referenced = self.open_files.iter().any(|(_, of)| of.inode == inode_id);
        if !still_referenced {
            let _ = self.inodes.remove(inode_id);
        }
        Some((pipe_id, readable, writable))
    }

    /// Formal invariant check: verifies every open FD references a valid `OpenFile` and live
    /// `Inode`, enforces exact `ref_count` conservation across all live `fd_tables`, and rejects
    /// orphaned unreferenced `OpenFile` entries.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut observed_refs = [0u32; MAX_OPEN_FILES];

        for (_tid, table) in self.fd_tables.iter() {
            for file_id in table.slots.iter().flatten() {
                let of = self.open_files.get(*file_id).ok_or(Errno::Ebadf)?;
                if of.ref_count == 0 {
                    return Err(Errno::Einval);
                }
                if self.inodes.get(of.inode).is_none() {
                    return Err(Errno::Eio);
                }
                let idx = usize::try_from(file_id.index()).map_err(|_| Errno::Einval)?;
                let count = observed_refs.get_mut(idx).ok_or(Errno::Einval)?;
                *count = count.checked_add(1).ok_or(Errno::Eoverflow)?;
            }
        }

        for (file_id, of) in self.open_files.iter() {
            if self.inodes.get(of.inode).is_none() {
                return Err(Errno::Eio);
            }
            let idx = usize::try_from(file_id.index()).map_err(|_| Errno::Einval)?;
            let count = *observed_refs.get(idx).ok_or(Errno::Einval)?;
            if count == 0 || count != of.ref_count {
                return Err(Errno::Einval);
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
                InodeKind::Pipe { .. } => 6u32,
            };
            hasher.write_u32(kind_tag);
            if let InodeKind::Pipe { pipe_id } = &inode.kind {
                hasher.write_u32(pipe_id.index());
                hasher.write_u32(pipe_id.generation());
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    const fn rdonly() -> OpenFlags {
        OpenFlags {
            readable: true,
            writable: false,
            create: false,
            truncate: false,
            append: false,
        }
    }

    const fn wronly() -> OpenFlags {
        OpenFlags {
            readable: false,
            writable: true,
            create: false,
            truncate: false,
            append: false,
        }
    }

    const fn rdwr_create() -> OpenFlags {
        OpenFlags {
            readable: true,
            writable: true,
            create: true,
            truncate: false,
            append: false,
        }
    }

    #[test]
    fn fstat_reports_deterministic_metadata_for_all_inode_kinds() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;

        let fd_dir = vfs.sys_openat(table, b"/", rdonly())?;
        let st_dir = vfs.sys_fstat(table, fd_dir)?;
        assert_eq!(st_dir.mode, S_IFDIR | 0o755);
        assert_eq!(st_dir.nlink, 2);
        assert_eq!(st_dir.size, 0);
        assert_eq!(st_dir.rdev, 0);

        let fd_reg = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;
        let st_reg = vfs.sys_fstat(table, fd_reg)?;
        assert_eq!(st_reg.mode, S_IFREG | 0o644);
        assert_eq!(st_reg.nlink, 1);
        assert_eq!(st_reg.size, 7);
        assert_eq!(st_reg.blocks, 1);
        assert_eq!(st_reg.rdev, 0);

        let fd_null = vfs.sys_openat(table, b"/dev/null", rdonly())?;
        let st_null = vfs.sys_fstat(table, fd_null)?;
        assert_eq!(st_null.mode, S_IFCHR | 0o666);
        assert_eq!(st_null.rdev, makedev(1, 3));

        let fd_zero = vfs.sys_openat(table, b"/dev/zero", rdonly())?;
        let st_zero = vfs.sys_fstat(table, fd_zero)?;
        assert_eq!(st_zero.mode, S_IFCHR | 0o666);
        assert_eq!(st_zero.rdev, makedev(1, 5));

        let st_console = vfs.sys_fstat(table, Fd(0))?;
        assert_eq!(st_console.mode, S_IFCHR | 0o620);
        assert_eq!(st_console.rdev, makedev(5, 1));

        assert_eq!(vfs.sys_fstat(table, Fd(15)), Err(Errno::Ebadf));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn dup3_validates_args_and_atomically_replaces_target() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;

        let fd_a = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;
        let fd_b = vfs.sys_openat(table, b"/proc/version", rdonly())?;

        // oldfd == newfd and unsupported flags must fail with EINVAL.
        assert_eq!(vfs.sys_dup3(table, fd_a, fd_a, 0), Err(Errno::Einval));
        assert_eq!(vfs.sys_dup3(table, fd_a, Fd(10), 1), Err(Errno::Einval));
        assert_eq!(vfs.verify_invariants(), Ok(()));

        // Atomic close-before-replace: fd_b's OpenFile is released and dropped.
        let open_count_before = vfs.open_files.len();
        assert_eq!(vfs.sys_dup3(table, fd_a, fd_b, O_CLOEXEC), Ok(fd_b));
        assert_eq!(vfs.open_files.len(), open_count_before.saturating_sub(1));
        assert_eq!(vfs.verify_invariants(), Ok(()));

        // Duplicating onto an FD that already shares the same OpenFile preserves ref_count.
        assert_eq!(vfs.sys_dup3(table, fd_a, fd_b, 0), Ok(fd_b));
        assert_eq!(vfs.verify_invariants(), Ok(()));

        // Shared file description advances offset coherently.
        let (_, n1) = vfs.sys_read(table, fd_a, 3)?;
        assert_eq!(n1, 3);
        let (buf2, n2) = vfs.sys_read(table, fd_b, 16)?;
        assert_eq!(n2, 4);
        assert_eq!(buf2.get(..4), Some(b"rux\n".as_slice()));

        assert_eq!(vfs.sys_close(table, fd_a), Ok(()));
        assert_eq!(vfs.sys_close(table, fd_b), Ok(()));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn fcntl_getfl_setfl_and_dupfd_behave_deterministically() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;

        let fd = vfs.sys_openat(table, b"/tmp/fcntl.txt", rdwr_create())?;
        assert_eq!(
            vfs.sys_fcntl(table, fd, FcntlCmd::GetFl),
            Ok(OpenFlags::O_RDWR)
        );

        // F_SETFL toggles O_APPEND while ignoring O_RDONLY/O_WRONLY/O_CREAT/O_TRUNC.
        let raw_set = OpenFlags::O_RDONLY | OpenFlags::O_APPEND | OpenFlags::O_TRUNC;
        assert_eq!(vfs.sys_fcntl(table, fd, FcntlCmd::SetFl(raw_set)), Ok(0));
        assert_eq!(
            vfs.sys_fcntl(table, fd, FcntlCmd::GetFl),
            Ok(OpenFlags::O_RDWR | OpenFlags::O_APPEND)
        );

        // F_DUPFD selects the lowest available slot >= min_fd.
        let dup_raw = vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(7)))?;
        assert_eq!(dup_raw, 7);
        assert_eq!(vfs.verify_invariants(), Ok(()));

        let dup_raw_2 = vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(7)))?;
        assert_eq!(dup_raw_2, 8);
        assert_eq!(vfs.verify_invariants(), Ok(()));

        assert_eq!(
            vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(16))),
            Err(Errno::Einval)
        );
        assert_eq!(FcntlCmd::decode(99, 0), Err(Errno::Einval));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn lseek_overflow_and_negative_bounds() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;
        let fd = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;

        assert_eq!(vfs.sys_lseek(table, fd, 3, Whence::SeekSet), Ok(3));
        assert_eq!(
            vfs.sys_lseek(table, fd, i64::MAX, Whence::SeekCur),
            Err(Errno::Eoverflow)
        );
        assert_eq!(
            vfs.sys_lseek(table, fd, i64::MAX, Whence::SeekEnd),
            Err(Errno::Eoverflow)
        );
        assert_eq!(
            vfs.sys_lseek(table, fd, -1, Whence::SeekSet),
            Err(Errno::Einval)
        );
        assert_eq!(
            vfs.sys_lseek(table, fd, -4, Whence::SeekCur),
            Err(Errno::Einval)
        );
        assert_eq!(
            vfs.sys_lseek(table, Fd(0), 0, Whence::SeekSet),
            Err(Errno::Espipe)
        );
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn openat_wronly_on_root_directory_returns_eisdir() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;

        assert_eq!(vfs.sys_openat(table, b"/", wronly()), Err(Errno::Eisdir));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn openat_trunc_rolls_back_on_capacity_failure() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;
        let mut effects = EffectBatch::new();

        let fd = vfs.sys_openat(table, b"/tmp/data.txt", rdwr_create())?;
        assert_eq!(
            vfs.sys_write(table, fd, b"preserve-me", &mut effects),
            Ok(11)
        );

        // Exhaust all remaining FD slots in this process table.
        let mut opened = 0usize;
        while vfs.sys_openat(table, b"/dev/null", rdonly()).is_ok() {
            opened = opened.saturating_add(1);
        }
        assert!(opened > 0);

        let trunc_flags = OpenFlags {
            readable: false,
            writable: true,
            create: false,
            truncate: true,
            append: false,
        };
        assert_eq!(
            vfs.sys_openat(table, b"/tmp/data.txt", trunc_flags),
            Err(Errno::Emfile)
        );

        // Original content must remain intact after failed O_TRUNC openat.
        assert_eq!(vfs.sys_lseek(table, fd, 0, Whence::SeekSet), Ok(0));
        let (buf, n) = vfs.sys_read(table, fd, 32)?;
        assert_eq!(n, 11);
        assert_eq!(buf.get(..11), Some(b"preserve-me".as_slice()));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn zero_length_write_to_full_file_succeeds() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;
        let mut effects = EffectBatch::new();

        let fd = vfs.sys_openat(table, b"/tmp/full.bin", rdwr_create())?;
        let full = [0xABu8; MAX_FILE_BYTES];
        assert_eq!(
            vfs.sys_write(table, fd, &full, &mut effects),
            Ok(MAX_FILE_BYTES)
        );

        // Non-empty write past MAX_FILE_BYTES returns ENOSPC.
        assert_eq!(
            vfs.sys_write(table, fd, b"x", &mut effects),
            Err(Errno::Enospc)
        );
        // Zero-length write at EOF on a full file must succeed with Ok(0).
        assert_eq!(vfs.sys_write(table, fd, b"", &mut effects), Ok(0));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn verify_invariants_detects_refcount_mismatch_and_orphan() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;

        // Inject an orphaned unreferenced OpenFile entry.
        let console = vfs.console_id.ok_or(Errno::Eio)?;
        let orphan_id = vfs.open_files.insert(OpenFile {
            inode: console,
            flags: rdonly(),
            offset: 0,
            ref_count: 1,
        })?;
        assert_eq!(vfs.verify_invariants(), Err(Errno::Einval));

        // Removing the orphan restores invariant validity.
        let _ = vfs.open_files.remove(orphan_id);
        assert_eq!(vfs.verify_invariants(), Ok(()));

        // Corrupting a live OpenFile ref_count must fail invariant verification.
        let stdin_id = vfs
            .fd_tables
            .get(table)
            .and_then(|t| t.slots.first().copied().flatten())
            .ok_or(Errno::Ebadf)?;
        if let Some(of) = vfs.open_files.get_mut(stdin_id) {
            of.ref_count = 99;
        }
        assert_eq!(vfs.verify_invariants(), Err(Errno::Einval));
        Ok(())
    }

    #[test]
    fn insert_pipe_pair_binds_lowest_fds_and_reclaims_inode() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;
        let mut pipes: ferrux_ipc::PipeArena<4> = ferrux_ipc::PipeArena::new();
        let pipe_id = pipes.create_pipe()?;

        let (rfd, wfd) = vfs.insert_pipe_pair(table, pipe_id)?;
        assert_eq!(rfd, Fd(3));
        assert_eq!(wfd, Fd(4));
        assert_eq!(
            vfs.pipe_id_for_fd(table, rfd)?,
            Some((pipe_id, true, false))
        );
        assert_eq!(
            vfs.pipe_id_for_fd(table, wfd)?,
            Some((pipe_id, false, true))
        );
        assert_eq!(vfs.pipe_id_for_fd(table, Fd(0))?, None);

        let st = vfs.sys_fstat(table, rfd)?;
        assert_eq!(st.mode, S_IFIFO | 0o600);
        assert_eq!(
            vfs.sys_lseek(table, rfd, 0, Whence::SeekSet),
            Err(Errno::Espipe)
        );
        assert_eq!(vfs.verify_invariants(), Ok(()));

        let closed_r = vfs.close_fd(table, rfd)?;
        assert_eq!(closed_r, Some((pipe_id, true, false)));
        let closed_w = vfs.close_fd(table, wfd)?;
        assert_eq!(closed_w, Some((pipe_id, false, true)));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn proc_version_reports_updated_uts_release() -> Result<(), Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;

        let expected = b"Linux version 7.4.0-ferrux (safe-rust deterministic)\n";
        let fd = vfs.sys_openat(table, b"/proc/version", rdonly())?;
        let st = vfs.sys_fstat(table, fd)?;
        assert_eq!(st.mode, S_IFREG | 0o644);
        assert_eq!(usize::try_from(st.size), Ok(expected.len()));

        let (buf, n) = vfs.sys_read(table, fd, 256)?;
        assert_eq!(n, expected.len());
        assert_eq!(buf.get(..n), Some(expected.as_slice()));

        assert_eq!(vfs.sys_read(table, fd, 16)?.1, 0);
        assert_eq!(vfs.sys_close(table, fd), Ok(()));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    #[kani::proof]
    fn prove_lseek_bounds_and_invariants() {
        let mut vfs = VfsState::new();
        if let Ok(table) = vfs.create_fd_table() {
            let flags = OpenFlags {
                readable: true,
                writable: false,
                create: false,
                truncate: false,
                append: false,
            };
            if let Ok(fd) = vfs.sys_openat(table, b"/etc/hostname", flags) {
                let delta: i64 = kani::any();
                let whence_raw: u32 = kani::any();
                let whence = match whence_raw {
                    0 => Whence::SeekSet,
                    1 => Whence::SeekCur,
                    _ => Whence::SeekEnd,
                };
                let _ = vfs.sys_lseek(table, fd, delta, whence);
                kani::assert(
                    vfs.verify_invariants().is_ok(),
                    "VFS invariants must hold after any sys_lseek",
                );
            }
        }
    }

    #[kani::proof]
    fn prove_openat_close_refcount_conservation() {
        let mut vfs = VfsState::new();
        if let Ok(table) = vfs.create_fd_table() {
            let writable: bool = kani::any();
            let truncate: bool = kani::any();
            let flags = OpenFlags {
                readable: true,
                writable,
                create: false,
                truncate,
                append: false,
            };
            let path: &[u8] = if kani::any() { b"/etc/hostname" } else { b"/" };
            if let Ok(fd) = vfs.sys_openat(table, path, flags) {
                kani::assert(
                    vfs.verify_invariants().is_ok(),
                    "ref_count conservation must hold after openat",
                );
                let _ = vfs.sys_close(table, fd);
                kani::assert(
                    vfs.verify_invariants().is_ok(),
                    "ref_count conservation must hold after close",
                );
            } else {
                kani::assert(
                    vfs.verify_invariants().is_ok(),
                    "ref_count conservation must hold after failed openat",
                );
            }
        }
    }
}
