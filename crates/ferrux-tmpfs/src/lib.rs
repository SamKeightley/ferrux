#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, fixed-capacity, `#![no_std]` in-memory `tmpfs` filesystem.
//!
//! All storage is backed by fixed-capacity generational arenas (`ferrux_types::Arena`):
//! - Inodes (`Regular`, `Directory`, `Symlink`)
//! - Directory entries mapping `(parent, name) -> inode`
//! - Fixed-size data blocks for regular file contents
//!
//! Every operation uses checked arithmetic, avoids indexing/slicing, and returns
//! explicit Linux errno equivalents (`ENOSPC`, `ENFILE`, `ENOTEMPTY`, `ELOOP`, etc.).

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, Gid, LogicalTick, Uid};
use ferrux_vfs::{
    FileStat, Inode as VfsInode, InodeKind as VfsInodeKind, MAX_FILE_BYTES as VFS_MAX_FILE_BYTES,
    S_IFDIR, S_IFREG, VfsState,
};

/// Filesystem type identifier reported in `/proc/mounts`.
pub const VFS_FSTYPE: &str = "tmpfs";
/// Default mount target path for `tmpfs`.
pub const DEFAULT_MOUNT_TARGET: &str = "/tmp";
/// POSIX symbolic link file-type bit for `ferrux_vfs::FileStat::mode`.
pub const S_IFLNK: u32 = 0o120_000;

/// Default maximum number of inodes (including root `/`).
pub const DEFAULT_MAX_INODES: usize = 64;
/// Default maximum number of directory entries across the filesystem.
pub const DEFAULT_MAX_DIR_ENTRIES: usize = 128;
/// Default maximum number of fixed-size data blocks.
pub const DEFAULT_MAX_BLOCKS: usize = 128;
/// Default data block size in bytes.
pub const DEFAULT_BLOCK_SIZE: usize = 256;
/// Maximum length of a single path component (directory entry name) in bytes.
pub const MAX_NAME_LEN: usize = 64;
/// Maximum number of direct data blocks per regular file inode.
pub const MAX_DIRECT_BLOCKS: usize = 16;
/// Maximum length of a symlink target string in bytes.
pub const MAX_SYMLINK_LEN: usize = 128;
/// Maximum symlink expansion depth before returning `TmpfsError::Eloop`.
pub const MAX_SYMLINK_DEPTH: usize = 8;
/// Maximum path length accepted during resolution.
const MAX_PATH_BUF: usize = 256;

/// File type stored in a `tmpfs` inode.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum FileKind {
    Regular,
    Directory,
    Symlink,
}

impl FileKind {
    #[must_use]
    const fn tag(self) -> u32 {
        match self {
            Self::Regular => 1,
            Self::Directory => 2,
            Self::Symlink => 3,
        }
    }
}

/// Errors returned by `tmpfs` operations, matching Linux errno semantics.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum TmpfsError {
    Eperm = 1,
    Enoent = 2,
    Eexist = 17,
    Enotdir = 20,
    Eisdir = 21,
    Einval = 22,
    Enfile = 23,
    Enospc = 28,
    Ebusy = 16,
    Enametoolong = 36,
    Enotempty = 39,
    Eloop = 40,
}

impl TmpfsError {
    /// Returns the positive Linux errno code.
    #[must_use]
    pub const fn errno(self) -> i32 {
        self as i32
    }

    /// Maps to `ferrux_types::Errno` when a matching variant exists.
    #[must_use]
    pub const fn to_ferrux_errno(self) -> Option<Errno> {
        match self {
            Self::Eperm => Some(Errno::Eperm),
            Self::Enoent => Some(Errno::Enoent),
            Self::Eexist => Some(Errno::Eexist),
            Self::Enotdir => Some(Errno::Enotdir),
            Self::Eisdir => Some(Errno::Eisdir),
            Self::Einval => Some(Errno::Einval),
            Self::Enfile => Some(Errno::Enfile),
            Self::Enospc => Some(Errno::Enospc),
            Self::Ebusy => Some(Errno::Ebusy),
            Self::Enametoolong => Some(Errno::Enametoolong),
            Self::Enotempty => Some(Errno::Enotempty),
            Self::Eloop => Some(Errno::Eloop),
        }
    }

    /// Maps every `TmpfsError` variant to its canonical `ferrux_types::Errno` for VFS adapter calls.
    #[must_use]
    pub const fn into_errno(self) -> Errno {
        match self.to_ferrux_errno() {
            Some(errno) => errno,
            None => Errno::Einval,
        }
    }
}

/// Explicit capacity limits enforced by `tmpfs` (matching `-o nr_inodes` and `-o size`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct TmpfsLimits {
    /// Maximum number of live inodes (including root `/`).
    pub max_inodes: usize,
    /// Maximum total allocated data bytes across all regular files.
    pub max_bytes: usize,
}

impl TmpfsLimits {
    /// Default limits matching the arena dimensions.
    #[must_use]
    pub const fn new(max_inodes: usize, max_bytes: usize) -> Self {
        Self {
            max_inodes,
            max_bytes,
        }
    }
}

/// POSIX-like inode metadata returned by `stat` and `lstat`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Stat {
    pub ino: u64,
    pub kind: FileKind,
    pub mode: u16,
    pub nlink: u32,
    pub size: u64,
    pub blocks: u64,
    pub uid: Uid,
    pub gid: Gid,
    pub mtime: LogicalTick,
    pub ctime: LogicalTick,
}

impl Stat {
    /// Converts `tmpfs` metadata into a `ferrux_vfs::FileStat` snapshot.
    #[must_use]
    pub const fn to_vfs_stat(&self, block_size: usize) -> FileStat {
        let ftype = match self.kind {
            FileKind::Regular => S_IFREG,
            FileKind::Directory => S_IFDIR,
            FileKind::Symlink => S_IFLNK,
        };
        let mode = ftype | (self.mode as u32 & 0o7777);
        FileStat {
            ino: self.ino,
            mode,
            nlink: self.nlink,
            size: self.size,
            rdev: 0,
            blksize: block_size as u64,
            blocks: self.size.div_ceil(512),
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct FixedBytes<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBytes<N> {
    const fn empty() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn from_slice(src: &[u8]) -> Result<Self, TmpfsError> {
        if src.len() > N {
            return Err(TmpfsError::Enametoolong);
        }
        let mut out = Self::empty();
        if let Some(dst) = out.buf.get_mut(..src.len()) {
            dst.copy_from_slice(src);
            out.len = src.len();
            Ok(out)
        } else {
            Err(TmpfsError::Enametoolong)
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    fn as_str(&self) -> Result<&str, TmpfsError> {
        core::str::from_utf8(self.as_bytes()).map_err(|_| TmpfsError::Einval)
    }

    fn prepend_onto(&mut self, prefix: &[u8]) -> Result<(), TmpfsError> {
        let existing = self.as_bytes();
        let need_sep = usize::from(!existing.is_empty() && !prefix.ends_with(b"/"));
        let total = prefix
            .len()
            .checked_add(need_sep)
            .and_then(|n| n.checked_add(existing.len()))
            .ok_or(TmpfsError::Enametoolong)?;
        if total > N {
            return Err(TmpfsError::Enametoolong);
        }
        let mut next = [0u8; N];
        if let Some(dst) = next.get_mut(..prefix.len()) {
            dst.copy_from_slice(prefix);
        } else {
            return Err(TmpfsError::Enametoolong);
        }
        let mut pos = prefix.len();
        if need_sep == 1 {
            if let Some(slot) = next.get_mut(pos) {
                *slot = b'/';
            }
            pos = pos.saturating_add(1);
        }
        let end = pos
            .checked_add(existing.len())
            .ok_or(TmpfsError::Enametoolong)?;
        if let Some(dst) = next.get_mut(pos..end) {
            dst.copy_from_slice(existing);
        } else {
            return Err(TmpfsError::Enametoolong);
        }
        self.buf = next;
        self.len = total;
        Ok(())
    }

    fn take_component(&mut self) -> Result<Option<FixedBytes<MAX_NAME_LEN>>, TmpfsError> {
        let bytes = self.as_bytes();
        let mut start = 0usize;
        while let Some(&b) = bytes.get(start) {
            if b == b'/' {
                start = start.saturating_add(1);
            } else {
                break;
            }
        }
        if start >= bytes.len() {
            self.len = 0;
            return Ok(None);
        }
        let mut end = start;
        while let Some(&b) = bytes.get(end) {
            if b == b'/' {
                break;
            }
            end = end.saturating_add(1);
        }
        let comp_slice = bytes.get(start..end).ok_or(TmpfsError::Einval)?;
        let comp = FixedBytes::from_slice(comp_slice)?;
        let rest_slice = bytes.get(end..).unwrap_or(&[]);
        let rest_len = rest_slice.len();
        let mut next = [0u8; N];
        if let Some(dst) = next.get_mut(..rest_len) {
            dst.copy_from_slice(rest_slice);
        }
        self.buf = next;
        self.len = rest_len;
        Ok(Some(comp))
    }

    fn has_more_components(&self) -> bool {
        self.as_bytes().iter().any(|&b| b != b'/')
    }

    fn is_absolute(&self) -> bool {
        matches!(self.as_bytes().first(), Some(b'/'))
    }
}

#[derive(Debug)]
struct DataBlock<const BLOCK_SIZE: usize> {
    data: [u8; BLOCK_SIZE],
}

impl<const BLOCK_SIZE: usize> DataBlock<BLOCK_SIZE> {
    const fn zeroed() -> Self {
        Self {
            data: [0u8; BLOCK_SIZE],
        }
    }
}

#[derive(Debug)]
struct Inode<const BLOCK_SIZE: usize> {
    ino: u64,
    kind: FileKind,
    mode: u16,
    nlink: u32,
    uid: Uid,
    gid: Gid,
    size: usize,
    mtime: LogicalTick,
    ctime: LogicalTick,
    blocks: [Option<GenId<DataBlock<BLOCK_SIZE>>>; MAX_DIRECT_BLOCKS],
    symlink_target: FixedBytes<MAX_SYMLINK_LEN>,
    parent: Option<GenId<Inode<BLOCK_SIZE>>>,
}

impl<const BLOCK_SIZE: usize> Inode<BLOCK_SIZE> {
    fn new(
        ino: u64,
        kind: FileKind,
        mode: u16,
        nlink: u32,
        tick: LogicalTick,
        parent: Option<GenId<Inode<BLOCK_SIZE>>>,
    ) -> Self {
        Self {
            ino,
            kind,
            mode,
            nlink,
            uid: Uid(0),
            gid: Gid(0),
            size: 0,
            mtime: tick,
            ctime: tick,
            blocks: [None; MAX_DIRECT_BLOCKS],
            symlink_target: FixedBytes::empty(),
            parent,
        }
    }

    fn allocated_block_count(&self) -> u64 {
        let mut count = 0u64;
        for blk in &self.blocks {
            if blk.is_some() {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn to_stat(&self) -> Stat {
        Stat {
            ino: self.ino,
            kind: self.kind,
            mode: self.mode,
            nlink: self.nlink,
            size: self.size as u64,
            blocks: self.allocated_block_count(),
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime,
            ctime: self.ctime,
        }
    }
}

#[derive(Debug)]
struct DirEntry<const BLOCK_SIZE: usize> {
    parent: GenId<Inode<BLOCK_SIZE>>,
    name: FixedBytes<MAX_NAME_LEN>,
    target: GenId<Inode<BLOCK_SIZE>>,
}

struct ParentLookup<const BLOCK_SIZE: usize> {
    parent: GenId<Inode<BLOCK_SIZE>>,
    name: FixedBytes<MAX_NAME_LEN>,
}

/// Deterministic, arena-backed in-memory `tmpfs` filesystem.
#[derive(Debug)]
pub struct Tmpfs<
    const MAX_INODES: usize = DEFAULT_MAX_INODES,
    const MAX_DIR_ENTRIES: usize = DEFAULT_MAX_DIR_ENTRIES,
    const MAX_BLOCKS: usize = DEFAULT_MAX_BLOCKS,
    const BLOCK_SIZE: usize = DEFAULT_BLOCK_SIZE,
> {
    inodes: Arena<Inode<BLOCK_SIZE>, MAX_INODES>,
    entries: Arena<DirEntry<BLOCK_SIZE>, MAX_DIR_ENTRIES>,
    blocks: Arena<DataBlock<BLOCK_SIZE>, MAX_BLOCKS>,
    root: GenId<Inode<BLOCK_SIZE>>,
    next_ino: u64,
    tick: LogicalTick,
    limits: TmpfsLimits,
    used_bytes: usize,
}

impl<
    const MAX_INODES: usize,
    const MAX_DIR_ENTRIES: usize,
    const MAX_BLOCKS: usize,
    const BLOCK_SIZE: usize,
> Tmpfs<MAX_INODES, MAX_DIR_ENTRIES, MAX_BLOCKS, BLOCK_SIZE>
{
    /// Creates a new `tmpfs` instance with default limits derived from arena capacity.
    pub fn new() -> Result<Self, TmpfsError> {
        let max_bytes = MAX_BLOCKS
            .checked_mul(BLOCK_SIZE)
            .ok_or(TmpfsError::Einval)?;
        Self::with_limits(TmpfsLimits::new(MAX_INODES, max_bytes))
    }

    /// Creates a new `tmpfs` instance enforcing explicit inode and byte limits.
    pub fn with_limits(limits: TmpfsLimits) -> Result<Self, TmpfsError> {
        if MAX_INODES == 0 || BLOCK_SIZE == 0 || limits.max_inodes == 0 {
            return Err(TmpfsError::Einval);
        }
        let clamped_inodes = limits.max_inodes.min(MAX_INODES);
        let arena_bytes = MAX_BLOCKS
            .checked_mul(BLOCK_SIZE)
            .ok_or(TmpfsError::Einval)?;
        let clamped_bytes = limits.max_bytes.min(arena_bytes);
        let mut inodes: Arena<Inode<BLOCK_SIZE>, MAX_INODES> = Arena::new();
        let tick = LogicalTick(0);
        let root_inode = Inode::new(1, FileKind::Directory, 0o755, 2, tick, None);
        let root = inodes.insert(root_inode).map_err(|_| TmpfsError::Enfile)?;
        Ok(Self {
            inodes,
            entries: Arena::new(),
            blocks: Arena::new(),
            root,
            next_ino: 2,
            tick,
            limits: TmpfsLimits::new(clamped_inodes, clamped_bytes),
            used_bytes: 0,
        })
    }

    /// Returns the current deterministic logical tick.
    #[must_use]
    pub const fn tick(&self) -> LogicalTick {
        self.tick
    }

    /// Sets the deterministic logical tick applied to subsequent metadata mutations.
    pub fn set_tick(&mut self, tick: LogicalTick) {
        self.tick = tick;
    }

    /// Returns the configured inode and byte limits.
    #[must_use]
    pub const fn limits(&self) -> TmpfsLimits {
        self.limits
    }

    /// Returns the number of live inodes (including root `/`).
    #[must_use]
    pub const fn used_inodes(&self) -> usize {
        self.inodes.len()
    }

    /// Returns the number of live directory entries.
    #[must_use]
    pub const fn used_dir_entries(&self) -> usize {
        self.entries.len()
    }

    /// Returns the number of allocated data blocks.
    #[must_use]
    pub const fn used_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// Returns the total bytes currently accounted against `limits.max_bytes`.
    #[must_use]
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the entire filesystem state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.next_ino);
        h.write_u64(self.tick.0);
        h.write_u64(self.limits.max_inodes as u64);
        h.write_u64(self.limits.max_bytes as u64);
        h.write_u64(self.used_bytes as u64);
        h.write_u32(self.root.index());
        h.write_u32(self.root.generation());

        for (id, inode) in self.inodes.iter() {
            h.write_u32(id.index());
            h.write_u32(id.generation());
            h.write_u64(inode.ino);
            h.write_u32(inode.kind.tag());
            h.write_u32(u32::from(inode.mode));
            h.write_u32(inode.nlink);
            h.write_u32(inode.uid.0);
            h.write_u32(inode.gid.0);
            h.write_u64(inode.size as u64);
            h.write_u64(inode.mtime.0);
            h.write_u64(inode.ctime.0);
            if let Some(p) = inode.parent {
                h.write_u32(1);
                h.write_u32(p.index());
                h.write_u32(p.generation());
            } else {
                h.write_u32(0);
            }
            for blk in &inode.blocks {
                if let Some(bid) = blk {
                    h.write_u32(1);
                    h.write_u32(bid.index());
                    h.write_u32(bid.generation());
                } else {
                    h.write_u32(0);
                }
            }
            h.write_u32(inode.symlink_target.len as u32);
            h.write_bytes(inode.symlink_target.as_bytes());
        }

        for (id, entry) in self.entries.iter() {
            h.write_u32(id.index());
            h.write_u32(id.generation());
            h.write_u32(entry.parent.index());
            h.write_u32(entry.parent.generation());
            h.write_u32(entry.target.index());
            h.write_u32(entry.target.generation());
            h.write_u32(entry.name.len as u32);
            h.write_bytes(entry.name.as_bytes());
        }

        for (id, block) in self.blocks.iter() {
            h.write_u32(id.index());
            h.write_u32(id.generation());
            h.write_bytes(&block.data);
        }

        h.finish()
    }

    /// Creates a new directory at `path` inside an existing parent directory.
    pub fn mkdir(&mut self, path: &str, mode: u16) -> Result<u64, TmpfsError> {
        let loc = self.resolve_parent(path)?;
        self.ensure_dir(loc.parent)?;
        if self.find_entry(loc.parent, loc.name.as_bytes()).is_some() {
            return Err(TmpfsError::Eexist);
        }
        let ino = self.alloc_inode_number()?;
        if self.inodes.len() >= self.limits.max_inodes {
            return Err(TmpfsError::Enfile);
        }
        if self.entries.len() >= MAX_DIR_ENTRIES {
            return Err(TmpfsError::Enospc);
        }
        let dir_inode = Inode::new(
            ino,
            FileKind::Directory,
            mode & 0o7777,
            2,
            self.tick,
            Some(loc.parent),
        );
        let dir_id = self
            .inodes
            .insert(dir_inode)
            .map_err(|_| TmpfsError::Enfile)?;
        if let Err(err) = self.insert_entry(loc.parent, loc.name, dir_id) {
            let _ = self.inodes.remove(dir_id);
            return Err(err);
        }
        if let Some(parent) = self.inodes.get_mut(loc.parent) {
            parent.nlink = parent.nlink.saturating_add(1);
            parent.mtime = self.tick;
            parent.ctime = self.tick;
        }
        self.next_ino = ino.saturating_add(1);
        Ok(ino)
    }

    /// Creates a new empty regular file at `path`.
    pub fn create(&mut self, path: &str, mode: u16) -> Result<u64, TmpfsError> {
        if path.as_bytes().ends_with(b"/") {
            return Err(TmpfsError::Enotdir);
        }
        let loc = self.resolve_parent(path)?;
        self.ensure_dir(loc.parent)?;
        if self.find_entry(loc.parent, loc.name.as_bytes()).is_some() {
            return Err(TmpfsError::Eexist);
        }
        let ino = self.alloc_inode_number()?;
        if self.inodes.len() >= self.limits.max_inodes {
            return Err(TmpfsError::Enfile);
        }
        if self.entries.len() >= MAX_DIR_ENTRIES {
            return Err(TmpfsError::Enospc);
        }
        let file_inode = Inode::new(ino, FileKind::Regular, mode & 0o7777, 1, self.tick, None);
        let file_id = self
            .inodes
            .insert(file_inode)
            .map_err(|_| TmpfsError::Enfile)?;
        if let Err(err) = self.insert_entry(loc.parent, loc.name, file_id) {
            let _ = self.inodes.remove(file_id);
            return Err(err);
        }
        self.touch_parent_mtime(loc.parent);
        self.next_ino = ino.saturating_add(1);
        Ok(ino)
    }

    /// Writes `data` to the regular file at `path` starting at `offset`.
    /// Follows symlinks. Allocates blocks atomically, rolling back on `ENOSPC`.
    pub fn write(&mut self, path: &str, offset: usize, data: &[u8]) -> Result<usize, TmpfsError> {
        let id = self.resolve_path(path, true)?;
        let kind = self.inodes.get(id).ok_or(TmpfsError::Enoent)?.kind;
        if kind == FileKind::Directory {
            return Err(TmpfsError::Eisdir);
        }
        if kind != FileKind::Regular {
            return Err(TmpfsError::Einval);
        }
        let end = offset.checked_add(data.len()).ok_or(TmpfsError::Enospc)?;
        let max_file_size = MAX_DIRECT_BLOCKS
            .checked_mul(BLOCK_SIZE)
            .ok_or(TmpfsError::Enospc)?;
        if end > max_file_size {
            return Err(TmpfsError::Enospc);
        }
        if data.is_empty() {
            return Ok(0);
        }

        let start_blk = offset.checked_div(BLOCK_SIZE).ok_or(TmpfsError::Einval)?;
        let last_byte = end.checked_sub(1).ok_or(TmpfsError::Einval)?;
        let end_blk = last_byte
            .checked_div(BLOCK_SIZE)
            .ok_or(TmpfsError::Einval)?;

        // Allocate missing blocks upfront so ENOSPC leaves existing state intact.
        let mut newly_allocated: [Option<(usize, GenId<DataBlock<BLOCK_SIZE>>)>;
            MAX_DIRECT_BLOCKS] = [None; MAX_DIRECT_BLOCKS];
        let mut alloc_count = 0usize;
        for blk_idx in start_blk..=end_blk {
            let already_present = self
                .inodes
                .get(id)
                .and_then(|inode| inode.blocks.get(blk_idx))
                .and_then(|b| *b)
                .is_some();
            if !already_present {
                let next_bytes = self
                    .used_bytes
                    .checked_add(BLOCK_SIZE)
                    .ok_or(TmpfsError::Enospc)?;
                if next_bytes > self.limits.max_bytes {
                    self.rollback_blocks(id, &newly_allocated, alloc_count);
                    return Err(TmpfsError::Enospc);
                }
                let bid = match self.blocks.insert(DataBlock::zeroed()) {
                    Ok(bid) => bid,
                    Err(_) => {
                        self.rollback_blocks(id, &newly_allocated, alloc_count);
                        return Err(TmpfsError::Enospc);
                    }
                };
                if let Some(slot) = self
                    .inodes
                    .get_mut(id)
                    .and_then(|inode| inode.blocks.get_mut(blk_idx))
                {
                    *slot = Some(bid);
                }
                if let Some(rec) = newly_allocated.get_mut(alloc_count) {
                    *rec = Some((blk_idx, bid));
                }
                alloc_count = alloc_count.saturating_add(1);
                self.used_bytes = next_bytes;
            }
        }

        // Copy data into allocated blocks.
        let mut written = 0usize;
        while written < data.len() {
            let cur_pos = offset.checked_add(written).ok_or(TmpfsError::Enospc)?;
            let blk_idx = cur_pos.checked_div(BLOCK_SIZE).ok_or(TmpfsError::Einval)?;
            let blk_off = cur_pos.checked_rem(BLOCK_SIZE).ok_or(TmpfsError::Einval)?;
            let space = BLOCK_SIZE.saturating_sub(blk_off);
            let remain = data.len().saturating_sub(written);
            let chunk = space.min(remain);
            let bid = self
                .inodes
                .get(id)
                .and_then(|inode| inode.blocks.get(blk_idx))
                .and_then(|b| *b)
                .ok_or(TmpfsError::Enospc)?;
            let src_end = written.checked_add(chunk).ok_or(TmpfsError::Enospc)?;
            let dst_end = blk_off.checked_add(chunk).ok_or(TmpfsError::Enospc)?;
            if let (Some(src), Some(blk)) = (data.get(written..src_end), self.blocks.get_mut(bid))
                && let Some(dst) = blk.data.get_mut(blk_off..dst_end)
            {
                dst.copy_from_slice(src);
            } else {
                return Err(TmpfsError::Einval);
            }
            written = src_end;
        }

        if let Some(inode) = self.inodes.get_mut(id) {
            if end > inode.size {
                inode.size = end;
            }
            inode.mtime = self.tick;
            inode.ctime = self.tick;
        }
        Ok(written)
    }

    /// Reads up to `out.len()` bytes from `path` starting at `offset`.
    /// Follows symlinks. Unallocated sparse blocks read back as zero bytes.
    pub fn read(&self, path: &str, offset: usize, out: &mut [u8]) -> Result<usize, TmpfsError> {
        let id = self.resolve_path(path, true)?;
        let inode = self.inodes.get(id).ok_or(TmpfsError::Enoent)?;
        if inode.kind == FileKind::Directory {
            return Err(TmpfsError::Eisdir);
        }
        if inode.kind != FileKind::Regular {
            return Err(TmpfsError::Einval);
        }
        if offset >= inode.size || out.is_empty() {
            return Ok(0);
        }
        let to_read = inode.size.saturating_sub(offset).min(out.len());
        let mut read = 0usize;
        while read < to_read {
            let cur_pos = offset.checked_add(read).ok_or(TmpfsError::Einval)?;
            let blk_idx = cur_pos.checked_div(BLOCK_SIZE).ok_or(TmpfsError::Einval)?;
            let blk_off = cur_pos.checked_rem(BLOCK_SIZE).ok_or(TmpfsError::Einval)?;
            let space = BLOCK_SIZE.saturating_sub(blk_off);
            let remain = to_read.saturating_sub(read);
            let chunk = space.min(remain);
            let dst_end = read.checked_add(chunk).ok_or(TmpfsError::Einval)?;
            let src_end = blk_off.checked_add(chunk).ok_or(TmpfsError::Einval)?;
            let dst = out.get_mut(read..dst_end).ok_or(TmpfsError::Einval)?;
            match inode.blocks.get(blk_idx).and_then(|b| *b) {
                Some(bid) => {
                    let blk = self.blocks.get(bid).ok_or(TmpfsError::Enoent)?;
                    let src = blk.data.get(blk_off..src_end).ok_or(TmpfsError::Einval)?;
                    dst.copy_from_slice(src);
                }
                None => dst.fill(0),
            }
            read = dst_end;
        }
        Ok(read)
    }

    /// Resizes a regular file to `new_size` bytes.
    /// Shrinking frees unused trailing blocks and zeroes the tail of a partial block.
    /// Growing extends the logical size sparsely.
    pub fn truncate(&mut self, path: &str, new_size: usize) -> Result<(), TmpfsError> {
        let id = self.resolve_path(path, true)?;
        let kind = self.inodes.get(id).ok_or(TmpfsError::Enoent)?.kind;
        if kind == FileKind::Directory {
            return Err(TmpfsError::Eisdir);
        }
        if kind != FileKind::Regular {
            return Err(TmpfsError::Einval);
        }
        let max_file_size = MAX_DIRECT_BLOCKS
            .checked_mul(BLOCK_SIZE)
            .ok_or(TmpfsError::Enospc)?;
        if new_size > max_file_size {
            return Err(TmpfsError::Enospc);
        }

        let keep_blocks = if new_size == 0 {
            0usize
        } else {
            new_size
                .checked_sub(1)
                .and_then(|n| n.checked_div(BLOCK_SIZE))
                .and_then(|n| n.checked_add(1))
                .ok_or(TmpfsError::Einval)?
        };

        // Zero trailing bytes in the last retained block when shrinking mid-block.
        let tail_off = new_size.checked_rem(BLOCK_SIZE).ok_or(TmpfsError::Einval)?;
        if tail_off != 0
            && let Some(last_idx) = keep_blocks.checked_sub(1)
            && let Some(bid) = self
                .inodes
                .get(id)
                .and_then(|inode| inode.blocks.get(last_idx))
                .and_then(|b| *b)
            && let Some(blk) = self.blocks.get_mut(bid)
            && let Some(tail) = blk.data.get_mut(tail_off..)
        {
            tail.fill(0);
        }

        // Release blocks at or past keep_blocks.
        for blk_idx in keep_blocks..MAX_DIRECT_BLOCKS {
            let taken = self
                .inodes
                .get_mut(id)
                .and_then(|inode| inode.blocks.get_mut(blk_idx))
                .and_then(Option::take);
            if let Some(bid) = taken
                && self.blocks.remove(bid).is_some()
            {
                self.used_bytes = self.used_bytes.saturating_sub(BLOCK_SIZE);
            }
        }

        if let Some(inode) = self.inodes.get_mut(id) {
            inode.size = new_size;
            inode.mtime = self.tick;
            inode.ctime = self.tick;
        }
        Ok(())
    }

    /// Creates a hard link at `new_path` referencing the existing non-directory inode at `old_path`.
    pub fn hardlink(&mut self, old_path: &str, new_path: &str) -> Result<(), TmpfsError> {
        if new_path.as_bytes().ends_with(b"/") {
            return Err(TmpfsError::Enotdir);
        }
        let target_id = self.resolve_path(old_path, false)?;
        let kind = self.inodes.get(target_id).ok_or(TmpfsError::Enoent)?.kind;
        if kind == FileKind::Directory {
            return Err(TmpfsError::Eperm);
        }
        let loc = self.resolve_parent(new_path)?;
        self.ensure_dir(loc.parent)?;
        if self.find_entry(loc.parent, loc.name.as_bytes()).is_some() {
            return Err(TmpfsError::Eexist);
        }
        if self.entries.len() >= MAX_DIR_ENTRIES {
            return Err(TmpfsError::Enospc);
        }
        let next_nlink = self
            .inodes
            .get(target_id)
            .ok_or(TmpfsError::Enoent)?
            .nlink
            .checked_add(1)
            .ok_or(TmpfsError::Einval)?;
        self.insert_entry(loc.parent, loc.name, target_id)?;
        if let Some(inode) = self.inodes.get_mut(target_id) {
            inode.nlink = next_nlink;
            inode.ctime = self.tick;
        }
        self.touch_parent_mtime(loc.parent);
        Ok(())
    }

    /// Creates a symbolic link at `link_path` pointing to `target`.
    pub fn symlink(&mut self, target: &str, link_path: &str) -> Result<u64, TmpfsError> {
        if target.is_empty() || target.as_bytes().contains(&0) {
            return Err(TmpfsError::Einval);
        }
        if link_path.as_bytes().ends_with(b"/") {
            return Err(TmpfsError::Enotdir);
        }
        let target_bytes = FixedBytes::<MAX_SYMLINK_LEN>::from_slice(target.as_bytes())?;
        let loc = self.resolve_parent(link_path)?;
        self.ensure_dir(loc.parent)?;
        if self.find_entry(loc.parent, loc.name.as_bytes()).is_some() {
            return Err(TmpfsError::Eexist);
        }
        let ino = self.alloc_inode_number()?;
        if self.inodes.len() >= self.limits.max_inodes {
            return Err(TmpfsError::Enfile);
        }
        if self.entries.len() >= MAX_DIR_ENTRIES {
            return Err(TmpfsError::Enospc);
        }
        let mut sym_inode = Inode::new(ino, FileKind::Symlink, 0o777, 1, self.tick, None);
        sym_inode.size = target.len();
        sym_inode.symlink_target = target_bytes;
        let sym_id = self
            .inodes
            .insert(sym_inode)
            .map_err(|_| TmpfsError::Enfile)?;
        if let Err(err) = self.insert_entry(loc.parent, loc.name, sym_id) {
            let _ = self.inodes.remove(sym_id);
            return Err(err);
        }
        self.touch_parent_mtime(loc.parent);
        self.next_ino = ino.saturating_add(1);
        Ok(ino)
    }

    /// Reads the target string stored in the symlink at `path` (does not follow the final link).
    pub fn readlink(&self, path: &str) -> Result<&str, TmpfsError> {
        let id = self.resolve_path(path, false)?;
        let inode = self.inodes.get(id).ok_or(TmpfsError::Enoent)?;
        if inode.kind != FileKind::Symlink {
            return Err(TmpfsError::Einval);
        }
        inode.symlink_target.as_str()
    }

    /// Unlinks a non-directory entry at `path`.
    /// When `nlink` drops to 0, releases all data blocks and the inode slot.
    pub fn unlink(&mut self, path: &str) -> Result<(), TmpfsError> {
        let trailing_slash = path.as_bytes().ends_with(b"/");
        let loc = self.resolve_parent(path)?;
        let (entry_id, target_id) = self
            .find_entry(loc.parent, loc.name.as_bytes())
            .ok_or(TmpfsError::Enoent)?;
        let kind = self.inodes.get(target_id).ok_or(TmpfsError::Enoent)?.kind;
        if kind == FileKind::Directory {
            return Err(TmpfsError::Eisdir);
        }
        if trailing_slash {
            return Err(TmpfsError::Enotdir);
        }
        let _ = self.entries.remove(entry_id);
        self.decrement_nlink_and_reap(target_id);
        self.touch_parent_mtime(loc.parent);
        Ok(())
    }

    /// Removes an empty directory at `path`, returning `TmpfsError::Enotempty` if non-empty.
    pub fn rmdir(&mut self, path: &str) -> Result<(), TmpfsError> {
        if !path.is_empty() && trim_trailing_slashes(path.as_bytes()).is_empty() {
            return Err(TmpfsError::Ebusy);
        }
        let loc = self.resolve_parent(path)?;
        let (entry_id, target_id) = self
            .find_entry(loc.parent, loc.name.as_bytes())
            .ok_or(TmpfsError::Enoent)?;
        if target_id == self.root {
            return Err(TmpfsError::Ebusy);
        }
        let kind = self.inodes.get(target_id).ok_or(TmpfsError::Enoent)?.kind;
        if kind != FileKind::Directory {
            return Err(TmpfsError::Enotdir);
        }
        if self.dir_has_entries(target_id) {
            return Err(TmpfsError::Enotempty);
        }
        let _ = self.entries.remove(entry_id);
        let _ = self.inodes.remove(target_id);
        if let Some(parent) = self.inodes.get_mut(loc.parent) {
            parent.nlink = parent.nlink.saturating_sub(1);
            parent.mtime = self.tick;
            parent.ctime = self.tick;
        }
        Ok(())
    }

    /// Atomically renames `old_path` to `new_path`, overwriting an existing target when permitted.
    pub fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), TmpfsError> {
        if (!old_path.is_empty() && trim_trailing_slashes(old_path.as_bytes()).is_empty())
            || (!new_path.is_empty() && trim_trailing_slashes(new_path.as_bytes()).is_empty())
        {
            return Err(TmpfsError::Ebusy);
        }
        let old_loc = self.resolve_parent(old_path)?;
        let new_loc = self.resolve_parent(new_path)?;
        let (old_entry_id, old_target) = self
            .find_entry(old_loc.parent, old_loc.name.as_bytes())
            .ok_or(TmpfsError::Enoent)?;
        if old_target == self.root {
            return Err(TmpfsError::Ebusy);
        }
        self.ensure_dir(new_loc.parent)?;

        if old_loc.parent == new_loc.parent && old_loc.name.as_bytes() == new_loc.name.as_bytes() {
            return Ok(());
        }

        let old_is_dir =
            self.inodes.get(old_target).ok_or(TmpfsError::Enoent)?.kind == FileKind::Directory;
        if !old_is_dir
            && (old_path.as_bytes().ends_with(b"/") || new_path.as_bytes().ends_with(b"/"))
        {
            return Err(TmpfsError::Enotdir);
        }
        if old_is_dir && self.is_ancestor_or_self(old_target, new_loc.parent) {
            return Err(TmpfsError::Einval);
        }

        let overwrite = self.find_entry(new_loc.parent, new_loc.name.as_bytes());
        if let Some((new_entry_id, new_target)) = overwrite {
            if new_target == self.root {
                return Err(TmpfsError::Ebusy);
            }
            if old_target == new_target {
                return Ok(());
            }
            let new_is_dir =
                self.inodes.get(new_target).ok_or(TmpfsError::Enoent)?.kind == FileKind::Directory;
            if new_is_dir && !old_is_dir {
                return Err(TmpfsError::Eisdir);
            }
            if !new_is_dir && old_is_dir {
                return Err(TmpfsError::Enotdir);
            }
            if new_is_dir && self.dir_has_entries(new_target) {
                return Err(TmpfsError::Enotempty);
            }
            let _ = self.entries.remove(new_entry_id);
            if new_is_dir {
                let _ = self.inodes.remove(new_target);
                if let Some(np) = self.inodes.get_mut(new_loc.parent) {
                    np.nlink = np.nlink.saturating_sub(1);
                }
            } else {
                self.decrement_nlink_and_reap(new_target);
            }
        }

        // Re-point the existing entry in place so rename never fails on dir-entry capacity.
        if let Some(entry) = self.entries.get_mut(old_entry_id) {
            entry.parent = new_loc.parent;
            entry.name = new_loc.name;
        }
        if old_is_dir && old_loc.parent != new_loc.parent {
            if let Some(dir) = self.inodes.get_mut(old_target) {
                dir.parent = Some(new_loc.parent);
                dir.ctime = self.tick;
            }
            if let Some(op) = self.inodes.get_mut(old_loc.parent) {
                op.nlink = op.nlink.saturating_sub(1);
            }
            if let Some(np) = self.inodes.get_mut(new_loc.parent) {
                np.nlink = np.nlink.saturating_add(1);
            }
        } else if let Some(inode) = self.inodes.get_mut(old_target) {
            inode.ctime = self.tick;
        }
        self.touch_parent_mtime(old_loc.parent);
        if old_loc.parent != new_loc.parent {
            self.touch_parent_mtime(new_loc.parent);
        }
        Ok(())
    }

    /// Returns metadata for `path`, following symlinks.
    pub fn stat(&self, path: &str) -> Result<Stat, TmpfsError> {
        let id = self.resolve_path(path, true)?;
        let inode = self.inodes.get(id).ok_or(TmpfsError::Enoent)?;
        Ok(inode.to_stat())
    }

    /// Returns metadata for `path` without following a final symlink component.
    pub fn lstat(&self, path: &str) -> Result<Stat, TmpfsError> {
        let id = self.resolve_path(path, false)?;
        let inode = self.inodes.get(id).ok_or(TmpfsError::Enoent)?;
        Ok(inode.to_stat())
    }

    /// VFS adapter: returns `ferrux_vfs::FileStat` for `path`, following symlinks.
    pub fn vfs_stat(&self, path: &str) -> Result<FileStat, Errno> {
        self.stat(path)
            .map(|st| st.to_vfs_stat(BLOCK_SIZE))
            .map_err(TmpfsError::into_errno)
    }

    /// VFS adapter: returns `ferrux_vfs::FileStat` for `path` without following a final symlink.
    pub fn vfs_lstat(&self, path: &str) -> Result<FileStat, Errno> {
        self.lstat(path)
            .map(|st| st.to_vfs_stat(BLOCK_SIZE))
            .map_err(TmpfsError::into_errno)
    }

    /// VFS adapter: reads up to `max_len.min(256)` bytes starting at `offset`,
    /// matching the return layout of `ferrux_vfs::VfsState::sys_read`.
    pub fn vfs_read(
        &self,
        path: &str,
        offset: usize,
        max_len: usize,
    ) -> Result<([u8; 256], usize), Errno> {
        let capped = max_len.min(256);
        let mut out = [0u8; 256];
        let dst = out.get_mut(..capped).ok_or(Errno::Einval)?;
        let n = self
            .read(path, offset, dst)
            .map_err(TmpfsError::into_errno)?;
        Ok((out, n))
    }

    /// VFS adapter: writes `src` starting at `offset` into the regular file at `path`.
    pub fn vfs_write(&mut self, path: &str, offset: usize, src: &[u8]) -> Result<usize, Errno> {
        self.write(path, offset, src)
            .map_err(TmpfsError::into_errno)
    }

    /// Exports a `tmpfs` directory or regular file (bounded by `ferrux_vfs::MAX_FILE_BYTES`)
    /// into `vfs` at `vfs_path`.
    pub fn export_inode_to_vfs(
        &self,
        vfs: &mut VfsState,
        src_path: &str,
        vfs_path: &[u8],
    ) -> Result<GenId<VfsInode>, Errno> {
        let st = self.stat(src_path).map_err(TmpfsError::into_errno)?;
        match st.kind {
            FileKind::Directory => vfs.create_inode(vfs_path, VfsInodeKind::Directory),
            FileKind::Regular => {
                let size = usize::try_from(st.size).map_err(|_| Errno::Enospc)?;
                if size > VFS_MAX_FILE_BYTES {
                    return Err(Errno::Enospc);
                }
                let mut buf = [0u8; VFS_MAX_FILE_BYTES];
                let dst = buf.get_mut(..size).ok_or(Errno::Enospc)?;
                let n = self
                    .read(src_path, 0, dst)
                    .map_err(TmpfsError::into_errno)?;
                let content = buf.get(..n).ok_or(Errno::Eio)?;
                vfs.create_static_file(vfs_path, content)
            }
            FileKind::Symlink => Err(Errno::Einval),
        }
    }

    fn alloc_inode_number(&self) -> Result<u64, TmpfsError> {
        if self.next_ino == u64::MAX {
            Err(TmpfsError::Enfile)
        } else {
            Ok(self.next_ino)
        }
    }

    fn ensure_dir(&self, id: GenId<Inode<BLOCK_SIZE>>) -> Result<(), TmpfsError> {
        let inode = self.inodes.get(id).ok_or(TmpfsError::Enoent)?;
        if inode.kind == FileKind::Directory {
            Ok(())
        } else {
            Err(TmpfsError::Enotdir)
        }
    }

    fn touch_parent_mtime(&mut self, parent_id: GenId<Inode<BLOCK_SIZE>>) {
        if let Some(parent) = self.inodes.get_mut(parent_id) {
            parent.mtime = self.tick;
            parent.ctime = self.tick;
        }
    }

    fn find_entry(
        &self,
        parent: GenId<Inode<BLOCK_SIZE>>,
        name: &[u8],
    ) -> Option<(GenId<DirEntry<BLOCK_SIZE>>, GenId<Inode<BLOCK_SIZE>>)> {
        for (eid, entry) in self.entries.iter() {
            if entry.parent == parent && entry.name.as_bytes() == name {
                return Some((eid, entry.target));
            }
        }
        None
    }

    fn dir_has_entries(&self, dir_id: GenId<Inode<BLOCK_SIZE>>) -> bool {
        for (_, entry) in self.entries.iter() {
            if entry.parent == dir_id {
                return true;
            }
        }
        false
    }

    fn insert_entry(
        &mut self,
        parent: GenId<Inode<BLOCK_SIZE>>,
        name: FixedBytes<MAX_NAME_LEN>,
        target: GenId<Inode<BLOCK_SIZE>>,
    ) -> Result<(), TmpfsError> {
        self.entries
            .insert(DirEntry {
                parent,
                name,
                target,
            })
            .map(|_| ())
            .map_err(|_| TmpfsError::Enospc)
    }

    fn rollback_blocks(
        &mut self,
        inode_id: GenId<Inode<BLOCK_SIZE>>,
        allocated: &[Option<(usize, GenId<DataBlock<BLOCK_SIZE>>)>; MAX_DIRECT_BLOCKS],
        count: usize,
    ) {
        let slice = allocated.get(..count).unwrap_or(&[]);
        for item in slice.iter().flatten() {
            let (blk_idx, bid) = *item;
            if let Some(slot) = self
                .inodes
                .get_mut(inode_id)
                .and_then(|inode| inode.blocks.get_mut(blk_idx))
            {
                *slot = None;
            }
            if self.blocks.remove(bid).is_some() {
                self.used_bytes = self.used_bytes.saturating_sub(BLOCK_SIZE);
            }
        }
    }

    fn decrement_nlink_and_reap(&mut self, id: GenId<Inode<BLOCK_SIZE>>) {
        let remaining = if let Some(inode) = self.inodes.get_mut(id) {
            inode.nlink = inode.nlink.saturating_sub(1);
            inode.ctime = self.tick;
            inode.nlink
        } else {
            return;
        };
        if remaining == 0
            && let Some(inode) = self.inodes.remove(id)
        {
            for bid in inode.blocks.into_iter().flatten() {
                if self.blocks.remove(bid).is_some() {
                    self.used_bytes = self.used_bytes.saturating_sub(BLOCK_SIZE);
                }
            }
        }
    }

    fn is_ancestor_or_self(
        &self,
        candidate: GenId<Inode<BLOCK_SIZE>>,
        mut node: GenId<Inode<BLOCK_SIZE>>,
    ) -> bool {
        let mut steps = 0usize;
        while steps < MAX_INODES {
            if node == candidate {
                return true;
            }
            match self.inodes.get(node).and_then(|i| i.parent) {
                Some(p) => node = p,
                None => return false,
            }
            steps = steps.saturating_add(1);
        }
        false
    }

    fn resolve_path(
        &self,
        path: &str,
        follow_last: bool,
    ) -> Result<GenId<Inode<BLOCK_SIZE>>, TmpfsError> {
        let bytes = path.as_bytes();
        if bytes.is_empty() {
            return Err(TmpfsError::Enoent);
        }
        if bytes.contains(&0) {
            return Err(TmpfsError::Einval);
        }
        let trailing_slash = bytes.ends_with(b"/");
        let follow_final = follow_last || trailing_slash;
        let mut rem = FixedBytes::<MAX_PATH_BUF>::from_slice(bytes)?;
        let mut cur = self.root;
        let mut sym_depth = 0usize;

        while let Some(comp) = rem.take_component()? {
            // Verify current node is a directory BEFORE handling `.` or `..` components.
            self.ensure_dir(cur)?;
            let name = comp.as_bytes();
            if name == b"." {
                continue;
            }
            if name == b".." {
                cur = self
                    .inodes
                    .get(cur)
                    .and_then(|i| i.parent)
                    .unwrap_or(self.root);
                continue;
            }
            let (_, next_id) = self.find_entry(cur, name).ok_or(TmpfsError::Enoent)?;
            let next_inode = self.inodes.get(next_id).ok_or(TmpfsError::Enoent)?;
            let is_last = !rem.has_more_components();
            if next_inode.kind == FileKind::Symlink && (!is_last || follow_final) {
                if sym_depth >= MAX_SYMLINK_DEPTH {
                    return Err(TmpfsError::Eloop);
                }
                sym_depth = sym_depth.saturating_add(1);
                if next_inode.symlink_target.is_absolute() {
                    cur = self.root;
                }
                rem.prepend_onto(next_inode.symlink_target.as_bytes())?;
            } else {
                cur = next_id;
            }
        }
        if trailing_slash {
            self.ensure_dir(cur)?;
        }
        Ok(cur)
    }

    fn resolve_parent(&self, path: &str) -> Result<ParentLookup<BLOCK_SIZE>, TmpfsError> {
        let bytes = path.as_bytes();
        if bytes.is_empty() {
            return Err(TmpfsError::Enoent);
        }
        if bytes.contains(&0) {
            return Err(TmpfsError::Einval);
        }
        let trimmed = trim_trailing_slashes(bytes);
        if trimmed.is_empty() {
            return Err(TmpfsError::Eexist);
        }
        let (parent_bytes, leaf_bytes) = split_parent_leaf(trimmed)?;
        if leaf_bytes == b"." || leaf_bytes == b".." || leaf_bytes.is_empty() {
            return Err(TmpfsError::Einval);
        }
        let name = FixedBytes::<MAX_NAME_LEN>::from_slice(leaf_bytes)?;
        let parent = if parent_bytes.is_empty() {
            self.root
        } else {
            let parent_str = core::str::from_utf8(parent_bytes).map_err(|_| TmpfsError::Einval)?;
            self.resolve_path(parent_str, true)?
        };
        self.ensure_dir(parent)?;
        Ok(ParentLookup { parent, name })
    }
}

fn trim_trailing_slashes(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 {
        let prev = end.saturating_sub(1);
        if bytes.get(prev) == Some(&b'/') {
            end = prev;
        } else {
            break;
        }
    }
    bytes.get(..end).unwrap_or(&[])
}

fn split_parent_leaf(bytes: &[u8]) -> Result<(&[u8], &[u8]), TmpfsError> {
    let mut idx = bytes.len();
    while idx > 0 {
        let prev = idx.saturating_sub(1);
        if bytes.get(prev) == Some(&b'/') {
            let parent = bytes.get(..prev).unwrap_or(&[]);
            let leaf = bytes.get(idx..).unwrap_or(&[]);
            return Ok((parent, leaf));
        }
        idx = prev;
    }
    Ok((&[], bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
