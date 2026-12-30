//! Deterministic, fixed-capacity advisory file locking subsystem for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - Whole-file BSD `flock(2)` locks (`LOCK_SH`, `LOCK_EX`, `LOCK_UN`, `LOCK_NB`) keyed by open file
//!   description identifier ([`OfdId`]).
//! - POSIX `fcntl(2)` byte-range locks (`F_RDLCK`, `F_WRLCK`, `F_UNLCK`, `F_GETLK`, `F_SETLK`)
//!   keyed by `(InodeId, Pid)` with overlap conflict detection, range splitting, adjacent
//!   coalescing, and owner close cleanup.
//! - Deterministic [`FlockTable::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Pid};

/// Linux `flock(2)` shared lock flag.
pub const LOCK_SH: u32 = 1;
/// Linux `flock(2)` exclusive lock flag.
pub const LOCK_EX: u32 = 2;
/// Linux `flock(2)` non-blocking flag.
pub const LOCK_NB: u32 = 4;
/// Linux `flock(2)` unlock flag.
pub const LOCK_UN: u32 = 8;

const LOCK_VALID_MASK: u32 = LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN;

/// Linux `fcntl(2)` `F_GETLK` command.
pub const F_GETLK: u32 = 5;
/// Linux `fcntl(2)` `F_SETLK` command.
pub const F_SETLK: u32 = 6;
/// Linux `fcntl(2)` `F_SETLKW` command.
pub const F_SETLKW: u32 = 7;

/// Linux `fcntl(2)` read (shared) byte-range lock type.
pub const F_RDLCK: u16 = 0;
/// Linux `fcntl(2)` write (exclusive) byte-range lock type.
pub const F_WRLCK: u16 = 1;
/// Linux `fcntl(2)` unlock byte-range lock type.
pub const F_UNLCK: u16 = 2;

/// Linux `EWOULDBLOCK` error code (`EWOULDBLOCK == EAGAIN == 11`).
pub const EWOULDBLOCK: Errno = Errno::Eagain;

/// Default maximum number of concurrent BSD `flock` entries.
pub const DEFAULT_MAX_FLOCKS: usize = 64;
/// Default maximum number of concurrent POSIX byte-range lock entries.
pub const DEFAULT_MAX_POSIX_LOCKS: usize = 128;

/// Canonical inode identifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InodeId(pub u64);

/// Open file description (OFD) identifier used to key BSD `flock(2)` locks.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OfdId(pub u64);

/// Held lock mode for both BSD `flock` and POSIX byte-range locks.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LockKind {
    Shared,
    Exclusive,
}

impl LockKind {
    /// Returns `true` if two held lock modes conflict with each other.
    #[must_use]
    pub const fn conflicts_with(self, other: Self) -> bool {
        matches!((self, other), (Self::Exclusive, _) | (_, Self::Exclusive))
    }

    /// Converts this held lock mode into its POSIX `PosixLockType` equivalent.
    #[must_use]
    pub const fn to_posix(self) -> PosixLockType {
        match self {
            Self::Shared => PosixLockType::Read,
            Self::Exclusive => PosixLockType::Write,
        }
    }

    const fn tag(self) -> u32 {
        match self {
            Self::Shared => 1,
            Self::Exclusive => 2,
        }
    }
}

/// POSIX `fcntl(2)` lock type (`F_RDLCK`, `F_WRLCK`, `F_UNLCK`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PosixLockType {
    Read,
    Write,
    Unlock,
}

impl PosixLockType {
    /// Decodes a raw Linux `l_type` constant, rejecting unknown values with [`Errno::Einval`].
    pub const fn from_raw(raw: u16) -> Result<Self, Errno> {
        match raw {
            F_RDLCK => Ok(Self::Read),
            F_WRLCK => Ok(Self::Write),
            F_UNLCK => Ok(Self::Unlock),
            _ => Err(Errno::Einval),
        }
    }

    /// Encodes this lock type as a raw Linux `l_type` constant.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        match self {
            Self::Read => F_RDLCK,
            Self::Write => F_WRLCK,
            Self::Unlock => F_UNLCK,
        }
    }

    /// Converts `Read`/`Write` into [`LockKind`], returning `None` for `Unlock`.
    #[must_use]
    pub const fn to_kind(self) -> Option<LockKind> {
        match self {
            Self::Read => Some(LockKind::Shared),
            Self::Write => Some(LockKind::Exclusive),
            Self::Unlock => None,
        }
    }
}

/// Half-open byte range `[start, end)` for POSIX advisory locks.
///
/// `end == u64::MAX` represents an unbounded range through EOF (matching `l_len == 0` in POSIX).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    /// Constructs a validated half-open range `[start, end)` where `start < end`.
    pub const fn new(start: u64, end: u64) -> Result<Self, Errno> {
        if start >= end {
            return Err(Errno::Einval);
        }
        Ok(Self { start, end })
    }

    /// Constructs a range from POSIX `(start, len)` where `len == 0` means to EOF (`u64::MAX`).
    pub const fn from_start_len(start: u64, len: u64) -> Result<Self, Errno> {
        let end = if len == 0 {
            u64::MAX
        } else {
            match start.checked_add(len) {
                Some(v) => v,
                None => return Err(Errno::Eoverflow),
            }
        };
        Self::new(start, end)
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Returns `true` if `self` and `other` overlap or touch at a boundary.
    #[must_use]
    pub const fn adjacent_or_overlapping(self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }
}

/// POSIX `fcntl(2)` lock request or conflict report (`struct flock` equivalent).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PosixLock {
    pub lock_type: PosixLockType,
    pub range: ByteRange,
    pub owner: Pid,
}

impl PosixLock {
    /// Creates a new POSIX lock descriptor.
    #[must_use]
    pub const fn new(lock_type: PosixLockType, range: ByteRange, owner: Pid) -> Self {
        Self {
            lock_type,
            range,
            owner,
        }
    }
}

/// Active whole-file BSD `flock(2)` table entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FlockEntry {
    pub inode: InodeId,
    pub ofd: OfdId,
    pub kind: LockKind,
}

/// Active POSIX `fcntl(2)` byte-range lock table entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PosixLockEntry {
    pub inode: InodeId,
    pub owner: Pid,
    pub kind: LockKind,
    pub range: ByteRange,
}

impl PosixLockEntry {
    const fn canonical_key(&self) -> (u64, u32, u64, u64) {
        (self.inode.0, self.owner.0, self.range.start, self.range.end)
    }
}

/// Fixed-capacity, deterministic advisory file lock table.
#[derive(Debug)]
pub struct FlockTable<
    const MAX_FLOCKS: usize = DEFAULT_MAX_FLOCKS,
    const MAX_POSIX: usize = DEFAULT_MAX_POSIX_LOCKS,
> {
    flocks: [Option<FlockEntry>; MAX_FLOCKS],
    flock_len: usize,
    posix: [Option<PosixLockEntry>; MAX_POSIX],
    posix_len: usize,
}

impl<const MAX_FLOCKS: usize, const MAX_POSIX: usize> Default
    for FlockTable<MAX_FLOCKS, MAX_POSIX>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FLOCKS: usize, const MAX_POSIX: usize> FlockTable<MAX_FLOCKS, MAX_POSIX> {
    /// Creates an empty advisory lock table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flocks: [None; MAX_FLOCKS],
            flock_len: 0,
            posix: [None; MAX_POSIX],
            posix_len: 0,
        }
    }

    /// Number of active whole-file BSD `flock` entries.
    #[must_use]
    pub const fn flock_count(&self) -> usize {
        self.flock_len
    }

    /// Number of active POSIX byte-range lock entries.
    #[must_use]
    pub const fn posix_lock_count(&self) -> usize {
        self.posix_len
    }

    /// Looks up the BSD `flock` currently held by `(inode, ofd)`.
    #[must_use]
    pub fn flock_for(&self, inode: InodeId, ofd: OfdId) -> Option<LockKind> {
        self.flocks
            .iter()
            .flatten()
            .find(|e| e.inode == inode && e.ofd == ofd)
            .map(|e| e.kind)
    }

    /// Applies a BSD `flock(2)` operation (`LOCK_SH`, `LOCK_EX`, `LOCK_UN`, optional `LOCK_NB`).
    ///
    /// - Conflicting locks return [`EWOULDBLOCK`] (i.e. `Errno::Eagain`).
    /// - Same-`ofd` re-locks upgrade or downgrade atomically (checking conflicts against other
    ///   OFDs on the same inode).
    /// - `LOCK_UN` is idempotent and releases only the lock held by `(inode, ofd)`.
    pub fn flock(&mut self, inode: InodeId, ofd: OfdId, op: u32) -> Result<(), Errno> {
        if (op & !LOCK_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let action = op & !LOCK_NB;
        let requested = match action {
            LOCK_SH => LockKind::Shared,
            LOCK_EX => LockKind::Exclusive,
            LOCK_UN => {
                self.remove_flock(inode, ofd);
                return Ok(());
            }
            _ => return Err(Errno::Einval),
        };

        for entry in self.flocks.iter().flatten() {
            if entry.inode == inode && entry.ofd != ofd && entry.kind.conflicts_with(requested) {
                return Err(EWOULDBLOCK);
            }
        }

        // Update existing entry for (inode, ofd) in place (upgrade/downgrade).
        for slot in &mut self.flocks {
            if let Some(entry) = slot
                && entry.inode == inode
                && entry.ofd == ofd
            {
                entry.kind = requested;
                return Ok(());
            }
        }

        // Insert into the lowest free slot.
        for slot in &mut self.flocks {
            if slot.is_none() {
                *slot = Some(FlockEntry {
                    inode,
                    ofd,
                    kind: requested,
                });
                self.flock_len = self.flock_len.saturating_add(1);
                return Ok(());
            }
        }

        Err(Errno::Enomem)
    }

    /// Releases all BSD `flock` entries held by `ofd` (called when an open file description closes).
    pub fn flock_release_ofd(&mut self, ofd: OfdId) -> usize {
        let mut removed: usize = 0;
        for slot in &mut self.flocks {
            if let Some(entry) = slot
                && entry.ofd == ofd
            {
                *slot = None;
                self.flock_len = self.flock_len.saturating_sub(1);
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    fn remove_flock(&mut self, inode: InodeId, ofd: OfdId) {
        for slot in &mut self.flocks {
            if let Some(entry) = slot
                && entry.inode == inode
                && entry.ofd == ofd
            {
                *slot = None;
                self.flock_len = self.flock_len.saturating_sub(1);
                return;
            }
        }
    }

    /// Implements POSIX `fcntl(F_GETLK)` without mutating the lock table.
    ///
    /// Returns the first conflicting lock (ordered canonically) held by a different owner, or a
    /// copy of `req` with `lock_type == PosixLockType::Unlock` if no conflict exists.
    pub fn fcntl_getlk(&self, inode: InodeId, req: &PosixLock) -> Result<PosixLock, Errno> {
        let req_kind = req.lock_type.to_kind().ok_or(Errno::Einval)?;
        let _ = ByteRange::new(req.range.start, req.range.end)?;

        for entry in self.posix.iter().flatten() {
            if entry.inode == inode
                && entry.owner != req.owner
                && entry.range.overlaps(req.range)
                && entry.kind.conflicts_with(req_kind)
            {
                return Ok(PosixLock::new(
                    entry.kind.to_posix(),
                    entry.range,
                    entry.owner,
                ));
            }
        }

        Ok(PosixLock::new(PosixLockType::Unlock, req.range, req.owner))
    }

    /// Implements POSIX `fcntl(F_SETLK)` atomically with range splitting and adjacent coalescing.
    ///
    /// Returns [`EWOULDBLOCK`] if another owner holds a conflicting overlapping range, or
    /// [`Errno::Enomem`] if the resulting entry set would exceed `MAX_POSIX`. On error, the table
    /// is left unmodified.
    pub fn fcntl_setlk(&mut self, inode: InodeId, req: &PosixLock) -> Result<(), Errno> {
        let _ = ByteRange::new(req.range.start, req.range.end)?;

        if let Some(req_kind) = req.lock_type.to_kind() {
            for entry in self.posix.iter().flatten() {
                if entry.inode == inode
                    && entry.owner != req.owner
                    && entry.range.overlaps(req.range)
                    && entry.kind.conflicts_with(req_kind)
                {
                    return Err(EWOULDBLOCK);
                }
            }
        }

        let mut next: [Option<PosixLockEntry>; MAX_POSIX] = [None; MAX_POSIX];
        let mut next_len: usize = 0;

        // Copy unaffected entries and subtract req.range from same-(inode, owner) entries.
        for entry in self.posix.iter().flatten() {
            if entry.inode != inode || entry.owner != req.owner || !entry.range.overlaps(req.range)
            {
                push_entry(&mut next, &mut next_len, *entry)?;
                continue;
            }

            // Left remnant: [entry.start, req.start)
            if entry.range.start < req.range.start {
                let left = PosixLockEntry {
                    inode: entry.inode,
                    owner: entry.owner,
                    kind: entry.kind,
                    range: ByteRange {
                        start: entry.range.start,
                        end: req.range.start,
                    },
                };
                push_entry(&mut next, &mut next_len, left)?;
            }

            // Right remnant: [req.end, entry.end)
            if entry.range.end > req.range.end {
                let right = PosixLockEntry {
                    inode: entry.inode,
                    owner: entry.owner,
                    kind: entry.kind,
                    range: ByteRange {
                        start: req.range.end,
                        end: entry.range.end,
                    },
                };
                push_entry(&mut next, &mut next_len, right)?;
            }
        }

        if let Some(req_kind) = req.lock_type.to_kind() {
            let new_entry = PosixLockEntry {
                inode,
                owner: req.owner,
                kind: req_kind,
                range: req.range,
            };
            push_entry(&mut next, &mut next_len, new_entry)?;
        }

        sort_entries(&mut next, next_len);
        coalesce_entries(&mut next, &mut next_len);

        self.posix = next;
        self.posix_len = next_len;
        Ok(())
    }

    /// Dispatches a POSIX `fcntl(2)` command (`F_GETLK` or `F_SETLK`).
    pub fn fcntl_cmd(
        &mut self,
        inode: InodeId,
        cmd: u32,
        req: &PosixLock,
    ) -> Result<PosixLock, Errno> {
        match cmd {
            F_GETLK => self.fcntl_getlk(inode, req),
            F_SETLK => {
                self.fcntl_setlk(inode, req)?;
                Ok(*req)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Removes all POSIX byte-range locks held by `(inode, owner)` (POSIX close semantics).
    pub fn release_owner_inode(&mut self, inode: InodeId, owner: Pid) -> usize {
        self.retain_posix(|e| !(e.inode == inode && e.owner == owner))
    }

    /// Removes all POSIX byte-range locks held by `owner` across all inodes (process exit cleanup).
    pub fn release_owner(&mut self, owner: Pid) -> usize {
        self.retain_posix(|e| e.owner != owner)
    }

    fn retain_posix<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&PosixLockEntry) -> bool,
    {
        let mut next: [Option<PosixLockEntry>; MAX_POSIX] = [None; MAX_POSIX];
        let mut next_len: usize = 0;
        let mut removed: usize = 0;

        for entry in self.posix.iter().flatten() {
            if keep(entry) {
                if let Some(slot) = next.get_mut(next_len) {
                    *slot = Some(*entry);
                    next_len = next_len.saturating_add(1);
                }
            } else {
                removed = removed.saturating_add(1);
            }
        }

        self.posix = next;
        self.posix_len = next_len;
        removed
    }

    /// Iterates over all active POSIX byte-range lock entries in canonical sorted order.
    pub fn posix_locks(&self) -> impl Iterator<Item = &PosixLockEntry> {
        self.posix.iter().flatten()
    }

    /// Hashes the entire lock table state deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        let mut sorted_flocks: [Option<FlockEntry>; MAX_FLOCKS] = [None; MAX_FLOCKS];
        let mut f_len: usize = 0;
        for entry in self.flocks.iter().flatten() {
            if let Some(slot) = sorted_flocks.get_mut(f_len) {
                *slot = Some(*entry);
                f_len = f_len.saturating_add(1);
            }
        }
        sort_flocks(&mut sorted_flocks, f_len);

        hasher.write_u64(f_len as u64);
        for entry in sorted_flocks.iter().flatten() {
            hasher.write_u64(entry.inode.0);
            hasher.write_u64(entry.ofd.0);
            hasher.write_u32(entry.kind.tag());
        }

        hasher.write_u64(self.posix_len as u64);
        for entry in self.posix.iter().flatten() {
            hasher.write_u64(entry.inode.0);
            hasher.write_u32(entry.owner.0);
            hasher.write_u32(entry.kind.tag());
            hasher.write_u64(entry.range.start);
            hasher.write_u64(entry.range.end);
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit deterministic hash of the current state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

fn push_entry<const N: usize>(
    buf: &mut [Option<PosixLockEntry>; N],
    len: &mut usize,
    entry: PosixLockEntry,
) -> Result<(), Errno> {
    let slot = buf.get_mut(*len).ok_or(Errno::Enomem)?;
    *slot = Some(entry);
    *len = len.saturating_add(1);
    Ok(())
}

fn sort_flocks<const N: usize>(buf: &mut [Option<FlockEntry>; N], len: usize) {
    let mut i: usize = 1;
    while i < len {
        let mut j = i;
        while j > 0 {
            let prev_idx = j.saturating_sub(1);
            let should_swap = match (buf.get(prev_idx), buf.get(j)) {
                (Some(Some(a)), Some(Some(b))) => (a.inode.0, a.ofd.0) > (b.inode.0, b.ofd.0),
                _ => false,
            };
            if should_swap {
                buf.swap(prev_idx, j);
                j = prev_idx;
            } else {
                break;
            }
        }
        i = i.saturating_add(1);
    }
}

fn sort_entries<const N: usize>(buf: &mut [Option<PosixLockEntry>; N], len: usize) {
    let mut i: usize = 1;
    while i < len {
        let mut j = i;
        while j > 0 {
            let prev_idx = j.saturating_sub(1);
            let should_swap = match (buf.get(prev_idx), buf.get(j)) {
                (Some(Some(a)), Some(Some(b))) => a.canonical_key() > b.canonical_key(),
                _ => false,
            };
            if should_swap {
                buf.swap(prev_idx, j);
                j = prev_idx;
            } else {
                break;
            }
        }
        i = i.saturating_add(1);
    }
}

fn coalesce_entries<const N: usize>(buf: &mut [Option<PosixLockEntry>; N], len: &mut usize) {
    if *len <= 1 {
        return;
    }

    let mut write_idx: usize = 0;
    let mut read_idx: usize = 1;

    while read_idx < *len {
        let merged = match (buf.get(write_idx), buf.get(read_idx)) {
            (Some(Some(prev)), Some(Some(cur)))
                if prev.inode == cur.inode
                    && prev.owner == cur.owner
                    && prev.kind == cur.kind
                    && prev.range.adjacent_or_overlapping(cur.range) =>
            {
                Some(PosixLockEntry {
                    inode: prev.inode,
                    owner: prev.owner,
                    kind: prev.kind,
                    range: ByteRange {
                        start: prev.range.start.min(cur.range.start),
                        end: prev.range.end.max(cur.range.end),
                    },
                })
            }
            _ => None,
        };

        if let Some(m) = merged {
            if let Some(slot) = buf.get_mut(write_idx) {
                *slot = Some(m);
            }
        } else {
            write_idx = write_idx.saturating_add(1);
            if write_idx != read_idx {
                let val = buf.get(read_idx).copied().flatten();
                if let Some(slot) = buf.get_mut(write_idx) {
                    *slot = val;
                }
            }
        }

        read_idx = read_idx.saturating_add(1);
    }

    let new_len = write_idx.saturating_add(1);
    let mut clear_idx = new_len;
    while clear_idx < *len {
        if let Some(slot) = buf.get_mut(clear_idx) {
            *slot = None;
        }
        clear_idx = clear_idx.saturating_add(1);
    }
    *len = new_len;
}
