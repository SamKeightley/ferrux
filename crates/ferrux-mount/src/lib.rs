#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, fixed-capacity VFS mount table.
//!
//! Supports filesystem mounts, `MS_BIND` bind mounts, `MS_REMOUNT` flag
//! updates with monotonic effective-flag propagation, `umount` with `EBUSY`
//! protection and `MNT_DETACH` lazy detachment, longest-prefix path
//! resolution, and deterministic FNV-1a state hashing.
//!
//! See [`root_mount`] for the unified [`RootMount`] adapter combining `MountTable` with
//! `ferrux-vfs`, `ferrux-ext2`, and `ferrux-initramfs`.

use ferrux_types::{DeterministicHasher, Errno};

pub mod root_mount;
pub use root_mount::{
    EXT2_FS_ID, INITRAMFS_FS_ID, RAMFS_FS_ID, ResolvedMount, RootFsKind, RootMount,
};

// Linux UAPI mount flags (`include/uapi/linux/mount.h`).
pub const MS_RDONLY: u32 = 1 << 0;
pub const MS_NOSUID: u32 = 1 << 1;
pub const MS_NODEV: u32 = 1 << 2;
pub const MS_NOEXEC: u32 = 1 << 3;
pub const MS_REMOUNT: u32 = 1 << 5;
pub const MS_BIND: u32 = 1 << 12;
pub const MS_REC: u32 = 1 << 14;

/// Bitmask of per-mount restriction flags propagated from bind sources.
pub const MS_PER_MOUNT_MASK: u32 = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;

/// Bitmask of non-`MS_RDONLY` security restriction flags inherited from a parent mount.
///
/// Per Linux VFS semantics, mounting a writable child filesystem under a read-only parent
/// does NOT inherit `MS_RDONLY` from the parent mount.
pub const MS_PARENT_INHERITED_MASK: u32 = MS_NOSUID | MS_NODEV | MS_NOEXEC;

/// Bitmask of all mount flags recognized by this crate.
pub const MS_KNOWN_MASK: u32 = MS_PER_MOUNT_MASK | MS_REMOUNT | MS_BIND | MS_REC;

/// Linux UAPI `umount2(2)` lazy-detach flag.
pub const MNT_DETACH: u32 = 2;

/// Unique identifier for a mount entry within a `MountTable`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MountId(pub u32);

/// Opaque identifier for a mounted filesystem / superblock instance.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FsId(pub u32);

/// Validated Linux VFS mount flag set.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct MountFlags(u32);

impl MountFlags {
    pub const EMPTY: Self = Self(0);

    /// Validates raw `MS_*` flag bits, rejecting unknown flags with `Errno::Einval`.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !MS_KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    /// Returns the raw bit representation.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns `true` if all bits in `mask` are set.
    #[must_use]
    pub const fn contains(self, mask: u32) -> bool {
        (self.0 & mask) == mask
    }

    /// Keeps only the per-mount security/policy flags (`MS_RDONLY`, `MS_NOSUID`,
    /// `MS_NODEV`, `MS_NOEXEC`).
    #[must_use]
    pub const fn per_mount(self) -> Self {
        Self(self.0 & MS_PER_MOUNT_MASK)
    }

    /// Merges two mount flag sets monotonically for effective enforcement.
    #[must_use]
    pub const fn merge_effective(self, inherited: Self) -> Self {
        Self((self.0 | inherited.0) & MS_PER_MOUNT_MASK)
    }

    /// Merges non-`MS_RDONLY` parent security flags without propagating parent `MS_RDONLY`
    /// onto an independent child mount.
    #[must_use]
    pub const fn merge_parent_effective(self, parent_eff: Self) -> Self {
        Self((self.0 | (parent_eff.0 & MS_PARENT_INHERITED_MASK)) & MS_PER_MOUNT_MASK)
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct MountEntry<const MAX_PATH: usize> {
    id: MountId,
    fs_id: FsId,
    parent_id: Option<MountId>,
    bind_source_id: Option<MountId>,
    target: [u8; MAX_PATH],
    target_len: usize,
    flags: MountFlags,
    effective_flags: MountFlags,
    ref_count: u32,
    detached: bool,
}

impl<const MAX_PATH: usize> MountEntry<MAX_PATH> {
    fn target_bytes(&self) -> &[u8] {
        self.target.get(..self.target_len).unwrap_or(&[])
    }

    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u32(self.id.0);
        h.write_u32(self.fs_id.0);
        match self.parent_id {
            None => h.write_u32(0),
            Some(p) => {
                h.write_u32(1);
                h.write_u32(p.0);
            }
        }
        match self.bind_source_id {
            None => h.write_u32(0),
            Some(b) => {
                h.write_u32(1);
                h.write_u32(b.0);
            }
        }
        h.write_u64(u64::try_from(self.target_len).unwrap_or(u64::MAX));
        h.write_bytes(self.target_bytes());
        h.write_u32(self.flags.raw());
        h.write_u32(self.effective_flags.raw());
        h.write_u32(self.ref_count);
        h.write_u32(u32::from(self.detached));
    }
}

/// Maximum internal scratch buffer size for canonicalizing lookup paths.
const CANON_SCRATCH_CAP: usize = 256;

/// Canonicalizes an absolute POSIX path into `out`, collapsing repeated `/`, resolving `.`
/// and `..` (clamped at `/`), and rejecting relative paths or embedded NUL (`\0`) bytes.
fn canonicalize_path(path: &str, out: &mut [u8]) -> Result<usize, Errno> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') || bytes.contains(&0) {
        return Err(Errno::Einval);
    }
    let Some(first_slot) = out.first_mut() else {
        return Err(Errno::Enametoolong);
    };
    *first_slot = b'/';
    let mut len: usize = 1;

    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if len > 1 {
                // Trim back to previous '/' (or root '/').
                let mut pos = len;
                while pos > 1 {
                    pos = pos.saturating_sub(1);
                    if out.get(pos) == Some(&b'/') {
                        break;
                    }
                }
                len = if pos == 0 { 1 } else { pos };
            }
            continue;
        }
        let comp_bytes = comp.as_bytes();
        let need_sep = usize::from(len > 1);
        let next_len = len
            .checked_add(need_sep)
            .and_then(|v| v.checked_add(comp_bytes.len()))
            .ok_or(Errno::Enametoolong)?;
        if next_len > out.len() {
            return Err(Errno::Enametoolong);
        }
        if need_sep == 1 {
            if let Some(slot) = out.get_mut(len) {
                *slot = b'/';
            }
            len = len.saturating_add(1);
        }
        let end = len
            .checked_add(comp_bytes.len())
            .ok_or(Errno::Enametoolong)?;
        if let Some(dst) = out.get_mut(len..end) {
            dst.copy_from_slice(comp_bytes);
        } else {
            return Err(Errno::Enametoolong);
        }
        len = end;
    }
    Ok(len)
}

/// Checks whether `mount_path` is a path-boundary prefix of canonical `full_path` bytes and
/// returns the byte offset of the relative remainder (without a leading slash).
fn match_mount_prefix_bytes(mount_path: &[u8], full: &[u8]) -> Option<usize> {
    if mount_path == b"/" {
        if full.first() == Some(&b'/') {
            return Some(1);
        }
        return None;
    }
    let mlen = mount_path.len();
    if full.get(..mlen)? != mount_path {
        return None;
    }
    match full.get(mlen) {
        None => Some(full.len()),
        Some(&b'/') => Some(mlen.saturating_add(1)),
        Some(_) => None,
    }
}

/// Checks whether `mount_path` is a path-boundary prefix of `full_path` and
/// returns the relative remainder (without a leading slash).
fn match_mount_prefix<'a>(mount_path: &[u8], full_path: &'a str) -> Option<&'a str> {
    let off = match_mount_prefix_bytes(mount_path, full_path.as_bytes())?;
    full_path.get(off..)
}

/// Deterministic, fixed-capacity VFS mount table.
#[derive(Debug)]
pub struct MountTable<const MAX_MOUNTS: usize, const MAX_PATH: usize> {
    entries: [Option<MountEntry<MAX_PATH>>; MAX_MOUNTS],
    len: usize,
    next_id: u32,
}

impl<const MAX_MOUNTS: usize, const MAX_PATH: usize> Default for MountTable<MAX_MOUNTS, MAX_PATH> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_MOUNTS: usize, const MAX_PATH: usize> MountTable<MAX_MOUNTS, MAX_PATH> {
    /// Creates an empty fixed-capacity mount table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_MOUNTS],
            len: 0,
            next_id: 1,
        }
    }

    /// Returns the number of occupied slots (including lazily detached entries
    /// still holding active references).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries are present in the table.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the maximum number of mount entries this table can hold.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_MOUNTS
    }

    fn alloc_id(&mut self) -> Result<MountId, Errno> {
        let id = MountId(self.next_id);
        self.next_id = self.next_id.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(id)
    }

    fn find_active_exact(&self, norm: &[u8]) -> Option<usize> {
        self.entries
            .iter()
            .position(|slot| matches!(slot, Some(e) if !e.detached && e.target_bytes() == norm))
    }

    fn find_by_id(&self, id: MountId) -> Option<usize> {
        self.entries
            .iter()
            .position(|slot| matches!(slot, Some(e) if e.id == id))
    }

    fn find_longest_prefix_index_bytes(&self, canon_path: &[u8]) -> Option<(usize, usize)> {
        let mut best: Option<(usize, usize)> = None;
        for (idx, slot) in self.entries.iter().enumerate() {
            let Some(entry) = slot.as_ref() else {
                continue;
            };
            if entry.detached {
                continue;
            }
            if match_mount_prefix_bytes(entry.target_bytes(), canon_path).is_some() {
                let mlen = entry.target_len;
                let replace = match best {
                    None => true,
                    Some((_, best_len)) => mlen > best_len,
                };
                if replace {
                    best = Some((idx, mlen));
                }
            }
        }
        best
    }

    fn insert_entry(
        &mut self,
        fs_id: FsId,
        norm: &[u8],
        parent_id: Option<MountId>,
        bind_source_id: Option<MountId>,
        flags: MountFlags,
        effective_flags: MountFlags,
    ) -> Result<MountId, Errno> {
        if norm.len() > MAX_PATH {
            return Err(Errno::Einval);
        }
        if self.find_active_exact(norm).is_some() {
            return Err(Errno::Ebusy);
        }
        let free_idx = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enomem)?;
        let id = self.alloc_id()?;
        let mut target_buf = [0u8; MAX_PATH];
        if let Some(dst) = target_buf.get_mut(..norm.len()) {
            dst.copy_from_slice(norm);
        }
        if let Some(slot) = self.entries.get_mut(free_idx) {
            *slot = Some(MountEntry {
                id,
                fs_id,
                parent_id,
                bind_source_id,
                target: target_buf,
                target_len: norm.len(),
                flags: flags.per_mount(),
                effective_flags: effective_flags.per_mount(),
                ref_count: 0,
                detached: false,
            });
            self.len = self.len.saturating_add(1);
        }
        Ok(id)
    }

    /// Mounts a new filesystem `fs_id` at `target`.
    ///
    /// Rejects `MS_REMOUNT` and `MS_BIND` (use [`Self::remount`] and
    /// [`Self::bind_mount`] respectively) with `Errno::Einval`.
    pub fn mount(
        &mut self,
        fs_id: FsId,
        target: &str,
        flags: MountFlags,
    ) -> Result<MountId, Errno> {
        if flags.contains(MS_REMOUNT) || flags.contains(MS_BIND) {
            return Err(Errno::Einval);
        }
        let mut canon_buf = [0u8; MAX_PATH];
        let canon_len = canonicalize_path(target, &mut canon_buf)?;
        let norm = canon_buf.get(..canon_len).ok_or(Errno::Einval)?;
        let (parent_id, parent_eff) = match self.find_longest_prefix_index_bytes(norm) {
            Some((pidx, _)) => match self.entries.get(pidx).and_then(Option::as_ref) {
                Some(parent) => (Some(parent.id), parent.effective_flags),
                None => (None, MountFlags::EMPTY),
            },
            None => (None, MountFlags::EMPTY),
        };
        let eff = flags.merge_parent_effective(parent_eff);
        self.insert_entry(fs_id, norm, parent_id, None, flags, eff)
    }

    /// Creates a bind mount at `target` referencing the active mount covering `source`.
    ///
    /// Effective flags inherit per-mount flags (including `MS_RDONLY`) from the bind source
    /// and non-`MS_RDONLY` security flags from the destination parent mount.
    pub fn bind_mount(
        &mut self,
        source: &str,
        target: &str,
        flags: MountFlags,
    ) -> Result<MountId, Errno> {
        if flags.contains(MS_REMOUNT) {
            return Err(Errno::Einval);
        }
        let mut src_buf = [0u8; CANON_SCRATCH_CAP];
        let src_len = canonicalize_path(source, &mut src_buf)?;
        let src_norm = src_buf.get(..src_len).ok_or(Errno::Einval)?;

        let mut dst_buf = [0u8; MAX_PATH];
        let dst_len = canonicalize_path(target, &mut dst_buf)?;
        let norm = dst_buf.get(..dst_len).ok_or(Errno::Einval)?;

        let (src_idx, _) = self
            .find_longest_prefix_index_bytes(src_norm)
            .ok_or(Errno::Enoent)?;
        let (src_id, src_fs, src_eff) = match self.entries.get(src_idx).and_then(Option::as_ref) {
            Some(src) => (src.id, src.fs_id, src.effective_flags),
            None => return Err(Errno::Enoent),
        };

        let (parent_id, parent_eff) = match self.find_longest_prefix_index_bytes(norm) {
            Some((pidx, _)) => match self.entries.get(pidx).and_then(Option::as_ref) {
                Some(parent) => (Some(parent.id), parent.effective_flags),
                None => (None, MountFlags::EMPTY),
            },
            None => (None, MountFlags::EMPTY),
        };

        let eff = flags
            .merge_effective(src_eff)
            .merge_parent_effective(parent_eff);
        self.insert_entry(src_fs, norm, parent_id, Some(src_id), flags, eff)
    }

    /// Updates the mount flags of an existing active mount at `target`.
    ///
    /// Requires `MS_REMOUNT` to be set in `flags`. Recomputes effective flags
    /// across the mount hierarchy and returns the updated effective flags.
    pub fn remount(&mut self, target: &str, flags: MountFlags) -> Result<MountFlags, Errno> {
        if !flags.contains(MS_REMOUNT) {
            return Err(Errno::Einval);
        }
        let mut canon_buf = [0u8; MAX_PATH];
        let canon_len = canonicalize_path(target, &mut canon_buf)?;
        let norm = canon_buf.get(..canon_len).ok_or(Errno::Einval)?;
        let idx = self.find_active_exact(norm).ok_or(Errno::Enoent)?;
        let target_id = {
            let entry = self
                .entries
                .get_mut(idx)
                .and_then(Option::as_mut)
                .ok_or(Errno::Enoent)?;
            entry.flags = flags.per_mount();
            entry.id
        };
        self.recompute_effective_flags();
        self.effective_flags_of(target_id)
    }

    /// Recomputes `effective_flags` for all entries to a fixed point so parent
    /// non-`MS_RDONLY` restrictions and bind-source flags propagate deterministically.
    fn recompute_effective_flags(&mut self) {
        let mut changed = true;
        let mut guard = 0usize;
        while changed && guard <= MAX_MOUNTS {
            changed = false;
            guard = guard.saturating_add(1);
            for idx in 0..MAX_MOUNTS {
                let (own, parent_id, bind_id, prev_eff) = match self.entries.get(idx) {
                    Some(Some(e)) => (e.flags, e.parent_id, e.bind_source_id, e.effective_flags),
                    _ => continue,
                };
                let mut eff = own;
                if let Some(pid) = parent_id
                    && let Some(pidx) = self.find_by_id(pid)
                    && let Some(Some(parent)) = self.entries.get(pidx)
                {
                    eff = eff.merge_parent_effective(parent.effective_flags);
                }
                if let Some(bid) = bind_id
                    && let Some(bidx) = self.find_by_id(bid)
                    && let Some(Some(src)) = self.entries.get(bidx)
                {
                    eff = eff.merge_effective(src.effective_flags);
                }
                if eff != prev_eff
                    && let Some(Some(entry)) = self.entries.get_mut(idx)
                {
                    entry.effective_flags = eff;
                    changed = true;
                }
            }
        }
    }

    /// Unmounts the active mount at `target`.
    ///
    /// With `flags == 0`, returns `Errno::Ebusy` if child mounts, active bind-mount
    /// dependents referencing `target` as their source, or active references exist.
    /// With `MNT_DETACH`, lazily detaches the mount (and its active descendants),
    /// immediately reclaiming any slots whose reference count is zero.
    pub fn umount(&mut self, target: &str, flags: u32) -> Result<(), Errno> {
        if (flags & !MNT_DETACH) != 0 {
            return Err(Errno::Einval);
        }
        let mut canon_buf = [0u8; MAX_PATH];
        let canon_len = canonicalize_path(target, &mut canon_buf)?;
        let norm = canon_buf.get(..canon_len).ok_or(Errno::Einval)?;
        let idx = self.find_active_exact(norm).ok_or(Errno::Enoent)?;
        let (target_id, ref_count) = match self.entries.get(idx).and_then(Option::as_ref) {
            Some(e) => (e.id, e.ref_count),
            None => return Err(Errno::Enoent),
        };
        let has_children = self
            .entries
            .iter()
            .flatten()
            .any(|e| !e.detached && e.parent_id == Some(target_id));
        let has_bind_dependents = self
            .entries
            .iter()
            .flatten()
            .any(|e| !e.detached && e.bind_source_id == Some(target_id));

        if (flags & MNT_DETACH) == 0 {
            if has_children || has_bind_dependents || ref_count > 0 {
                return Err(Errno::Ebusy);
            }
            if let Some(slot) = self.entries.get_mut(idx) {
                *slot = None;
                self.len = self.len.saturating_sub(1);
            }
            return Ok(());
        }

        // Lazy detach: mark target and all active descendants detached.
        let mut to_detach: [Option<MountId>; MAX_MOUNTS] = [None; MAX_MOUNTS];
        let mut count = 0usize;
        if let Some(slot) = to_detach.get_mut(count) {
            *slot = Some(target_id);
            count = count.saturating_add(1);
        }
        let mut cursor = 0usize;
        while cursor < count {
            let cur_id = to_detach.get(cursor).and_then(|x| *x);
            cursor = cursor.saturating_add(1);
            let Some(cid) = cur_id else {
                continue;
            };
            for entry in self.entries.iter().flatten() {
                if !entry.detached && entry.parent_id == Some(cid) {
                    let already = to_detach.iter().flatten().any(|&id| id == entry.id);
                    if !already && let Some(dst) = to_detach.get_mut(count) {
                        *dst = Some(entry.id);
                        count = count.saturating_add(1);
                    }
                }
            }
        }
        for slot in &mut self.entries {
            let should_detach = match slot.as_ref() {
                Some(e) => to_detach.iter().flatten().any(|&id| id == e.id),
                None => false,
            };
            if should_detach {
                let reclaim = match slot.as_mut() {
                    Some(e) => {
                        e.detached = true;
                        e.ref_count == 0
                    }
                    None => false,
                };
                if reclaim {
                    *slot = None;
                    self.len = self.len.saturating_sub(1);
                }
            }
        }
        Ok(())
    }

    /// Resolves `path` against all active mounts after canonicalizing `//`, `.`, and `..`
    /// and rejecting embedded NUL (`\0`) bytes, returning `(mount_id, relative_path)`.
    pub fn resolve<'a>(&self, path: &'a str) -> Result<(MountId, &'a str), Errno> {
        let mut canon_buf = [0u8; CANON_SCRATCH_CAP];
        let canon_len = canonicalize_path(path, &mut canon_buf)?;
        let canon = canon_buf.get(..canon_len).ok_or(Errno::Einval)?;
        let (idx, _) = self
            .find_longest_prefix_index_bytes(canon)
            .ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        let rel_off = match_mount_prefix_bytes(entry.target_bytes(), canon).ok_or(Errno::Enoent)?;
        let canon_rel = canon.get(rel_off..).unwrap_or(&[]);
        if canon_rel.is_empty() {
            return Ok((entry.id, ""));
        }
        if let Ok(canon_rel_str) = core::str::from_utf8(canon_rel) {
            // Trim trailing slashes from input when checking for a direct suffix borrow.
            let trimmed_in = path.trim_end_matches('/');
            if let Some(prefix) = trimmed_in.strip_suffix(canon_rel_str)
                && (prefix.is_empty() || prefix.ends_with('/'))
            {
                let start = prefix.len();
                if let Some(borrowed) = trimmed_in.get(start..) {
                    return Ok((entry.id, borrowed));
                }
            }
        }
        let rel = match_mount_prefix(entry.target_bytes(), path).unwrap_or("");
        Ok((entry.id, rel))
    }

    /// Canonicalizes `path` (resolving `//`, `.`, `..`, rejecting `\0`) and writes the
    /// canonical relative path under the matched mount into `out`.
    pub fn resolve_canonical(&self, path: &str, out: &mut [u8]) -> Result<(MountId, usize), Errno> {
        let mut canon_buf = [0u8; CANON_SCRATCH_CAP];
        let canon_len = canonicalize_path(path, &mut canon_buf)?;
        let canon = canon_buf.get(..canon_len).ok_or(Errno::Einval)?;
        let (idx, _) = self
            .find_longest_prefix_index_bytes(canon)
            .ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        let rel_off = match_mount_prefix_bytes(entry.target_bytes(), canon).ok_or(Errno::Enoent)?;
        let canon_rel = canon.get(rel_off..).unwrap_or(&[]);
        let dst = out.get_mut(..canon_rel.len()).ok_or(Errno::Enametoolong)?;
        dst.copy_from_slice(canon_rel);
        Ok((entry.id, canon_rel.len()))
    }

    /// Increments the active reference count for `id`.
    pub fn acquire_ref(&mut self, id: MountId) -> Result<u32, Errno> {
        let idx = self.find_by_id(id).ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        if entry.detached {
            return Err(Errno::Enoent);
        }
        let next = entry.ref_count.checked_add(1).ok_or(Errno::Eoverflow)?;
        entry.ref_count = next;
        Ok(next)
    }

    /// Decrements the active reference count for `id`, reclaiming the slot if
    /// it was lazily detached and reaches zero references.
    pub fn release_ref(&mut self, id: MountId) -> Result<u32, Errno> {
        let idx = self.find_by_id(id).ok_or(Errno::Enoent)?;
        let (next, reclaim) = {
            let entry = self
                .entries
                .get_mut(idx)
                .and_then(Option::as_mut)
                .ok_or(Errno::Enoent)?;
            let next = entry.ref_count.checked_sub(1).ok_or(Errno::Einval)?;
            entry.ref_count = next;
            (next, entry.detached && next == 0)
        };
        if reclaim && let Some(slot) = self.entries.get_mut(idx) {
            *slot = None;
            self.len = self.len.saturating_sub(1);
        }
        Ok(next)
    }

    /// Returns the effective merged flags for `id`.
    pub fn effective_flags_of(&self, id: MountId) -> Result<MountFlags, Errno> {
        let idx = self.find_by_id(id).ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        Ok(entry.effective_flags)
    }

    /// Returns the entry's own (unmerged) per-mount flags.
    pub fn own_flags_of(&self, id: MountId) -> Result<MountFlags, Errno> {
        let idx = self.find_by_id(id).ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        Ok(entry.flags)
    }

    /// Returns the filesystem ID backing `id`.
    pub fn fs_id_of(&self, id: MountId) -> Result<FsId, Errno> {
        let idx = self.find_by_id(id).ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        Ok(entry.fs_id)
    }

    /// Returns the bind source mount ID if `id` was created via `bind_mount`.
    pub fn bind_source_of(&self, id: MountId) -> Result<Option<MountId>, Errno> {
        let idx = self.find_by_id(id).ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        Ok(entry.bind_source_id)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the mount table state,
    /// iterating canonically by ascending `MountId`.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.next_id);
        h.write_u64(u64::try_from(self.len).unwrap_or(u64::MAX));

        let mut last_id: Option<u32> = None;
        loop {
            let mut next_entry: Option<&MountEntry<MAX_PATH>> = None;
            for entry in self.entries.iter().flatten() {
                let after_last = match last_id {
                    None => true,
                    Some(prev) => entry.id.0 > prev,
                };
                if after_last {
                    let take = match next_entry {
                        None => true,
                        Some(best) => entry.id.0 < best.id.0,
                    };
                    if take {
                        next_entry = Some(entry);
                    }
                }
            }
            let Some(entry) = next_entry else {
                break;
            };
            entry.write_hash(&mut h);
            last_id = Some(entry.id.0);
        }

        h.finish()
    }
}
