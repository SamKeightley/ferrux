//! Deterministic `kernfs` node backing store (`fs/kernfs/` fidelity).
//!
//! Provides a fixed-capacity, `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free
//! node tree supporting directories, read-only / read-write attribute files, and
//! symlinks with stable inode numbers, POSIX mode/permission checks, `active`
//! refcounting, and deterministic state hashing.

use ferrux_types::{DeterministicHasher, Errno};

use crate::{FixedText, MAX_ATTR_LEN, MAX_NAME_LEN, validate_entry_name};

/// Maximum number of `kernfs` nodes in a single [`KernfsTree`].
pub const MAX_KERNFS_NODES: usize = 64;

/// Maximum length of a `kernfs` symlink target path.
pub const MAX_KERNFS_LINK_LEN: usize = 64;

/// POSIX file type bits for [`KernfsStat::mode`].
pub const KERNFS_S_IFDIR: u32 = 0o040_000;
pub const KERNFS_S_IFREG: u32 = 0o100_000;
pub const KERNFS_S_IFLNK: u32 = 0o120_000;

/// Stable generational-free identifier of a node inside [`KernfsTree`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernfsId(pub usize);

/// Node payload kind mirroring Linux `KERNFS_DIR` / `KERNFS_FILE` / `KERNFS_LINK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernfsKind {
    Dir,
    Attr {
        value: FixedText<MAX_ATTR_LEN>,
        writable: bool,
    },
    Link {
        target: FixedText<MAX_KERNFS_LINK_LEN>,
    },
}

/// Deterministic `stat(2)` snapshot for a `kernfs` node.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct KernfsStat {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub size: u64,
}

/// Single node in [`KernfsTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernfsNode {
    pub id: KernfsId,
    pub ino: u64,
    pub parent: Option<KernfsId>,
    pub name: FixedText<MAX_NAME_LEN>,
    pub mode: u16,
    pub kind: KernfsKind,
    pub active_refs: u32,
}

impl KernfsNode {
    /// Returns the POSIX `stat` snapshot for this node.
    #[must_use]
    pub fn stat(&self, child_dirs: u32) -> KernfsStat {
        let perm = u32::from(self.mode & 0o777);
        match &self.kind {
            KernfsKind::Dir => KernfsStat {
                ino: self.ino,
                mode: KERNFS_S_IFDIR | perm,
                nlink: 2u32.saturating_add(child_dirs),
                size: 0,
            },
            KernfsKind::Attr { value, .. } => KernfsStat {
                ino: self.ino,
                mode: KERNFS_S_IFREG | perm,
                nlink: 1,
                size: u64::try_from(value.len()).unwrap_or(0),
            },
            KernfsKind::Link { target } => KernfsStat {
                ino: self.ino,
                mode: KERNFS_S_IFLNK | perm,
                nlink: 1,
                size: u64::try_from(target.len()).unwrap_or(0),
            },
        }
    }
}

/// Bounded deterministic `kernfs` hierarchy anchored at `KernfsId(0)` (`/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernfsTree {
    nodes: [Option<KernfsNode>; MAX_KERNFS_NODES],
    len: usize,
    next_ino: u64,
}

impl Default for KernfsTree {
    fn default() -> Self {
        Self::new()
    }
}

impl KernfsTree {
    /// Creates a new `kernfs` tree containing only the root directory (`ino = 1`).
    #[must_use]
    pub fn new() -> Self {
        let mut nodes = [const { None }; MAX_KERNFS_NODES];
        if let Some(slot) = nodes.get_mut(0) {
            *slot = Some(KernfsNode {
                id: KernfsId(0),
                ino: 1,
                parent: None,
                name: FixedText::empty(),
                mode: 0o755,
                kind: KernfsKind::Dir,
                active_refs: 0,
            });
        }
        Self {
            nodes,
            len: 1,
            next_ino: 2,
        }
    }

    #[must_use]
    pub const fn root(&self) -> KernfsId {
        KernfsId(0)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn get(&self, id: KernfsId) -> Option<&KernfsNode> {
        self.nodes.get(id.0).and_then(Option::as_ref)
    }

    fn alloc_slot(&mut self) -> Result<usize, Errno> {
        for (idx, slot) in self.nodes.iter().enumerate() {
            if slot.is_none() {
                return Ok(idx);
            }
        }
        Err(Errno::Enospc)
    }

    fn insert_node(
        &mut self,
        parent: KernfsId,
        name: &str,
        mode: u16,
        kind: KernfsKind,
    ) -> Result<KernfsId, Errno> {
        let parent_node = self.get(parent).ok_or(Errno::Enoent)?;
        if !matches!(parent_node.kind, KernfsKind::Dir) {
            return Err(Errno::Enotdir);
        }
        let validated = validate_entry_name(name)?;
        if self.find_child(parent, validated.as_str()).is_some() {
            return Err(Errno::Eexist);
        }
        let idx = self.alloc_slot()?;
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        let id = KernfsId(idx);
        if let Some(slot) = self.nodes.get_mut(idx) {
            *slot = Some(KernfsNode {
                id,
                ino,
                parent: Some(parent),
                name: validated,
                mode: mode & 0o777,
                kind,
                active_refs: 0,
            });
            self.len = self.len.saturating_add(1);
        }
        Ok(id)
    }

    /// Creates a child directory under `parent`.
    pub fn create_dir(&mut self, parent: KernfsId, name: &str, mode: u16) -> Result<KernfsId, Errno> {
        self.insert_node(parent, name, mode, KernfsKind::Dir)
    }

    /// Creates an attribute file under `parent`.
    ///
    /// When `writable` is `false`, any write bits (`0o222`) are cleared from `mode`.
    pub fn create_attr(
        &mut self,
        parent: KernfsId,
        name: &str,
        mode: u16,
        initial: &str,
        writable: bool,
    ) -> Result<KernfsId, Errno> {
        let value = FixedText::try_from_str(initial)?;
        let effective_mode = if writable { mode } else { mode & !0o222 };
        self.insert_node(
            parent,
            name,
            effective_mode,
            KernfsKind::Attr { value, writable },
        )
    }

    /// Creates a symbolic link under `parent`.
    pub fn create_link(
        &mut self,
        parent: KernfsId,
        name: &str,
        target: &str,
    ) -> Result<KernfsId, Errno> {
        if target.is_empty() {
            return Err(Errno::Einval);
        }
        let target_text = FixedText::try_from_str(target)?;
        self.insert_node(
            parent,
            name,
            0o777,
            KernfsKind::Link {
                target: target_text,
            },
        )
    }

    /// Removes a non-root node if it is not busy (`active_refs == 0`) and has no children.
    pub fn remove_node(&mut self, id: KernfsId) -> Result<(), Errno> {
        if id.0 == 0 {
            return Err(Errno::Ebusy);
        }
        let node = self.get(id).ok_or(Errno::Enoent)?;
        if node.active_refs > 0 {
            return Err(Errno::Ebusy);
        }
        if matches!(node.kind, KernfsKind::Dir) {
            let has_child = self
                .nodes
                .iter()
                .flatten()
                .any(|n| n.parent == Some(id));
            if has_child {
                return Err(Errno::Ebusy);
            }
        }
        if let Some(slot) = self.nodes.get_mut(id.0) {
            *slot = None;
            self.len = self.len.saturating_sub(1);
        }
        Ok(())
    }

    /// Finds a direct child of `parent` by exact name.
    #[must_use]
    pub fn find_child(&self, parent: KernfsId, name: &str) -> Option<KernfsId> {
        self.nodes
            .iter()
            .flatten()
            .find(|n| n.parent == Some(parent) && n.name.as_str() == name)
            .map(|n| n.id)
    }

    /// Resolves a relative or `/sys/`-prefixed path with `.` / `..` handling.
    pub fn lookup_path(&self, path: &str) -> Result<KernfsId, Errno> {
        if path.contains('\0') {
            return Err(Errno::Einval);
        }
        let trimmed = path
            .strip_prefix("/sys/")
            .or_else(|| path.strip_prefix("/sys"))
            .or_else(|| path.strip_prefix('/'))
            .unwrap_or(path);
        let mut current = self.root();
        for comp in trimmed.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                if let Some(node) = self.get(current) {
                    current = node.parent.unwrap_or(self.root());
                }
                continue;
            }
            let node = self.get(current).ok_or(Errno::Enoent)?;
            if !matches!(node.kind, KernfsKind::Dir) {
                return Err(Errno::Enotdir);
            }
            current = self.find_child(current, comp).ok_or(Errno::Enoent)?;
        }
        Ok(current)
    }

    /// Returns POSIX `stat` metadata for `id`.
    pub fn stat(&self, id: KernfsId) -> Result<KernfsStat, Errno> {
        let node = self.get(id).ok_or(Errno::Enoent)?;
        let child_dirs = if matches!(node.kind, KernfsKind::Dir) {
            let count = self
                .nodes
                .iter()
                .flatten()
                .filter(|n| n.parent == Some(id) && matches!(n.kind, KernfsKind::Dir))
                .count();
            u32::try_from(count).unwrap_or(u32::MAX)
        } else {
            0
        };
        Ok(node.stat(child_dirs))
    }

    /// Increments the active reference count on `id` (prevents removal while open).
    pub fn get_active(&mut self, id: KernfsId) -> Result<(), Errno> {
        let node = self
            .nodes
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        node.active_refs = node.active_refs.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Decrements the active reference count on `id`.
    pub fn put_active(&mut self, id: KernfsId) -> Result<(), Errno> {
        let node = self
            .nodes
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        node.active_refs = node.active_refs.saturating_sub(1);
        Ok(())
    }

    /// Reads an attribute value starting at `offset` into `out`.
    pub fn read_attr(&self, id: KernfsId, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let node = self.get(id).ok_or(Errno::Enoent)?;
        let bytes = match &node.kind {
            KernfsKind::Attr { value, .. } => value.as_bytes(),
            KernfsKind::Dir => return Err(Errno::Eisdir),
            KernfsKind::Link { .. } => return Err(Errno::Einval),
        };
        if offset >= bytes.len() || out.is_empty() {
            return Ok(0);
        }
        let avail = bytes.len().saturating_sub(offset).min(out.len());
        let end = offset.saturating_add(avail);
        if let (Some(src), Some(dst)) = (bytes.get(offset..end), out.get_mut(..avail)) {
            dst.copy_from_slice(src);
            Ok(avail)
        } else {
            Ok(0)
        }
    }

    /// Writes a new attribute value, rejecting read-only attributes with [`Errno::Eacces`].
    pub fn write_attr(&mut self, id: KernfsId, data: &str) -> Result<usize, Errno> {
        let node = self
            .nodes
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        let (value, writable) = match &mut node.kind {
            KernfsKind::Attr { value, writable } => (value, *writable),
            KernfsKind::Dir => return Err(Errno::Eisdir),
            KernfsKind::Link { .. } => return Err(Errno::Einval),
        };
        if !writable || (node.mode & 0o222) == 0 {
            return Err(Errno::Eacces);
        }
        value.set(data)?;
        Ok(data.len())
    }

    /// Returns the target string of a symlink node.
    pub fn read_link(&self, id: KernfsId) -> Result<&str, Errno> {
        let node = self.get(id).ok_or(Errno::Enoent)?;
        match &node.kind {
            KernfsKind::Link { target } => Ok(target.as_str()),
            _ => Err(Errno::Einval),
        }
    }

    /// Verifies structural invariants across all live `kernfs` nodes.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut observed = 0usize;
        for (idx, slot) in self.nodes.iter().enumerate() {
            if let Some(node) = slot {
                observed = observed.saturating_add(1);
                if node.id.0 != idx {
                    return Err(Errno::Einval);
                }
                if idx == 0 {
                    if node.parent.is_some() || !matches!(node.kind, KernfsKind::Dir) {
                        return Err(Errno::Einval);
                    }
                } else {
                    let parent = node.parent.ok_or(Errno::Einval)?;
                    let parent_node = self.get(parent).ok_or(Errno::Eio)?;
                    if !matches!(parent_node.kind, KernfsKind::Dir) {
                        return Err(Errno::Enotdir);
                    }
                }
            }
        }
        if observed != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Folds the entire `kernfs` tree into a `DeterministicHasher`.
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));
        hasher.write_u64(self.next_ino);
        for (idx, slot) in self.nodes.iter().enumerate() {
            if let Some(node) = slot {
                hasher.write_u32(u32::try_from(idx).unwrap_or(0));
                hasher.write_u64(node.ino);
                hasher.write_u32(u32::from(node.mode));
                hasher.write_u32(node.active_refs);
                node.name.hash_into(hasher);
                match &node.kind {
                    KernfsKind::Dir => hasher.write_u32(1),
                    KernfsKind::Attr { value, writable } => {
                        hasher.write_u32(2);
                        hasher.write_u32(u32::from(*writable));
                        value.hash_into(hasher);
                    }
                    KernfsKind::Link { target } => {
                        hasher.write_u32(3);
                        target.hash_into(hasher);
                    }
                }
            }
        }
    }
}
