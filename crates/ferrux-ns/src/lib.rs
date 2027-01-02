//! Deterministic Linux namespaces subsystem model for Ferrux.
//!
//! This crate provides a `#![no_std]`, `#![forbid(unsafe_code)]`, fixed-capacity
//! model of Linux namespaces covering:
//! - All eight namespace kinds ([`NsKind`]): `Mount`, `Uts`, `Ipc`, `User`, `Pid`,
//!   `Net`, `Cgroup`, and `Time`.
//! - Per-task [`NamespaceSet`] handles and a fixed-capacity [`NamespaceTable`]
//!   with atomic `clone`, `unshare`, and `setns` semantics, reference counting,
//!   and configurable nesting depth limits.
//! - User namespace UID/GID [`IdMap`] tables with forward (inside -> outside) and
//!   reverse (outside -> inside) translation, overlap detection, overflow checks,
//!   one-shot write semantics, and unmapped-ID rejection.
//! - Deterministic state hashing (`hash_state`) via [`DeterministicHasher`] and
//!   structural invariant checking (`verify_invariants`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Gid, Uid};

/// Default maximum number of live namespace slots in a [`NamespaceTable`].
pub const MAX_NAMESPACES: usize = 64;

/// Default maximum nesting depth for derived namespaces (mirrors Linux's bounded hierarchy).
pub const MAX_NS_DEPTH: u32 = 32;

/// Default maximum number of extent entries in a user namespace [`IdMap`].
pub const MAX_ID_MAP_ENTRIES: usize = 16;

/// Linux `CLONE_NEWNS` flag for mount namespaces.
pub const CLONE_NEWNS: u64 = 0x0002_0000;
/// Linux `CLONE_NEWCGROUP` flag for cgroup namespaces.
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
/// Linux `CLONE_NEWUTS` flag for UTS namespaces.
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
/// Linux `CLONE_NEWIPC` flag for IPC namespaces.
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
/// Linux `CLONE_NEWUSER` flag for user namespaces.
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
/// Linux `CLONE_NEWPID` flag for PID namespaces.
pub const CLONE_NEWPID: u64 = 0x2000_0000;
/// Linux `CLONE_NEWNET` flag for network namespaces.
pub const CLONE_NEWNET: u64 = 0x4000_0000;
/// Linux `CLONE_NEWTIME` flag for time namespaces.
pub const CLONE_NEWTIME: u64 = 0x0000_0080;

/// Bitmask of all supported `CLONE_NEW*` namespace flags.
pub const CLONE_NEW_ALL: u64 = CLONE_NEWNS
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET
    | CLONE_NEWCGROUP
    | CLONE_NEWTIME;

/// Canonical identifier for a live namespace instance.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NsId(pub u64);

impl NsId {
    /// Feeds the canonical encoding of this namespace ID into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.0);
    }
}

/// The eight Linux namespace kinds modeled by this crate.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum NsKind {
    /// Mount namespace (`CLONE_NEWNS`).
    Mount = 0,
    /// UTS hostname/domainname namespace (`CLONE_NEWUTS`).
    Uts = 1,
    /// IPC namespace (`CLONE_NEWIPC`).
    Ipc = 2,
    /// User/group ID mapping namespace (`CLONE_NEWUSER`).
    User = 3,
    /// PID namespace (`CLONE_NEWPID`).
    Pid = 4,
    /// Network namespace (`CLONE_NEWNET`).
    Net = 5,
    /// Cgroup namespace (`CLONE_NEWCGROUP`).
    Cgroup = 6,
    /// Time namespace (`CLONE_NEWTIME`).
    Time = 7,
}

impl NsKind {
    /// Total number of supported namespace kinds.
    pub const COUNT: usize = 8;

    /// All namespace kinds in canonical order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::Mount,
        Self::Uts,
        Self::Ipc,
        Self::User,
        Self::Pid,
        Self::Net,
        Self::Cgroup,
        Self::Time,
    ];

    /// Allocation order for `clone`/`unshare`, creating `User` first so newly
    /// created sibling namespaces inherit the new user namespace as owner.
    const ALLOC_ORDER: [Self; Self::COUNT] = [
        Self::User,
        Self::Mount,
        Self::Uts,
        Self::Ipc,
        Self::Pid,
        Self::Net,
        Self::Cgroup,
        Self::Time,
    ];

    /// Returns the zero-based table slot index for this namespace kind.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Returns the Linux `CLONE_NEW*` bitflag corresponding to this kind.
    #[must_use]
    pub const fn clone_flag(self) -> u64 {
        match self {
            Self::Mount => CLONE_NEWNS,
            Self::Uts => CLONE_NEWUTS,
            Self::Ipc => CLONE_NEWIPC,
            Self::User => CLONE_NEWUSER,
            Self::Pid => CLONE_NEWPID,
            Self::Net => CLONE_NEWNET,
            Self::Cgroup => CLONE_NEWCGROUP,
            Self::Time => CLONE_NEWTIME,
        }
    }

    /// Converts a single `CLONE_NEW*` flag into its [`NsKind`].
    #[must_use]
    pub const fn from_clone_flag(flag: u64) -> Option<Self> {
        match flag {
            CLONE_NEWNS => Some(Self::Mount),
            CLONE_NEWUTS => Some(Self::Uts),
            CLONE_NEWIPC => Some(Self::Ipc),
            CLONE_NEWUSER => Some(Self::User),
            CLONE_NEWPID => Some(Self::Pid),
            CLONE_NEWNET => Some(Self::Net),
            CLONE_NEWCGROUP => Some(Self::Cgroup),
            CLONE_NEWTIME => Some(Self::Time),
            _ => None,
        }
    }

    /// Returns the canonical lowercase Linux procfs name for this namespace kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mount => "mnt",
            Self::Uts => "uts",
            Self::Ipc => "ipc",
            Self::User => "user",
            Self::Pid => "pid",
            Self::Net => "net",
            Self::Cgroup => "cgroup",
            Self::Time => "time",
        }
    }

    /// Feeds the canonical discriminant of this kind into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(*self as u8));
    }
}

/// A single contiguous UID or GID mapping extent within a user namespace.
///
/// Maps the half-open inside range `[inside_id, inside_id + length)` linearly
/// onto the outside (parent/host) range `[outside_id, outside_id + length)`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct IdMapEntry {
    /// Starting ID inside the user namespace.
    pub inside_id: u32,
    /// Starting ID in the parent/host namespace.
    pub outside_id: u32,
    /// Number of consecutive IDs covered by this extent (must be `>= 1`).
    pub length: u32,
}

impl IdMapEntry {
    /// Constructs and validates a new mapping extent.
    ///
    /// Returns `Err(Errno::Einval)` if `length == 0` or if either range overflows `u32`.
    pub fn new(inside_id: u32, outside_id: u32, length: u32) -> Result<Self, Errno> {
        let entry = Self {
            inside_id,
            outside_id,
            length,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Validates that `length > 0`, neither range overflows `u32`, and neither range covers
    /// `u32::MAX` (`INVALID_UID` / `INVALID_GID`, matching Linux `kernel/user_namespace.c`).
    pub fn validate(&self) -> Result<(), Errno> {
        if self.length == 0 {
            return Err(Errno::Einval);
        }
        // Half-open end `start + length` must fit in `u32`, which guarantees inclusive
        // end `start + length - 1 < u32::MAX` (strictly excluding `INVALID_UID`/`INVALID_GID`).
        if self.inside_id.checked_add(self.length).is_none() {
            return Err(Errno::Einval);
        }
        if self.outside_id.checked_add(self.length).is_none() {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns `true` if `self` overlaps `other` on either the inside or outside ID range.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        ranges_overlap(self.inside_id, self.length, other.inside_id, other.length)
            || ranges_overlap(self.outside_id, self.length, other.outside_id, other.length)
    }

    /// Translates an inside ID to its corresponding outside ID, if covered by this extent.
    #[must_use]
    pub fn map_to_outside(&self, inside: u32) -> Option<u32> {
        let offset = inside.checked_sub(self.inside_id)?;
        if offset < self.length {
            self.outside_id.checked_add(offset)
        } else {
            None
        }
    }

    /// Translates an outside ID to its corresponding inside ID, if covered by this extent.
    #[must_use]
    pub fn map_to_inside(&self, outside: u32) -> Option<u32> {
        let offset = outside.checked_sub(self.outside_id)?;
        if offset < self.length {
            self.inside_id.checked_add(offset)
        } else {
            None
        }
    }

    /// Feeds the canonical representation of this extent into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.inside_id);
        hasher.write_u32(self.outside_id);
        hasher.write_u32(self.length);
    }
}

/// Checks whether two non-empty inclusive/u32-bounded ranges `[a_start, a_start + a_len - 1]`
/// and `[b_start, b_start + b_len - 1]` overlap.
fn ranges_overlap(a_start: u32, a_len: u32, b_start: u32, b_len: u32) -> bool {
    let (Some(a_off), Some(b_off)) = (a_len.checked_sub(1), b_len.checked_sub(1)) else {
        return false;
    };
    let (Some(a_end), Some(b_end)) = (a_start.checked_add(a_off), b_start.checked_add(b_off))
    else {
        return true;
    };
    a_start <= b_end && b_start <= a_end
}

/// Fixed-capacity UID or GID mapping table for a user namespace.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct IdMap<const N: usize = MAX_ID_MAP_ENTRIES> {
    entries: [Option<IdMapEntry>; N],
    len: usize,
    written: bool,
}

impl<const N: usize> Default for IdMap<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IdMap<N> {
    /// Creates an empty, writable ID map.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            len: 0,
            written: false,
        }
    }

    /// Creates a full-range identity mapping (`0..=u32::MAX`) marked as already written.
    #[must_use]
    pub fn identity() -> Self {
        let mut map = Self::new();
        if let Some(slot) = map.entries.get_mut(0) {
            *slot = Some(IdMapEntry {
                inside_id: 0,
                outside_id: 0,
                length: u32::MAX,
            });
            map.len = 1;
            map.written = true;
        }
        map
    }

    /// Returns the number of configured mapping extents.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no extents have been configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the one-shot map write has completed.
    #[must_use]
    pub const fn is_written(&self) -> bool {
        self.written
    }

    /// Atomically writes a complete slice of extents to this map.
    ///
    /// Mirrors Linux's one-shot `uid_map`/`gid_map` semantics:
    /// - Returns `Errno::Eperm` if the map has already been written.
    /// - Returns `Errno::Einval` if `entries` is empty, any extent is invalid, or
    ///   any two extents overlap on either inside or outside ranges.
    /// - Returns `Errno::Enospc` if `entries.len() > N`.
    pub fn write_map(&mut self, entries: &[IdMapEntry]) -> Result<(), Errno> {
        if self.written {
            return Err(Errno::Eperm);
        }
        if entries.is_empty() {
            return Err(Errno::Einval);
        }
        if entries.len() > N {
            return Err(Errno::Enospc);
        }

        let mut staged = [None; N];
        for (i, &entry) in entries.iter().enumerate() {
            entry.validate()?;
            for &prev in entries.iter().take(i) {
                if entry.overlaps(&prev) {
                    return Err(Errno::Einval);
                }
            }
            let slot = staged.get_mut(i).ok_or(Errno::Enospc)?;
            *slot = Some(entry);
        }

        self.entries = staged;
        self.len = entries.len();
        self.written = true;
        Ok(())
    }

    /// Appends a single validated, non-overlapping extent to an unwritten map.
    pub fn push_entry(&mut self, entry: IdMapEntry) -> Result<(), Errno> {
        if self.written {
            return Err(Errno::Eperm);
        }
        entry.validate()?;
        if self.len >= N {
            return Err(Errno::Enospc);
        }
        for existing in self.entries.iter().take(self.len).flatten() {
            if entry.overlaps(existing) {
                return Err(Errno::Einval);
            }
        }
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Enospc)?;
        *slot = Some(entry);
        self.len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Locks the map against further modifications without adding entries.
    pub fn finalize(&mut self) -> Result<(), Errno> {
        if self.written {
            return Err(Errno::Eperm);
        }
        if self.len == 0 {
            return Err(Errno::Einval);
        }
        self.written = true;
        Ok(())
    }

    /// Returns `true` if the half-open inside range `[start, start + length)` is
    /// completely contained within a single mapped extent of `self`
    /// (matching Linux `map_id_range_down` parent-namespace containment).
    #[must_use]
    pub fn contains_inside_range(&self, start: u32, length: u32) -> bool {
        if length == 0 {
            return false;
        }
        let Some(end) = start.checked_add(length) else {
            return false;
        };
        for entry in self.entries.iter().take(self.len).flatten() {
            if let Some(p_end) = entry.inside_id.checked_add(entry.length)
                && start >= entry.inside_id
                && end <= p_end
            {
                return true;
            }
        }
        false
    }

    /// Forward mapping: translates an inside namespace ID to an outside ID.
    ///
    /// Returns `Err(Errno::Enoent)` if `inside_id` is unmapped.
    pub fn map_to_outside(&self, inside_id: u32) -> Result<u32, Errno> {
        for entry in self.entries.iter().take(self.len).flatten() {
            if let Some(mapped) = entry.map_to_outside(inside_id) {
                return Ok(mapped);
            }
        }
        Err(Errno::Enoent)
    }

    /// Reverse mapping: translates an outside ID to an inside namespace ID.
    ///
    /// Returns `Err(Errno::Enoent)` if `outside_id` is unmapped.
    pub fn map_to_inside(&self, outside_id: u32) -> Result<u32, Errno> {
        for entry in self.entries.iter().take(self.len).flatten() {
            if let Some(mapped) = entry.map_to_inside(outside_id) {
                return Ok(mapped);
            }
        }
        Err(Errno::Enoent)
    }

    /// Verifies that all active entries are valid, non-overlapping, and contiguous.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > N {
            return Err(Errno::Einval);
        }
        for i in 0..N {
            let slot = self.entries.get(i).ok_or(Errno::Einval)?;
            if i < self.len {
                let entry = slot.ok_or(Errno::Einval)?;
                entry.validate()?;
                for j in 0..i {
                    let prev = self.entries.get(j).and_then(|s| *s).ok_or(Errno::Einval)?;
                    if entry.overlaps(&prev) {
                        return Err(Errno::Einval);
                    }
                }
            } else if slot.is_some() {
                return Err(Errno::Einval);
            }
        }
        Ok(())
    }

    /// Feeds the canonical representation of this ID map into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.written));
        hasher.write_u64(self.len as u64);
        for entry in self.entries.iter().take(self.len).flatten() {
            entry.hash_state(hasher);
        }
    }
}

/// Per-task set of namespace references covering all eight [`NsKind`] slots.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NamespaceSet {
    ids: [NsId; NsKind::COUNT],
}

impl NamespaceSet {
    /// Constructs a namespace set from an array ordered by [`NsKind::ALL`].
    #[must_use]
    pub const fn new(ids: [NsId; NsKind::COUNT]) -> Self {
        Self { ids }
    }

    /// Returns the namespace ID currently bound for `kind`.
    #[must_use]
    pub fn get(&self, kind: NsKind) -> NsId {
        match self.ids.get(kind.index()) {
            Some(&id) => id,
            None => NsId(0),
        }
    }

    /// Replaces the namespace ID bound for `kind`.
    fn set(&mut self, kind: NsKind, id: NsId) {
        if let Some(slot) = self.ids.get_mut(kind.index()) {
            *slot = id;
        }
    }

    /// Iterates over all `(NsKind, NsId)` bindings in canonical order.
    pub fn iter(&self) -> impl Iterator<Item = (NsKind, NsId)> + '_ {
        NsKind::ALL
            .iter()
            .copied()
            .map(move |kind| (kind, self.get(kind)))
    }

    /// Feeds all eight bindings in canonical order into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        for (kind, id) in self.iter() {
            kind.hash_state(hasher);
            id.hash_state(hasher);
        }
    }
}

/// Metadata and state for a single live namespace entry inside [`NamespaceTable`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NamespaceSlot {
    /// Canonical namespace identifier.
    pub id: NsId,
    /// Namespace kind.
    pub kind: NsKind,
    /// Parent namespace of the same kind (`None` for root namespaces).
    pub parent: Option<NsId>,
    /// Owning user namespace (equals `id` when `kind == NsKind::User`).
    pub user_ns: NsId,
    /// Nesting depth relative to the root namespace (`0` for root).
    pub depth: u32,
    /// Active reference count across all [`NamespaceSet`] instances.
    pub refcount: u32,
    /// UID mapping table (active for `NsKind::User`).
    pub uid_map: IdMap,
    /// GID mapping table (active for `NsKind::User`).
    pub gid_map: IdMap,
}

impl NamespaceSlot {
    /// Feeds the canonical representation of this slot into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.id.hash_state(hasher);
        self.kind.hash_state(hasher);
        match self.parent {
            Some(pid) => {
                hasher.write_u32(1);
                pid.hash_state(hasher);
            }
            None => {
                hasher.write_u32(0);
                hasher.write_u64(0);
            }
        }
        self.user_ns.hash_state(hasher);
        hasher.write_u32(self.depth);
        hasher.write_u32(self.refcount);
        if self.kind == NsKind::User {
            self.uid_map.hash_state(hasher);
            self.gid_map.hash_state(hasher);
        }
    }
}

/// Fixed-capacity deterministic registry of Linux namespaces with refcounting,
/// nesting depth limits, and atomic `clone`/`unshare`/`setns` transitions.
#[derive(Debug, Clone)]
pub struct NamespaceTable<const N: usize = MAX_NAMESPACES> {
    slots: [Option<NamespaceSlot>; N],
    active: usize,
    next_id: u64,
    max_depth: u32,
}

impl<const N: usize> NamespaceTable<N> {
    /// Creates an initialized namespace table containing the eight root namespaces
    /// (with `refcount = 1` each and identity UID/GID maps on the root user namespace)
    /// and returns `(table, root_set)`.
    ///
    /// Returns `Err(Errno::Enospc)` if `N < NsKind::COUNT`.
    pub fn new(max_depth: u32) -> Result<(Self, NamespaceSet), Errno> {
        if N < NsKind::COUNT {
            return Err(Errno::Enospc);
        }

        let mut table = Self {
            slots: [None; N],
            active: 0,
            next_id: 1,
            max_depth,
        };

        let root_user_id = NsId(1);
        let mut root_ids = [NsId(0); NsKind::COUNT];

        // Allocate root User namespace first so all root namespaces share its NsId as owner.
        for kind in NsKind::ALLOC_ORDER {
            let id = table.alloc_id()?;
            let is_user = kind == NsKind::User;
            let slot = NamespaceSlot {
                id,
                kind,
                parent: None,
                user_ns: if is_user { id } else { root_user_id },
                depth: 0,
                refcount: 1,
                uid_map: if is_user {
                    IdMap::identity()
                } else {
                    IdMap::new()
                },
                gid_map: if is_user {
                    IdMap::identity()
                } else {
                    IdMap::new()
                },
            };
            let idx = table.insert_slot(slot)?;
            let _ = idx;
            if let Some(entry) = root_ids.get_mut(kind.index()) {
                *entry = id;
            }
        }

        Ok((table, NamespaceSet::new(root_ids)))
    }

    /// Creates a table using [`MAX_NS_DEPTH`].
    pub fn with_default_depth() -> Result<(Self, NamespaceSet), Errno> {
        Self::new(MAX_NS_DEPTH)
    }

    /// Returns the number of live namespace slots currently occupied.
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active
    }

    /// Returns the configured maximum nesting depth.
    #[must_use]
    pub const fn max_depth(&self) -> u32 {
        self.max_depth
    }

    /// Looks up a live namespace slot by ID.
    #[must_use]
    pub fn get(&self, id: NsId) -> Option<&NamespaceSlot> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|slot| slot.id == id)
    }

    /// Returns the current reference count of `id`, or `None` if not live.
    #[must_use]
    pub fn refcount(&self, id: NsId) -> Option<u32> {
        self.get(id).map(|s| s.refcount)
    }

    /// Returns the nesting depth of `id`, or `None` if not live.
    #[must_use]
    pub fn depth(&self, id: NsId) -> Option<u32> {
        self.get(id).map(|s| s.depth)
    }

    /// Increments the reference count of every namespace in `set`.
    ///
    /// On error, rolls back any increments already applied.
    pub fn retain_set(&mut self, set: &NamespaceSet) -> Result<(), Errno> {
        let mut retained = [None; NsKind::COUNT];
        let mut count = 0usize;

        for (_kind, id) in set.iter() {
            match self.increment_ref(id) {
                Ok(()) => {
                    if let Some(slot) = retained.get_mut(count) {
                        *slot = Some(id);
                    }
                    count = count.checked_add(1).ok_or(Errno::Eoverflow)?;
                }
                Err(err) => {
                    for prev_id in retained.iter().take(count).flatten() {
                        let _ = self.decrement_ref(*prev_id);
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// Decrements the reference count of every namespace in `set`, reclaiming any
    /// slot whose reference count reaches zero.
    pub fn release_set(&mut self, set: &NamespaceSet) -> Result<(), Errno> {
        for (_kind, id) in set.iter() {
            self.decrement_ref(id)?;
        }
        Ok(())
    }

    /// Clones `parent` into a new [`NamespaceSet`], creating fresh namespaces for every
    /// bit set in `flags` and retaining `parent`'s namespaces for all other kinds.
    ///
    /// Strictly atomic: if `flags` contains unknown bits, nesting depth exceeds
    /// `max_depth`, or the table lacks capacity, no table mutations persist.
    pub fn clone_set(&mut self, parent: &NamespaceSet, flags: u64) -> Result<NamespaceSet, Errno> {
        if (flags & !CLONE_NEW_ALL) != 0 {
            return Err(Errno::Einval);
        }

        let saved_next_id = self.next_id;
        let mut result = *parent;
        let mut owner_user_ns = parent.get(NsKind::User);

        let mut created = [None; NsKind::COUNT];
        let mut created_count = 0usize;
        let mut retained = [None; NsKind::COUNT];
        let mut retained_count = 0usize;

        for kind in NsKind::ALLOC_ORDER {
            let parent_id = parent.get(kind);
            if (flags & kind.clone_flag()) != 0 {
                let parent_depth = match self.get(parent_id) {
                    Some(slot) => slot.depth,
                    None => {
                        self.rollback_clone(
                            &created,
                            created_count,
                            &retained,
                            retained_count,
                            saved_next_id,
                        );
                        return Err(Errno::Enoent);
                    }
                };

                let new_depth = match parent_depth.checked_add(1) {
                    Some(d) if d <= self.max_depth => d,
                    _ => {
                        self.rollback_clone(
                            &created,
                            created_count,
                            &retained,
                            retained_count,
                            saved_next_id,
                        );
                        return Err(Errno::Eoverflow);
                    }
                };

                let new_id = match self.alloc_id() {
                    Ok(id) => id,
                    Err(err) => {
                        self.rollback_clone(
                            &created,
                            created_count,
                            &retained,
                            retained_count,
                            saved_next_id,
                        );
                        return Err(err);
                    }
                };

                let slot = NamespaceSlot {
                    id: new_id,
                    kind,
                    parent: Some(parent_id),
                    user_ns: if kind == NsKind::User {
                        new_id
                    } else {
                        owner_user_ns
                    },
                    depth: new_depth,
                    refcount: 1,
                    uid_map: IdMap::new(),
                    gid_map: IdMap::new(),
                };

                if let Err(err) = self.insert_slot(slot) {
                    self.rollback_clone(
                        &created,
                        created_count,
                        &retained,
                        retained_count,
                        saved_next_id,
                    );
                    return Err(err);
                }

                if kind == NsKind::User {
                    owner_user_ns = new_id;
                }
                result.set(kind, new_id);
                if let Some(entry) = created.get_mut(created_count) {
                    *entry = Some(new_id);
                    created_count = created_count.saturating_add(1);
                }
            } else {
                if let Err(err) = self.increment_ref(parent_id) {
                    self.rollback_clone(
                        &created,
                        created_count,
                        &retained,
                        retained_count,
                        saved_next_id,
                    );
                    return Err(err);
                }
                if let Some(entry) = retained.get_mut(retained_count) {
                    *entry = Some(parent_id);
                    retained_count = retained_count.saturating_add(1);
                }
            }
        }

        Ok(result)
    }

    /// Disassociates `current` from the namespaces specified in `flags`, replacing them
    /// with freshly created child namespaces and releasing old references.
    ///
    /// Strictly atomic on failure: `current` and all refcounts remain unchanged.
    pub fn unshare(&mut self, current: &mut NamespaceSet, flags: u64) -> Result<(), Errno> {
        let new_set = self.clone_set(current, flags)?;
        let old_set = *current;
        *current = new_set;
        self.release_set(&old_set)
    }

    /// Joins an existing namespace identified by `target_id`.
    ///
    /// `nstype` must be either `0` (accept any valid namespace kind) or a single
    /// `CLONE_NEW*` flag matching the target namespace's kind.
    pub fn setns(
        &mut self,
        current: &mut NamespaceSet,
        target_id: NsId,
        nstype: u64,
    ) -> Result<(), Errno> {
        let required_kind = if nstype == 0 {
            None
        } else {
            match NsKind::from_clone_flag(nstype) {
                Some(kind) => Some(kind),
                None => return Err(Errno::Einval),
            }
        };

        let target_kind = match self.get(target_id) {
            Some(slot) => slot.kind,
            None => return Err(Errno::Enoent),
        };

        if let Some(req) = required_kind
            && req != target_kind
        {
            return Err(Errno::Einval);
        }

        let old_id = current.get(target_kind);
        if old_id == target_id {
            return Ok(());
        }

        self.increment_ref(target_id)?;
        current.set(target_kind, target_id);
        self.decrement_ref(old_id)
    }

    /// Atomically writes the UID mapping table for a user namespace, enforcing parent
    /// user namespace extent containment (matching Linux `kernel/user_namespace.c`).
    pub fn write_uid_map(&mut self, user_ns: NsId, entries: &[IdMapEntry]) -> Result<(), Errno> {
        self.write_id_map(user_ns, entries, true)
    }

    /// Atomically writes the GID mapping table for a user namespace, enforcing parent
    /// user namespace extent containment (matching Linux `kernel/user_namespace.c`).
    pub fn write_gid_map(&mut self, user_ns: NsId, entries: &[IdMapEntry]) -> Result<(), Errno> {
        self.write_id_map(user_ns, entries, false)
    }

    fn write_id_map(
        &mut self,
        user_ns: NsId,
        entries: &[IdMapEntry],
        is_uid: bool,
    ) -> Result<(), Errno> {
        let (parent_id, already_written) = {
            let slot = self.get(user_ns).ok_or(Errno::Enoent)?;
            if slot.kind != NsKind::User {
                return Err(Errno::Einval);
            }
            let written = if is_uid {
                slot.uid_map.is_written()
            } else {
                slot.gid_map.is_written()
            };
            (slot.parent, written)
        };
        if already_written {
            return Err(Errno::Eperm);
        }
        if entries.is_empty() {
            return Err(Errno::Einval);
        }
        if entries.len() > MAX_ID_MAP_ENTRIES {
            return Err(Errno::Enospc);
        }
        for (i, &entry) in entries.iter().enumerate() {
            entry.validate()?;
            for &prev in entries.iter().take(i) {
                if entry.overlaps(&prev) {
                    return Err(Errno::Einval);
                }
            }
        }
        if let Some(pid) = parent_id {
            let parent = self.get(pid).ok_or(Errno::Enoent)?;
            let parent_map = if is_uid {
                &parent.uid_map
            } else {
                &parent.gid_map
            };
            if !parent_map.is_written() {
                return Err(Errno::Eperm);
            }
            for entry in entries {
                if !parent_map.contains_inside_range(entry.outside_id, entry.length) {
                    return Err(Errno::Eperm);
                }
            }
        }
        let slot = self.get_mut(user_ns).ok_or(Errno::Enoent)?;
        if is_uid {
            slot.uid_map.write_map(entries)
        } else {
            slot.gid_map.write_map(entries)
        }
    }

    /// Forward UID translation (inside `user_ns` -> outside/parent namespace).
    pub fn map_uid_to_outside(&self, user_ns: NsId, inside: Uid) -> Result<Uid, Errno> {
        let slot = self.get(user_ns).ok_or(Errno::Enoent)?;
        if slot.kind != NsKind::User {
            return Err(Errno::Einval);
        }
        slot.uid_map.map_to_outside(inside.0).map(Uid)
    }

    /// Reverse UID translation (outside/parent namespace -> inside `user_ns`).
    pub fn map_uid_to_inside(&self, user_ns: NsId, outside: Uid) -> Result<Uid, Errno> {
        let slot = self.get(user_ns).ok_or(Errno::Enoent)?;
        if slot.kind != NsKind::User {
            return Err(Errno::Einval);
        }
        slot.uid_map.map_to_inside(outside.0).map(Uid)
    }

    /// Forward GID translation (inside `user_ns` -> outside/parent namespace).
    pub fn map_gid_to_outside(&self, user_ns: NsId, inside: Gid) -> Result<Gid, Errno> {
        let slot = self.get(user_ns).ok_or(Errno::Enoent)?;
        if slot.kind != NsKind::User {
            return Err(Errno::Einval);
        }
        slot.gid_map.map_to_outside(inside.0).map(Gid)
    }

    /// Reverse GID translation (outside/parent namespace -> inside `user_ns`).
    pub fn map_gid_to_inside(&self, user_ns: NsId, outside: Gid) -> Result<Gid, Errno> {
        let slot = self.get(user_ns).ok_or(Errno::Enoent)?;
        if slot.kind != NsKind::User {
            return Err(Errno::Einval);
        }
        slot.gid_map.map_to_inside(outside.0).map(Gid)
    }

    /// Verifies structural invariants across all live namespace slots.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut counted = 0usize;
        for (i, slot_opt) in self.slots.iter().enumerate() {
            let Some(slot) = slot_opt else {
                continue;
            };
            counted = counted.checked_add(1).ok_or(Errno::Eoverflow)?;
            if slot.refcount == 0 {
                return Err(Errno::Einval);
            }
            if slot.depth > self.max_depth {
                return Err(Errno::Einval);
            }
            if slot.id.0 == 0 || slot.id.0 >= self.next_id {
                return Err(Errno::Einval);
            }
            slot.uid_map.verify_invariants()?;
            slot.gid_map.verify_invariants()?;

            // Ensure NsId uniqueness across all occupied slots.
            for other in self.slots.iter().take(i).flatten() {
                if other.id == slot.id {
                    return Err(Errno::Einval);
                }
            }
        }
        if counted != self.active {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the canonical state of the entire table into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.max_depth);
        hasher.write_u64(self.next_id);
        hasher.write_u64(self.active as u64);
        for slot in self.slots.iter().flatten() {
            slot.hash_state(hasher);
        }
    }

    /// Returns a deterministic 64-bit FNV-1a digest of the table state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }

    fn alloc_id(&mut self) -> Result<NsId, Errno> {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(NsId(id))
    }

    fn insert_slot(&mut self, slot: NamespaceSlot) -> Result<usize, Errno> {
        for (idx, entry) in self.slots.iter_mut().enumerate() {
            if entry.is_none() {
                *entry = Some(slot);
                self.active = self.active.checked_add(1).ok_or(Errno::Eoverflow)?;
                return Ok(idx);
            }
        }
        Err(Errno::Enospc)
    }

    fn get_mut(&mut self, id: NsId) -> Option<&mut NamespaceSlot> {
        self.slots
            .iter_mut()
            .filter_map(|s| s.as_mut())
            .find(|slot| slot.id == id)
    }

    fn increment_ref(&mut self, id: NsId) -> Result<(), Errno> {
        let slot = self.get_mut(id).ok_or(Errno::Enoent)?;
        slot.refcount = slot.refcount.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    fn decrement_ref(&mut self, id: NsId) -> Result<(), Errno> {
        let mut remove_idx = None;
        for (idx, slot_opt) in self.slots.iter_mut().enumerate() {
            let Some(slot) = slot_opt else {
                continue;
            };
            if slot.id == id {
                let next = slot.refcount.checked_sub(1).ok_or(Errno::Einval)?;
                slot.refcount = next;
                if next == 0 {
                    remove_idx = Some(idx);
                }
                if let Some(rm) = remove_idx {
                    if let Some(rm_slot) = self.slots.get_mut(rm) {
                        *rm_slot = None;
                    }
                    self.active = self.active.checked_sub(1).ok_or(Errno::Einval)?;
                }
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    fn rollback_clone(
        &mut self,
        created: &[Option<NsId>; NsKind::COUNT],
        created_count: usize,
        retained: &[Option<NsId>; NsKind::COUNT],
        retained_count: usize,
        saved_next_id: u64,
    ) {
        for id in created.iter().take(created_count).flatten() {
            let _ = self.decrement_ref(*id);
        }
        for id in retained.iter().take(retained_count).flatten() {
            let _ = self.decrement_ref(*id);
        }
        self.next_id = saved_next_id;
    }
}

/// Computes a deterministic 64-bit FNV-1a hash of a [`NamespaceTable`].
#[must_use]
pub fn hash_state<const N: usize>(table: &NamespaceTable<N>) -> u64 {
    table.state_hash()
}
