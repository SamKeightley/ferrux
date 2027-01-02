//! Deterministic directory entry cache (`fs/dcache.c` fidelity).
//!
//! Fixed-capacity, heap-free cache mapping canonical normalized paths to either
//! live `GenId<Inode>` handles (positive dentries) or cached misses (negative
//! dentries). Eviction uses deterministic LRU ordering tie-broken by slot index.

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId};

use crate::{Inode, MAX_INODES, MAX_PATH_LEN};

/// Maximum number of cached dentries (positive and negative combined).
pub const MAX_DENTRIES: usize = 64;

/// Cached resolution outcome for a normalized path.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DentryState {
    /// Path resolved to a live inode.
    Positive(GenId<Inode>),
    /// Path was recently looked up and confirmed absent (`ENOENT`).
    Negative,
}

/// Single entry in the deterministic dcache.
#[derive(Debug, Copy, Clone)]
pub struct Dentry {
    path: [u8; MAX_PATH_LEN],
    path_len: usize,
    hash: u64,
    state: DentryState,
    last_access_tick: u64,
    hit_count: u64,
}

impl Dentry {
    #[must_use]
    pub fn path_bytes(&self) -> &[u8] {
        self.path.get(..self.path_len).unwrap_or(&[])
    }

    #[must_use]
    pub const fn hash(&self) -> u64 {
        self.hash
    }

    #[must_use]
    pub const fn state(&self) -> DentryState {
        self.state
    }

    #[must_use]
    pub const fn last_access_tick(&self) -> u64 {
        self.last_access_tick
    }

    #[must_use]
    pub const fn hit_count(&self) -> u64 {
        self.hit_count
    }
}

/// Cumulative deterministic dcache telemetry.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct DcacheStats {
    pub hits: u64,
    pub negative_hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub invalidations: u64,
}

/// Fixed-capacity deterministic dcache replacing Linux's hash table and LRU list.
#[derive(Debug)]
pub struct Dcache {
    entries: [Option<Dentry>; MAX_DENTRIES],
    len: usize,
    clock: u64,
    stats: DcacheStats,
}

impl Default for Dcache {
    fn default() -> Self {
        Self::new()
    }
}

impl Dcache {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_DENTRIES],
            len: 0,
            clock: 0,
            stats: DcacheStats {
                hits: 0,
                negative_hits: 0,
                misses: 0,
                evictions: 0,
                invalidations: 0,
            },
        }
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
    pub const fn stats(&self) -> DcacheStats {
        self.stats
    }

    #[inline]
    fn compute_hash(path: &[u8]) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(path);
        hasher.finish()
    }

    #[inline]
    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.saturating_add(1);
        self.clock
    }

    /// Looks up a normalized path, updating LRU timestamp and hit/miss counters.
    pub fn lookup(&mut self, path: &[u8]) -> Option<DentryState> {
        if path.is_empty() || path.len() > MAX_PATH_LEN {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        }
        let target_hash = Self::compute_hash(path);
        let tick = self.next_tick();
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.hash == target_hash
                && entry.path_bytes() == path
            {
                entry.last_access_tick = tick;
                entry.hit_count = entry.hit_count.saturating_add(1);
                match entry.state {
                    DentryState::Positive(_) => {
                        self.stats.hits = self.stats.hits.saturating_add(1);
                    }
                    DentryState::Negative => {
                        self.stats.negative_hits = self.stats.negative_hits.saturating_add(1);
                    }
                }
                return Some(entry.state);
            }
        }
        self.stats.misses = self.stats.misses.saturating_add(1);
        None
    }

    /// Read-only inspection without mutating LRU tick or statistics.
    #[must_use]
    pub fn peek(&self, path: &[u8]) -> Option<DentryState> {
        if path.is_empty() || path.len() > MAX_PATH_LEN {
            return None;
        }
        let target_hash = Self::compute_hash(path);
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.hash == target_hash && entry.path_bytes() == path)
            .map(|entry| entry.state)
    }

    /// Caches a positive path-to-inode mapping, evicting LRU if full.
    pub fn insert_positive(&mut self, path: &[u8], inode: GenId<Inode>) -> bool {
        self.insert_state(path, DentryState::Positive(inode))
    }

    /// Caches a negative (`ENOENT`) lookup result, evicting LRU if full.
    pub fn insert_negative(&mut self, path: &[u8]) -> bool {
        self.insert_state(path, DentryState::Negative)
    }

    fn insert_state(&mut self, path: &[u8], state: DentryState) -> bool {
        if path.is_empty() || path.len() > MAX_PATH_LEN {
            return false;
        }
        let hash = Self::compute_hash(path);
        let tick = self.next_tick();

        // Update in place if already present.
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.hash == hash
                && entry.path_bytes() == path
            {
                entry.state = state;
                entry.last_access_tick = tick;
                return true;
            }
        }

        let mut buf = [0u8; MAX_PATH_LEN];
        for (dst, &b) in buf.iter_mut().zip(path.iter()) {
            *dst = b;
        }
        let dentry = Dentry {
            path: buf,
            path_len: path.len(),
            hash,
            state,
            last_access_tick: tick,
            hit_count: 0,
        };

        // Insert into lowest free slot first for canonical determinism.
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(dentry);
                self.len = self.len.saturating_add(1);
                return true;
            }
        }

        // Deterministic LRU eviction: lowest (last_access_tick, slot_index).
        let mut victim_idx = 0usize;
        let mut victim_tick = u64::MAX;
        for (idx, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot
                && entry.last_access_tick < victim_tick
            {
                victim_tick = entry.last_access_tick;
                victim_idx = idx;
            }
        }
        if let Some(slot) = self.entries.get_mut(victim_idx) {
            *slot = Some(dentry);
            self.stats.evictions = self.stats.evictions.saturating_add(1);
            return true;
        }
        false
    }

    /// Removes the cached entry for an exact normalized path, returning `true` if removed.
    pub fn invalidate(&mut self, path: &[u8]) -> bool {
        if path.is_empty() || path.len() > MAX_PATH_LEN {
            return false;
        }
        let target_hash = Self::compute_hash(path);
        for slot in &mut self.entries {
            let matched = matches!(
                slot,
                Some(entry) if entry.hash == target_hash && entry.path_bytes() == path
            );
            if matched {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                self.stats.invalidations = self.stats.invalidations.saturating_add(1);
                return true;
            }
        }
        false
    }

    /// Invalidates all entries equal to `prefix` or strictly nested beneath `prefix/`.
    pub fn invalidate_prefix(&mut self, prefix: &[u8]) -> usize {
        if prefix.is_empty() {
            return 0;
        }
        let mut removed = 0usize;
        for slot in &mut self.entries {
            let matched = match slot {
                Some(entry) => {
                    let p = entry.path_bytes();
                    if prefix == b"/" {
                        p.starts_with(b"/")
                    } else if p == prefix {
                        true
                    } else {
                        p.starts_with(prefix) && p.get(prefix.len()) == Some(&b'/')
                    }
                }
                None => false,
            };
            if matched {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                self.stats.invalidations = self.stats.invalidations.saturating_add(1);
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    /// Invalidates every positive dentry referencing `inode_id`.
    pub fn invalidate_inode(&mut self, inode_id: GenId<Inode>) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.entries {
            let matched = matches!(
                slot,
                Some(entry) if matches!(entry.state, DentryState::Positive(id) if id == inode_id)
            );
            if matched {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                self.stats.invalidations = self.stats.invalidations.saturating_add(1);
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    /// Flushes all cached dentries while preserving cumulative invalidation stats.
    pub fn clear(&mut self) {
        for slot in &mut self.entries {
            if slot.take().is_some() {
                self.len = self.len.saturating_sub(1);
                self.stats.invalidations = self.stats.invalidations.saturating_add(1);
            }
        }
    }

    /// Verifies dcache integrity against the live inode arena.
    pub fn verify_invariants(&self, inodes: &Arena<Inode, MAX_INODES>) -> Result<(), Errno> {
        let mut observed_len = 0usize;
        for (i, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot {
                observed_len = observed_len.saturating_add(1);
                if entry.path_len == 0 || entry.path_len > MAX_PATH_LEN {
                    return Err(Errno::Einval);
                }
                let p = entry.path_bytes();
                if p.first() != Some(&b'/') {
                    return Err(Errno::Einval);
                }
                if entry.hash != Self::compute_hash(p) {
                    return Err(Errno::Einval);
                }
                if let DentryState::Positive(id) = entry.state
                    && inodes.get(id).is_none()
                {
                    return Err(Errno::Eio);
                }
                // Reject duplicate normalized paths across slots.
                for other in self.entries.iter().skip(i.saturating_add(1)).flatten() {
                    if other.hash == entry.hash && other.path_bytes() == p {
                        return Err(Errno::Einval);
                    }
                }
            }
        }
        if observed_len != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Folds live dentries and stats into a `DeterministicHasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.clock);
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));
        hasher.write_u64(self.stats.hits);
        hasher.write_u64(self.stats.negative_hits);
        hasher.write_u64(self.stats.misses);
        hasher.write_u64(self.stats.evictions);
        hasher.write_u64(self.stats.invalidations);
        for (idx, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot {
                hasher.write_u32(u32::try_from(idx).unwrap_or(0));
                hasher.write_bytes(entry.path_bytes());
                hasher.write_u64(entry.hash);
                hasher.write_u64(entry.last_access_tick);
                hasher.write_u64(entry.hit_count);
                match entry.state {
                    DentryState::Positive(id) => {
                        hasher.write_u32(1);
                        hasher.write_u32(id.index());
                        hasher.write_u32(id.generation());
                    }
                    DentryState::Negative => {
                        hasher.write_u32(0);
                    }
                }
            }
        }
    }
}
