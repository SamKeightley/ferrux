// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-capacity deterministic map ordered canonically by slot index.

use ferrux_types::{DeterministicHasher, Errno, HashState, InvariantError, VerifyInvariants};

/// Deterministic fixed-capacity key-value table replacing hand-rolled `[Option<T>; N]` scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedMap<K, V, const N: usize> {
    slots: [Option<(K, V)>; N],
    len: usize,
}

impl<K, V, const N: usize> Default for FixedMap<K, V, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V, const N: usize> FixedMap<K, V, N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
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
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.len = 0;
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.slots
            .iter()
            .filter_map(|slot| slot.as_ref().map(|(k, v)| (k, v)))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.slots
            .iter_mut()
            .filter_map(|slot| slot.as_mut().map(|(k, v)| (&*k, v)))
    }
}

impl<K: PartialEq, V, const N: usize> FixedMap<K, V, N> {
    #[must_use]
    pub fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }

    #[must_use]
    pub fn get(&self, key: &K) -> Option<&V> {
        for slot in &self.slots {
            if let Some((k, v)) = slot
                && k == key
            {
                return Some(v);
            }
        }
        None
    }

    #[must_use]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        for slot in &mut self.slots {
            if let Some((k, v)) = slot
                && k == key
            {
                return Some(v);
            }
        }
        None
    }

    /// Inserts or replaces `key`, returning the previous value if `key` already existed.
    pub fn insert(&mut self, key: K, value: V) -> Result<Option<V>, Errno> {
        let mut first_free: Option<usize> = None;
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            match slot {
                Some((k, v)) if *k == key => {
                    let prev = core::mem::replace(v, value);
                    return Ok(Some(prev));
                }
                None if first_free.is_none() => first_free = Some(idx),
                _ => {}
            }
        }
        let free_idx = first_free.ok_or(Errno::Enospc)?;
        let slot = self.slots.get_mut(free_idx).ok_or(Errno::Enospc)?;
        *slot = Some((key, value));
        self.len = self.len.saturating_add(1);
        Ok(None)
    }

    /// Inserts `key` only if absent; returns `Errno::Eexist` on duplicate or `Errno::Enospc` when full.
    pub fn insert_unique(&mut self, key: K, value: V) -> Result<(), Errno> {
        let mut first_free: Option<usize> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            match slot {
                Some((k, _)) if *k == key => return Err(Errno::Eexist),
                None if first_free.is_none() => first_free = Some(idx),
                _ => {}
            }
        }
        let free_idx = first_free.ok_or(Errno::Enospc)?;
        let slot = self.slots.get_mut(free_idx).ok_or(Errno::Enospc)?;
        *slot = Some((key, value));
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        for slot in &mut self.slots {
            let matches = matches!(slot, Some((k, _)) if k == key);
            if matches && let Some((_, v)) = slot.take() {
                self.len = self.len.saturating_sub(1);
                return Some(v);
            }
        }
        None
    }

    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        for slot in &mut self.slots {
            let keep = match slot.as_mut() {
                Some((k, v)) => f(k, v),
                None => true,
            };
            if !keep && slot.take().is_some() {
                self.len = self.len.saturating_sub(1);
            }
        }
    }
}

impl<K: HashState, V: HashState, const N: usize> HashState for FixedMap<K, V, N> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_usize(self.len);
        for (idx, slot) in self.slots.iter().enumerate() {
            h.write_usize(idx);
            match slot {
                Some((k, v)) => {
                    h.write_u8(1);
                    k.hash_state(h);
                    v.hash_state(h);
                }
                None => h.write_u8(0),
            }
        }
    }
}

impl<K: PartialEq, V, const N: usize> VerifyInvariants for FixedMap<K, V, N> {
    fn verify_invariants(&self) -> Result<(), InvariantError> {
        let mut count: usize = 0;
        for (i, slot) in self.slots.iter().enumerate() {
            if let Some((ki, _)) = slot {
                count = count.saturating_add(1);
                for other in self.slots.iter().skip(i.saturating_add(1)) {
                    if let Some((kj, _)) = other
                        && ki == kj
                    {
                        return Err(InvariantError::new(
                            "ferrux-ds::FixedMap",
                            Errno::Eexist,
                            "duplicate key in FixedMap",
                        ));
                    }
                }
            }
        }
        if count != self.len || self.len > N {
            return Err(InvariantError::new(
                "ferrux-ds::FixedMap",
                Errno::Einval,
                "len mismatch in FixedMap",
            ));
        }
        Ok(())
    }
}
