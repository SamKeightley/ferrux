// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-capacity, ABA-safe generational arena replacing C pointers and intrusive lists.

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;

use crate::{DeterministicHasher, Errno, HashState};

/// Type-safe generational capability handle into a bounded `Arena<T, N>`.
/// Uses `PhantomData<fn() -> T>` so `GenId<T>` is unconditionally `Copy + Eq + Ord + Send + Sync`.
pub struct GenId<T> {
    index: u32,
    generation: u32,
    _marker: PhantomData<fn() -> T>,
}

impl<T> fmt::Debug for GenId<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenId")
            .field("index", &self.index)
            .field("generation", &self.generation)
            .finish()
    }
}

impl<T> Copy for GenId<T> {}

impl<T> Clone for GenId<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for GenId<T> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.generation == other.generation
    }
}

impl<T> Eq for GenId<T> {}

impl<T> PartialOrd for GenId<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for GenId<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.index.cmp(&other.index) {
            Ordering::Equal => self.generation.cmp(&other.generation),
            ord => ord,
        }
    }
}

impl<T> Hash for GenId<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.index.hash(state);
        self.generation.hash(state);
    }
}

impl<T> GenId<T> {
    #[must_use]
    pub const fn index(self) -> u32 {
        self.index
    }

    #[must_use]
    pub const fn generation(self) -> u32 {
        self.generation
    }
}

impl<T> HashState for GenId<T> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_u32(self.index);
        h.write_u32(self.generation);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot<T> {
    generation: u32,
    retired: bool,
    value: Option<T>,
}

/// Deterministic, fixed-capacity generational arena replacing C pointers and `list_head`.
/// Allocations scan canonically from lowest free non-retired slot index, ensuring reproducible IDs.
/// Once a slot exhausts `u32::MAX` generations, it is permanently retired so ABA wraparound is impossible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arena<T, const N: usize> {
    slots: [Slot<T>; N],
    len: usize,
}

impl<T, const N: usize> Default for Arena<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Arena<T, N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const {
                Slot {
                    generation: 1,
                    retired: false,
                    value: None,
                }
            }; N],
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
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Inserts `value` into the lowest-index vacant, non-retired slot, returning its handle.
    pub fn insert(&mut self, value: T) -> Result<GenId<T>, Errno> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.retired && slot.value.is_none() {
                let index_u32 = u32::try_from(idx).map_err(|_| Errno::Enomem)?;
                slot.value = Some(value);
                self.len = self.len.saturating_add(1);
                return Ok(GenId {
                    index: index_u32,
                    generation: slot.generation,
                    _marker: PhantomData,
                });
            }
        }
        Err(Errno::Enomem)
    }

    #[must_use]
    pub fn contains(&self, id: GenId<T>) -> bool {
        self.get(id).is_some()
    }

    #[must_use]
    pub fn get(&self, id: GenId<T>) -> Option<&T> {
        let idx = usize::try_from(id.index).ok()?;
        let slot = self.slots.get(idx)?;
        if !slot.retired && slot.generation == id.generation {
            slot.value.as_ref()
        } else {
            None
        }
    }

    #[must_use]
    pub fn get_mut(&mut self, id: GenId<T>) -> Option<&mut T> {
        let idx = usize::try_from(id.index).ok()?;
        let slot = self.slots.get_mut(idx)?;
        if !slot.retired && slot.generation == id.generation {
            slot.value.as_mut()
        } else {
            None
        }
    }

    #[must_use]
    pub fn get_by_index(&self, index: u32) -> Option<(GenId<T>, &T)> {
        let idx = usize::try_from(index).ok()?;
        let slot = self.slots.get(idx)?;
        if slot.retired {
            return None;
        }
        let val = slot.value.as_ref()?;
        Some((
            GenId {
                index,
                generation: slot.generation,
                _marker: PhantomData,
            },
            val,
        ))
    }

    /// Removes the item associated with `id` and bumps generation (retiring at `u32::MAX`).
    pub fn remove(&mut self, id: GenId<T>) -> Option<T> {
        let idx = usize::try_from(id.index).ok()?;
        let slot = self.slots.get_mut(idx)?;
        if !slot.retired && slot.generation == id.generation && slot.value.is_some() {
            match slot.generation.checked_add(1) {
                Some(next_gen) => slot.generation = next_gen,
                None => slot.retired = true,
            }
            self.len = self.len.saturating_sub(1);
            slot.value.take()
        } else {
            None
        }
    }

    /// Removes all occupied entries, bumping each occupied slot's generation.
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            if slot.value.take().is_some() {
                match slot.generation.checked_add(1) {
                    Some(next_gen) => slot.generation = next_gen,
                    None => slot.retired = true,
                }
            }
        }
        self.len = 0;
    }

    /// Retains only elements for which `f` returns `true`, removing and bumping others.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(GenId<T>, &mut T) -> bool,
    {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.retired {
                continue;
            }
            let Ok(index_u32) = u32::try_from(idx) else {
                continue;
            };
            let id = GenId {
                index: index_u32,
                generation: slot.generation,
                _marker: PhantomData,
            };
            let keep = match slot.value.as_mut() {
                Some(val) => f(id, val),
                None => true,
            };
            if !keep && slot.value.take().is_some() {
                match slot.generation.checked_add(1) {
                    Some(next_gen) => slot.generation = next_gen,
                    None => slot.retired = true,
                }
                self.len = self.len.saturating_sub(1);
            }
        }
    }

    /// Deterministic canonical iteration ordered strictly by slot index.
    pub fn iter(&self) -> impl Iterator<Item = (GenId<T>, &T)> {
        self.slots.iter().enumerate().filter_map(|(idx, slot)| {
            if slot.retired {
                return None;
            }
            let index_u32 = u32::try_from(idx).ok()?;
            let val = slot.value.as_ref()?;
            Some((
                GenId {
                    index: index_u32,
                    generation: slot.generation,
                    _marker: PhantomData,
                },
                val,
            ))
        })
    }

    /// Deterministic mutable iteration ordered strictly by slot index.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (GenId<T>, &mut T)> {
        self.slots.iter_mut().enumerate().filter_map(|(idx, slot)| {
            if slot.retired {
                return None;
            }
            let index_u32 = u32::try_from(idx).ok()?;
            let generation = slot.generation;
            let val = slot.value.as_mut()?;
            Some((
                GenId {
                    index: index_u32,
                    generation,
                    _marker: PhantomData,
                },
                val,
            ))
        })
    }
}

impl<T: HashState, const N: usize> HashState for Arena<T, N> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_usize(self.len);
        for (idx, slot) in self.slots.iter().enumerate() {
            h.write_usize(idx);
            h.write_u32(slot.generation);
            h.write_bool(slot.retired);
            match &slot.value {
                Some(v) => {
                    h.write_u8(1);
                    v.hash_state(h);
                }
                None => h.write_u8(0),
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_arena_slot_conservation_and_capacity() {
        let mut arena: Arena<u64, 4> = Arena::new();
        kani::assert(arena.is_empty(), "new arena must be empty");
        kani::assert(arena.len() == 0, "new arena len must be 0");

        let mut handles: [Option<GenId<u64>>; 4] = [None; 4];

        let mut step = 0usize;
        while step < 4 {
            let op_insert: bool = kani::any();
            if op_insert {
                let val: u64 = kani::any();
                let before = arena.len();
                match arena.insert(val) {
                    Ok(id) => {
                        kani::assert(before < arena.capacity(), "insert succeeded past capacity");
                        kani::assert(arena.len() == before + 1, "insert must increment len by 1");
                        kani::assert(
                            arena.get(id) == Some(&val),
                            "inserted value must be retrievable",
                        );
                        handles[step] = Some(id);
                    }
                    Err(err) => {
                        kani::assert(err == Errno::Enomem, "full arena insert must return Enomem");
                        kani::assert(before == arena.capacity(), "Enomem only when arena is full");
                        kani::assert(arena.len() == before, "failed insert must preserve len");
                    }
                }
            } else {
                let pick: usize = kani::any();
                kani::assume(pick < 4);
                if let Some(h) = handles[pick] {
                    let before = arena.len();
                    let removed = arena.remove(h);
                    if removed.is_some() {
                        kani::assert(arena.len() == before - 1, "remove must decrement len by 1");
                        kani::assert(arena.get(h).is_none(), "removed handle must be invalid");
                        handles[pick] = None;
                    } else {
                        kani::assert(arena.len() == before, "failed remove must preserve len");
                    }
                }
            }

            kani::assert(
                arena.len() <= arena.capacity(),
                "len must never exceed capacity",
            );
            kani::assert(
                arena.is_empty() == (arena.len() == 0),
                "is_empty must match len == 0",
            );
            kani::assert(
                arena.iter().count() == arena.len(),
                "iter count must match len",
            );
            step += 1;
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_arena_aba_rejection() {
        let mut arena: Arena<u64, 4> = Arena::new();
        let v1: u64 = kani::any();
        let v2: u64 = kani::any();

        let h1 = match arena.insert(v1) {
            Ok(id) => id,
            Err(_) => {
                kani::assert(false, "first insert into empty arena must succeed");
                return;
            }
        };
        kani::assert(arena.get(h1) == Some(&v1), "live handle must resolve to v1");
        kani::assert(
            arena.remove(h1) == Some(v1),
            "removing live handle must return v1",
        );
        kani::assert(arena.get(h1).is_none(), "stale handle get must return None");
        kani::assert(
            arena.get_mut(h1).is_none(),
            "stale handle get_mut must return None",
        );
        kani::assert(arena.remove(h1).is_none(), "double remove must return None");

        let h2 = match arena.insert(v2) {
            Ok(id) => id,
            Err(_) => {
                kani::assert(false, "re-insert after remove must succeed");
                return;
            }
        };
        kani::assert(
            h1.index() == h2.index(),
            "lowest vacant slot must be reused",
        );
        kani::assert(
            h1.generation() != h2.generation(),
            "reused slot generation must differ",
        );
        kani::assert(h2.generation() >= 1, "generation must remain non-zero");
        kani::assert(
            arena.get(h1).is_none(),
            "stale ABA handle get must be rejected",
        );
        kani::assert(
            arena.get_mut(h1).is_none(),
            "stale ABA handle get_mut must be rejected",
        );
        kani::assert(
            arena.remove(h1).is_none(),
            "stale ABA handle remove must be rejected",
        );
        kani::assert(arena.get(h2) == Some(&v2), "new handle must resolve to v2");
        kani::assert(arena.len() == 1, "slot conservation after ABA reuse");
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_arena_generation_exhaustion_retires_slot() {
        let mut arena: Arena<u64, 4> = Arena::new();
        arena.slots[0].generation = u32::MAX;

        let v1: u64 = kani::any();
        let v2: u64 = kani::any();
        let h1 = match arena.insert(v1) {
            Ok(id) => id,
            Err(_) => {
                kani::assert(false, "insert into slot 0 must succeed");
                return;
            }
        };
        kani::assert(
            h1.generation() == u32::MAX,
            "initial handle captures u32::MAX generation",
        );
        kani::assert(arena.remove(h1) == Some(v1), "remove must return v1");
        kani::assert(
            arena.slots[0].retired,
            "exhausted slot must be permanently retired to forbid ABA wrap",
        );

        let h2 = match arena.insert(v2) {
            Ok(id) => id,
            Err(_) => {
                kani::assert(false, "re-insert after slot 0 retirement must use slot 1");
                return;
            }
        };
        kani::assert(h2.index() == 1, "retired slot 0 must never be reused");
        kani::assert(arena.get(h1).is_none(), "retired handle must be rejected");
        kani::assert(arena.get(h2) == Some(&v2), "new handle must resolve to v2");
    }

    #[kani::proof]
    fn proof_arena_arbitrary_handle_bounds_and_panic_free() {
        let mut arena: Arena<u64, 4> = Arena::new();
        let raw_idx: u32 = kani::any();
        let raw_gen: u32 = kani::any();
        let forged: GenId<u64> = GenId {
            index: raw_idx,
            generation: raw_gen,
            _marker: PhantomData,
        };

        let got = arena.get(forged).is_some();
        let got_mut = arena.get_mut(forged).is_some();
        let removed = arena.remove(forged).is_some();

        kani::assert(
            !got && !got_mut && !removed,
            "empty arena must reject all handles",
        );
        kani::assert(arena.is_empty(), "empty arena must remain empty");
    }
}
