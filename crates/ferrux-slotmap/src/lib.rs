//! Deterministic, zero-allocation generational slot map (`SlotMap<T, const N: usize>`).
//!
//! # Generation Exhaustion Policy
//!
//! Each slot maintains a `u32` generation counter starting at `0`. On removal
//! or [`SlotMap::clear`], if a slot's generation is strictly less than
//! `u32::MAX`, the generation is incremented by `1` and the slot is returned to
//! the free list. If a slot reaches `u32::MAX`, it is **permanently retired**
//! (not pushed back onto the free list) so previously issued keys can never
//! suffer ABA reuse collisions.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const NO_NEXT: u32 = u32::MAX;

/// Generational handle referencing an entry in a [`SlotMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SlotKey {
    /// Slot index within the backing array.
    pub index: u32,
    /// Generation counter validating the slot has not been reused.
    pub generation: u32,
}

/// Fixed-capacity, zero-allocation generational slot map.
///
/// Uses inline `const { None }` array initialization so no `Default` bound is
/// required on `T`.
#[derive(Debug, Clone, Copy)]
pub struct SlotMap<T, const N: usize> {
    values: [Option<T>; N],
    generations: [u32; N],
    next_free: [u32; N],
    free_head: Option<u32>,
    initialized: usize,
    len: usize,
}

impl<T: Copy, const N: usize> Default for SlotMap<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const N: usize> SlotMap<T, N> {
    /// Creates an empty slot map with capacity `N`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            values: [const { None }; N],
            generations: [0; N],
            next_free: [NO_NEXT; N],
            free_head: None,
            initialized: 0,
            len: 0,
        }
    }

    /// Returns the number of live entries currently stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns the compile-time slot capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns `true` if no live entries are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if no additional entries can be inserted.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.free_head.is_none() && self.initialized >= N
    }

    /// Removes all live entries, bumps the generation of every non-retired
    /// initialized slot so all old keys become stale, and rebuilds the free list.
    ///
    /// Slots whose generation has reached `u32::MAX` remain permanently retired.
    pub fn clear(&mut self) {
        self.free_head = None;
        for i in 0..self.initialized {
            if let Some(slot) = self.values.get_mut(i) {
                *slot = None;
            }
            if let Some(generation) = self.generations.get_mut(i)
                && *generation < u32::MAX
            {
                *generation = generation.saturating_add(1);
                if let (Some(next_slot), Ok(idx_u32)) =
                    (self.next_free.get_mut(i), u32::try_from(i))
                {
                    *next_slot = self.free_head.unwrap_or(NO_NEXT);
                    self.free_head = Some(idx_u32);
                }
            }
        }
        self.len = 0;
    }

    /// Inserts `value` and returns its unique [`SlotKey`].
    ///
    /// Returns [`Errno::Enomem`] if the slot map is full (including when all
    /// remaining slots are permanently retired at generation `u32::MAX`).
    pub fn insert(&mut self, value: T) -> Result<SlotKey, Errno> {
        let (idx_u32, idx) = if let Some(free_idx_u32) = self.free_head {
            let Ok(idx) = usize::try_from(free_idx_u32) else {
                return Err(Errno::Enomem);
            };
            let next = self.next_free.get(idx).copied().unwrap_or(NO_NEXT);
            self.free_head = if next == NO_NEXT { None } else { Some(next) };
            (free_idx_u32, idx)
        } else if self.initialized < N {
            let idx = self.initialized;
            let Ok(idx_u32) = u32::try_from(idx) else {
                return Err(Errno::Enomem);
            };
            self.initialized = self.initialized.saturating_add(1);
            (idx_u32, idx)
        } else {
            return Err(Errno::Enomem);
        };

        let Some(slot) = self.values.get_mut(idx) else {
            return Err(Errno::Enomem);
        };
        let Some(generation) = self.generations.get(idx).copied() else {
            return Err(Errno::Enomem);
        };

        *slot = Some(value);
        self.len = self.len.saturating_add(1);
        Ok(SlotKey {
            index: idx_u32,
            generation,
        })
    }

    /// Returns a shared reference to the value associated with `key`, or `None`
    /// if `key` is out of bounds, stale, or vacant.
    #[must_use]
    pub fn get(&self, key: SlotKey) -> Option<&T> {
        let idx = self.valid_index(key)?;
        self.values.get(idx)?.as_ref()
    }

    /// Returns a mutable reference to the value associated with `key`, or `None`
    /// if `key` is out of bounds, stale, or vacant.
    pub fn get_mut(&mut self, key: SlotKey) -> Option<&mut T> {
        let idx = self.valid_index(key)?;
        self.values.get_mut(idx)?.as_mut()
    }

    /// Returns `true` if `key` currently refers to a live entry.
    #[must_use]
    pub fn contains_key(&self, key: SlotKey) -> bool {
        self.get(key).is_some()
    }

    /// Removes and returns the value associated with `key`, or `None` if `key`
    /// is out of bounds, stale, or vacant.
    ///
    /// On removal, the slot's generation is bumped and returned to the free list,
    /// unless the generation has reached `u32::MAX` (in which case the slot is
    /// permanently retired).
    pub fn remove(&mut self, key: SlotKey) -> Option<T> {
        let idx = self.valid_index(key)?;
        let value = self.values.get_mut(idx)?.take()?;
        self.len = self.len.saturating_sub(1);

        if let Some(generation) = self.generations.get_mut(idx)
            && *generation < u32::MAX
        {
            *generation = generation.saturating_add(1);
            if let Some(next_slot) = self.next_free.get_mut(idx) {
                *next_slot = self.free_head.unwrap_or(NO_NEXT);
                self.free_head = Some(key.index);
            }
        }
        Some(value)
    }

    #[inline]
    fn valid_index(&self, key: SlotKey) -> Option<usize> {
        let idx = usize::try_from(key.index).ok()?;
        if idx >= self.initialized {
            return None;
        }
        let stored_gen = self.generations.get(idx).copied()?;
        if stored_gen != key.generation {
            return None;
        }
        Some(idx)
    }
}