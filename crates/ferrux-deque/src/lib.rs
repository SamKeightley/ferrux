//! Deterministic, zero-allocation fixed-capacity double-ended queue (`ArrayDeque<T, const N: usize>`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed-capacity double-ended queue with zero heap allocation.
#[derive(Debug, Clone, Copy)]
pub struct ArrayDeque<T: Copy, const N: usize> {
    items: [Option<T>; N],
    head: usize,
    len: usize,
}

impl<T: Copy, const N: usize> Default for ArrayDeque<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const N: usize> ArrayDeque<T, N> {
    /// Creates a new empty deque with fixed capacity `N`.
    pub const fn new() -> Self {
        Self {
            items: [const { None }; N],
            head: 0,
            len: 0,
        }
    }

    /// Returns the number of elements currently stored.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns the fixed capacity `N` of the deque.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns `true` if the deque contains no elements.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the deque is at full capacity.
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Removes all elements from the deque.
    pub fn clear(&mut self) {
        self.items.fill(None);
        self.head = 0;
        self.len = 0;
    }

    #[inline]
    fn wrap_add(base: usize, offset: usize) -> usize {
        if N == 0 {
            return 0;
        }
        let raw = base.wrapping_add(offset);
        if raw >= N { raw.wrapping_sub(N) } else { raw }
    }

    #[inline]
    fn dec(idx: usize) -> usize {
        if N == 0 {
            return 0;
        }
        if idx == 0 {
            N.saturating_sub(1)
        } else {
            idx.saturating_sub(1)
        }
    }

    /// Pushes `value` to the front of the deque, returning [`Errno::Enomem`] if full.
    pub fn push_front(&mut self, value: T) -> Result<(), Errno> {
        if N == 0 || self.is_full() {
            return Err(Errno::Enomem);
        }
        let new_head = Self::dec(self.head);
        let slot = self.items.get_mut(new_head).ok_or(Errno::Enomem)?;
        *slot = Some(value);
        self.head = new_head;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Pushes `value` to the back of the deque, returning [`Errno::Enomem`] if full.
    pub fn push_back(&mut self, value: T) -> Result<(), Errno> {
        if N == 0 || self.is_full() {
            return Err(Errno::Enomem);
        }
        let tail = Self::wrap_add(self.head, self.len);
        let slot = self.items.get_mut(tail).ok_or(Errno::Enomem)?;
        *slot = Some(value);
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Removes and returns the front element, or `None` if empty.
    pub fn pop_front(&mut self) -> Option<T> {
        if self.is_empty() {
            return None;
        }
        let value = self.items.get_mut(self.head)?.take()?;
        self.head = Self::wrap_add(self.head, 1);
        self.len = self.len.saturating_sub(1);
        Some(value)
    }

    /// Removes and returns the back element, or `None` if empty.
    pub fn pop_back(&mut self) -> Option<T> {
        if self.is_empty() {
            return None;
        }
        let new_len = self.len.checked_sub(1)?;
        let tail = Self::wrap_add(self.head, new_len);
        let value = self.items.get_mut(tail)?.take()?;
        self.len = new_len;
        Some(value)
    }

    /// Returns a reference to the front element without removing it.
    pub fn front(&self) -> Option<&T> {
        if self.is_empty() {
            return None;
        }
        self.items.get(self.head).and_then(|s| s.as_ref())
    }

    /// Returns a reference to the back element without removing it.
    pub fn back(&self) -> Option<&T> {
        let last = self.len.checked_sub(1)?;
        let idx = Self::wrap_add(self.head, last);
        self.items.get(idx).and_then(|s| s.as_ref())
    }

    /// Returns a reference to the element at logical `index` (`0` is front).
    pub fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len {
            return None;
        }
        let idx = Self::wrap_add(self.head, index);
        self.items.get(idx).and_then(|s| s.as_ref())
    }
}
