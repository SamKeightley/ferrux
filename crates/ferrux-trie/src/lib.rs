//! Deterministic, zero-allocation fixed-capacity longest-prefix-match byte trie
//! (`PrefixTrie<V, const N: usize, const K: usize>`).
//!
//! Stores up to `N` entries with byte keys up to `K` bytes each, using inline
//! array-backed storage with zero recursion and zero heap allocation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

#[derive(Debug, Clone, Copy)]
struct Entry<V, const K: usize> {
    key: [u8; K],
    key_len: usize,
    value: V,
}

/// Fixed-capacity byte prefix map supporting exact lookup and longest-prefix matching.
///
/// Uses inline `const { None }` initialization so no `Default` bound is required on `V`.
#[derive(Debug, Clone, Copy)]
pub struct PrefixTrie<V, const N: usize, const K: usize> {
    entries: [Option<Entry<V, K>>; N],
    len: usize,
}

impl<V: Copy, const N: usize, const K: usize> Default for PrefixTrie<V, N, K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: Copy, const N: usize, const K: usize> PrefixTrie<V, N, K> {
    /// Creates an empty prefix trie with capacity for `N` keys of up to `K` bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; N],
            len: 0,
        }
    }

    /// Returns the number of stored entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns the maximum number of entries `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns `true` if the trie contains no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Removes all entries from the trie.
    pub fn clear(&mut self) {
        if let Some(live) = self.entries.get_mut(..self.len) {
            for slot in live {
                *slot = None;
            }
        }
        self.len = 0;
    }

    /// Inserts or updates an exact key-value entry.
    ///
    /// Returns [`Errno::Einval`] if `key.len() > K`. If `key` is not already
    /// present and the trie is at capacity `N`, returns [`Errno::Enomem`]
    /// without mutating existing state.
    pub fn insert(&mut self, key: &[u8], value: V) -> Result<(), Errno> {
        if key.len() > K {
            return Err(Errno::Einval);
        }

        if let Some(live) = self.entries.get_mut(..self.len) {
            for slot in live {
                if let Some(entry) = slot
                    && entry.key.get(..entry.key_len) == Some(key)
                {
                    entry.value = value;
                    return Ok(());
                }
            }
        }

        if self.len >= N {
            return Err(Errno::Enomem);
        }

        let mut buf = [0u8; K];
        if let Some(dst) = buf.get_mut(..key.len()) {
            dst.copy_from_slice(key);
        }

        let Some(slot) = self.entries.get_mut(self.len) else {
            return Err(Errno::Enomem);
        };
        *slot = Some(Entry {
            key: buf,
            key_len: key.len(),
            value,
        });
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Looks up an exact key match and returns its value if present.
    #[must_use]
    pub fn get_exact(&self, key: &[u8]) -> Option<V> {
        if key.len() > K {
            return None;
        }
        for slot in self.entries.get(..self.len)? {
            if let Some(entry) = slot
                && entry.key.get(..entry.key_len) == Some(key)
            {
                return Some(entry.value);
            }
        }
        None
    }

    /// Returns `(matched_prefix_len, value)` for the longest stored key that is
    /// a prefix of `input`, or `None` if no stored key matches.
    #[must_use]
    pub fn longest_prefix(&self, input: &[u8]) -> Option<(usize, V)> {
        let mut best: Option<(usize, V)> = None;
        for slot in self.entries.get(..self.len)? {
            if let Some(entry) = slot
                && let Some(prefix) = entry.key.get(..entry.key_len)
                && input.starts_with(prefix)
            {
                match best {
                    None => best = Some((entry.key_len, entry.value)),
                    Some((best_len, _)) if entry.key_len > best_len => {
                        best = Some((entry.key_len, entry.value));
                    }
                    Some(_) => {}
                }
            }
        }
        best
    }

    /// Removes the exact key entry if present and returns its value.
    pub fn remove(&mut self, key: &[u8]) -> Option<V> {
        if key.len() > K {
            return None;
        }
        let mut found_idx = None;
        for (idx, slot) in self.entries.get(..self.len)?.iter().enumerate() {
            if let Some(entry) = slot
                && entry.key.get(..entry.key_len) == Some(key)
            {
                found_idx = Some(idx);
                break;
            }
        }
        let pos = found_idx?;
        let removed = self.entries.get_mut(pos)?.take()?.value;
        let last_idx = self.len.saturating_sub(1);
        if pos != last_idx {
            let last_entry = self.entries.get_mut(last_idx)?.take();
            if let Some(dst) = self.entries.get_mut(pos) {
                *dst = last_entry;
            }
        }
        self.len = last_idx;
        Some(removed)
    }
}
