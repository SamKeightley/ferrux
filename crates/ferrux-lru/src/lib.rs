//! Deterministic, zero-allocation fixed-capacity LRU cache using an intrusive index-based
//! doubly-linked list.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug)]
struct Node<K, V> {
    pair: Option<(K, V)>,
    prev: Option<usize>,
    next: Option<usize>,
}

impl<K, V> Node<K, V> {
    const EMPTY: Self = Self {
        pair: None,
        prev: None,
        next: None,
    };
}

/// Fixed-capacity, zero-allocation Least Recently Used (LRU) cache.
///
/// Uses an intrusive doubly-linked list backed by `Option<usize>` indices into a fixed array.
#[derive(Clone, Debug)]
pub struct LruCache<K, V, const N: usize> {
    nodes: [Node<K, V>; N],
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

impl<K: Copy + Eq, V: Copy, const N: usize> Default for LruCache<K, V, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Copy + Eq, V: Copy, const N: usize> LruCache<K, V, N> {
    /// Create a new empty LRU cache with fixed capacity `N`.
    pub const fn new() -> Self {
        Self {
            nodes: [const { Node::EMPTY }; N],
            head: None,
            tail: None,
            len: 0,
        }
    }

    /// Number of entries currently stored in the cache.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Maximum number of entries this cache can hold (`N`).
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns `true` if the cache contains no entries.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the cache is at capacity (`len == N`).
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Remove all entries from the cache.
    pub fn clear(&mut self) {
        self.nodes.fill(Node::EMPTY);
        self.head = None;
        self.tail = None;
        self.len = 0;
    }

    fn find_index(&self, key: &K) -> Option<usize> {
        let mut cur = self.head;
        while let Some(idx) = cur {
            let node = self.nodes.get(idx)?;
            if let Some((ref k, _)) = node.pair
                && k == key
            {
                return Some(idx);
            }
            cur = node.next;
        }
        None
    }

    fn find_free_slot(&self) -> Option<usize> {
        for (i, node) in self.nodes.iter().enumerate() {
            if node.pair.is_none() {
                return Some(i);
            }
        }
        None
    }

    fn detach(&mut self, idx: usize) {
        let Some(node) = self.nodes.get_mut(idx) else {
            return;
        };
        let prev = node.prev.take();
        let next = node.next.take();

        match prev {
            Some(p) => {
                if let Some(pnode) = self.nodes.get_mut(p) {
                    pnode.next = next;
                }
            }
            None => self.head = next,
        }

        match next {
            Some(n) => {
                if let Some(nnode) = self.nodes.get_mut(n) {
                    nnode.prev = prev;
                }
            }
            None => self.tail = prev,
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(node) = self.nodes.get_mut(idx) {
            node.prev = None;
            node.next = old_head;
        }
        match old_head {
            Some(h) => {
                if let Some(hnode) = self.nodes.get_mut(h) {
                    hnode.prev = Some(idx);
                }
            }
            None => self.tail = Some(idx),
        }
        self.head = Some(idx);
    }

    /// Insert or update `(key, value)` and promote it to most-recently-used (MRU).
    ///
    /// Returns the evicted `(K, V)` pair if the cache was full and a new key was inserted.
    pub fn put(&mut self, key: K, value: V) -> Option<(K, V)> {
        if N == 0 {
            return Some((key, value));
        }

        if let Some(idx) = self.find_index(&key) {
            if let Some(node) = self.nodes.get_mut(idx) {
                node.pair = Some((key, value));
            }
            self.detach(idx);
            self.push_front(idx);
            return None;
        }

        if let Some(free_idx) = self.find_free_slot() {
            if let Some(node) = self.nodes.get_mut(free_idx) {
                node.pair = Some((key, value));
            }
            self.push_front(free_idx);
            self.len = self.len.saturating_add(1);
            return None;
        }

        // Full: evict LRU tail slot and reuse it for the new MRU entry.
        let evict_idx = self.tail?;
        self.detach(evict_idx);
        let evicted = self
            .nodes
            .get_mut(evict_idx)
            .and_then(|node| node.pair.replace((key, value)));
        self.push_front(evict_idx);
        evicted
    }

    /// Look up `key`, promoting it to MRU on hit.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        let idx = self.find_index(key)?;
        self.detach(idx);
        self.push_front(idx);
        self.nodes
            .get(idx)
            .and_then(|node| node.pair.as_ref().map(|(_, v)| v))
    }

    /// Look up `key` without modifying recency order.
    pub fn peek(&self, key: &K) -> Option<&V> {
        let idx = self.find_index(key)?;
        self.nodes
            .get(idx)
            .and_then(|node| node.pair.as_ref().map(|(_, v)| v))
    }

    /// Remove `key` from the cache, returning its stored value if present.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.find_index(key)?;
        self.detach(idx);
        let removed = self.nodes.get_mut(idx).and_then(|node| node.pair.take());
        if removed.is_some() {
            self.len = self.len.saturating_sub(1);
        }
        removed.map(|(_, v)| v)
    }
}