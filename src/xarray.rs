// SPDX-License-Identifier: GPL-2.0-only
//! XArray-style sparse integer maps matching Linux `lib/xarray.c` load/store.
//!
//! The tree uses 64-slot nodes (`XA_CHUNK_SHIFT = 6`) over a caller-owned arena.
//! Entries are owned values rather than tagged pointers.

use crate::errno::Errno;

/// Linux default `XA_CHUNK_SHIFT` when `CONFIG_BASE_SMALL` is off.
pub const XA_CHUNK_SHIFT: u32 = 6;
/// Slots per XArray node.
pub const XA_CHUNK_SIZE: usize = 1 << XA_CHUNK_SHIFT;
const XA_CHUNK_MASK: u64 = (XA_CHUNK_SIZE as u64) - 1;

/// One slot in an XArray node.
#[derive(Clone, Debug)]
enum XaSlot<T> {
    Empty,
    Value(T),
    Node(usize),
}

/// One radix-tree node in a caller-owned arena.
#[derive(Clone, Debug)]
pub struct XaNode<T> {
    used: bool,
    shift: u32,
    count: u8,
    slots: [XaSlot<T>; XA_CHUNK_SIZE],
}

impl<T> XaNode<T> {
    /// Unused arena slot.
    #[must_use]
    pub fn vacant() -> Self {
        Self {
            used: false,
            shift: 0,
            count: 0,
            slots: core::array::from_fn(|_| XaSlot::Empty),
        }
    }
}

/// Inclusive ID range for `xa_alloc`, matching Linux `xa_limit`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XaLimit {
    /// Lowest ID to allocate.
    pub min: u32,
    /// Highest ID to allocate.
    pub max: u32,
}

impl XaLimit {
    /// Linux `xa_limit_32b`.
    pub const LIMIT_32B: Self = Self {
        min: 0,
        max: u32::MAX,
    };
}

/// Sparse array indexed by `u64`, matching Linux XArray lookup order.
#[derive(Debug)]
pub struct XArray<'a, T> {
    nodes: &'a mut [XaNode<T>],
    root: Option<usize>,
}

fn slot_offset(index: u64, shift: u32) -> usize {
    ((index >> shift) & XA_CHUNK_MASK) as usize
}

fn needed_shift(index: u64) -> u32 {
    if index < XA_CHUNK_SIZE as u64 {
        return 0;
    }
    let bits = 64 - index.leading_zeros();
    bits.div_ceil(XA_CHUNK_SHIFT) * XA_CHUNK_SHIFT - XA_CHUNK_SHIFT
}

impl<'a, T> XArray<'a, T> {
    /// Wrap a node arena. All nodes should start vacant.
    pub fn new(nodes: &'a mut [XaNode<T>]) -> Self {
        Self { nodes, root: None }
    }

    /// Linux `xa_empty`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Linux `xa_load`.
    #[must_use]
    pub fn load(&self, index: u64) -> Option<&T> {
        let mut node = self.root?;
        loop {
            let shift = self.nodes[node].shift;
            let offset = slot_offset(index, shift);
            match &self.nodes[node].slots[offset] {
                XaSlot::Empty => return None,
                XaSlot::Value(value) => {
                    if shift == 0 {
                        return Some(value);
                    }
                    return None;
                }
                XaSlot::Node(child) => node = *child,
            }
        }
    }

    /// Linux `xa_store`. `None` erases the index. Returns the previous value.
    pub fn store(&mut self, index: u64, entry: Option<T>) -> Result<Option<T>, Errno> {
        match entry {
            None => self.erase(index),
            Some(value) => self.store_value(index, value),
        }
    }

    /// Linux `xa_erase`.
    pub fn erase(&mut self, index: u64) -> Result<Option<T>, Errno> {
        let Some(root) = self.root else {
            return Ok(None);
        };
        let old = self.take_value(root, index)?;
        self.collapse(root)?;
        if self.nodes[root].count == 0 {
            self.free_node(root);
            self.root = None;
        }
        Ok(old)
    }

    /// Linux `xa_insert`: fail with `EBUSY` if the index is already present.
    pub fn insert(&mut self, index: u64, entry: T) -> Result<(), Errno> {
        if self.load(index).is_some() {
            return Err(Errno::Busy);
        }
        self.store_value(index, entry)?;
        Ok(())
    }

    /// Linux `xa_cmpxchg`: replace only when the slot matches `old`.
    ///
    /// Returns the previous entry. Success is when that previous entry equals `old`.
    pub fn cmpxchg(
        &mut self,
        index: u64,
        old: Option<&T>,
        new: Option<T>,
    ) -> Result<Option<T>, Errno>
    where
        T: Clone + Eq,
    {
        let current = self.load(index).cloned();
        let matches = match (&current, old) {
            (None, None) => true,
            (Some(have), Some(want)) => have == want,
            (None, Some(_)) | (Some(_), None) => false,
        };
        if !matches {
            return Ok(current);
        }
        self.store(index, new)
    }

    /// Linux `xa_alloc`: store `entry` at the first free index in `limit`.
    ///
    /// Returns `EBUSY` when the inclusive range has no free index.
    pub fn alloc(&mut self, entry: T, limit: XaLimit) -> Result<u32, Errno> {
        if limit.min > limit.max {
            return Err(Errno::Busy);
        }
        let id = self.find_free(limit.min, limit.max).ok_or(Errno::Busy)?;
        self.store_value(u64::from(id), entry)?;
        Ok(id)
    }

    /// Linux `xa_alloc_cyclic`. Returns the allocated id and whether the search wrapped.
    pub fn alloc_cyclic(
        &mut self,
        entry: T,
        limit: XaLimit,
        next: &mut u32,
    ) -> Result<(u32, bool), Errno> {
        if limit.min > limit.max {
            return Err(Errno::Busy);
        }
        let start = if *next > limit.max {
            limit.min
        } else if *next > limit.min {
            *next
        } else {
            limit.min
        };
        let (id, wrapped) = if let Some(id) = self.find_free(start, limit.max) {
            (id, false)
        } else if start > limit.min {
            let id = self.find_free(limit.min, limit.max).ok_or(Errno::Busy)?;
            (id, true)
        } else {
            return Err(Errno::Busy);
        };
        self.store_value(u64::from(id), entry)?;
        *next = id.saturating_add(1);
        Ok((id, wrapped))
    }

    fn find_free(&self, min: u32, max: u32) -> Option<u32> {
        if min > max {
            return None;
        }
        let mut id = min;
        loop {
            if self.load(u64::from(id)).is_none() {
                return Some(id);
            }
            if id == max {
                return None;
            }
            id = id.checked_add(1)?;
        }
    }

    /// Linux `xa_find`: first present index `>= *index`, updating `*index`.
    pub fn find(&self, index: &mut u64) -> Option<&T> {
        let start = *index;
        let mut cursor = start;
        loop {
            if let Some(value) = self.load(cursor) {
                *index = cursor;
                return Some(value);
            }
            cursor = cursor.checked_add(1)?;
            if cursor == 0 {
                return None;
            }
            self.root?;
            if cursor > self.max_index() {
                return None;
            }
        }
    }

    fn max_index(&self) -> u64 {
        match self.root {
            None => 0,
            Some(root) => {
                let shift = self.nodes[root].shift;
                if shift >= 64 - XA_CHUNK_SHIFT {
                    u64::MAX
                } else {
                    (1u64 << (shift + XA_CHUNK_SHIFT)) - 1
                }
            }
        }
    }

    fn store_value(&mut self, index: u64, value: T) -> Result<Option<T>, Errno> {
        self.ensure_root(index)?;
        let root = self.root.ok_or(Errno::Nomem)?;
        self.grow_root(index)?;
        let root = self.root.unwrap_or(root);
        self.store_at(root, index, value)
    }

    fn ensure_root(&mut self, index: u64) -> Result<(), Errno> {
        if self.root.is_some() {
            return Ok(());
        }
        let shift = needed_shift(index);
        let root = self.alloc_node(shift)?;
        self.root = Some(root);
        Ok(())
    }

    fn grow_root(&mut self, index: u64) -> Result<(), Errno> {
        let Some(mut root) = self.root else {
            return self.ensure_root(index);
        };
        while needed_shift(index) > self.nodes[root].shift {
            let new_shift = self.nodes[root].shift + XA_CHUNK_SHIFT;
            let new_root = self.alloc_node(new_shift)?;
            self.nodes[new_root].slots[0] = XaSlot::Node(root);
            self.nodes[new_root].count = 1;
            root = new_root;
            self.root = Some(root);
        }
        Ok(())
    }

    fn store_at(&mut self, mut node: usize, index: u64, value: T) -> Result<Option<T>, Errno> {
        loop {
            let shift = self.nodes[node].shift;
            let offset = slot_offset(index, shift);
            if shift == 0 {
                let old = match core::mem::replace(
                    &mut self.nodes[node].slots[offset],
                    XaSlot::Value(value),
                ) {
                    XaSlot::Empty => {
                        self.nodes[node].count = self.nodes[node].count.saturating_add(1);
                        None
                    }
                    XaSlot::Value(prev) => Some(prev),
                    XaSlot::Node(_) => return Err(Errno::Inval),
                };
                return Ok(old);
            }
            let child = match self.nodes[node].slots[offset] {
                XaSlot::Node(child) => child,
                XaSlot::Empty => {
                    let child = self.alloc_node(shift - XA_CHUNK_SHIFT)?;
                    self.nodes[node].slots[offset] = XaSlot::Node(child);
                    self.nodes[node].count = self.nodes[node].count.saturating_add(1);
                    child
                }
                XaSlot::Value(_) => return Err(Errno::Inval),
            };
            node = child;
        }
    }

    fn take_value(&mut self, mut node: usize, index: u64) -> Result<Option<T>, Errno> {
        loop {
            let shift = self.nodes[node].shift;
            let offset = slot_offset(index, shift);
            if shift == 0 {
                return Ok(
                    match core::mem::replace(&mut self.nodes[node].slots[offset], XaSlot::Empty) {
                        XaSlot::Empty => None,
                        XaSlot::Value(prev) => {
                            self.nodes[node].count = self.nodes[node].count.saturating_sub(1);
                            Some(prev)
                        }
                        XaSlot::Node(_) => return Err(Errno::Inval),
                    },
                );
            }
            match self.nodes[node].slots[offset] {
                XaSlot::Node(child) => node = child,
                XaSlot::Empty | XaSlot::Value(_) => return Ok(None),
            }
        }
    }

    fn collapse(&mut self, node: usize) -> Result<(), Errno> {
        let shift = self.nodes[node].shift;
        if shift == 0 {
            return Ok(());
        }
        for offset in 0..XA_CHUNK_SIZE {
            if let XaSlot::Node(child) = self.nodes[node].slots[offset] {
                self.collapse(child)?;
                if self.nodes[child].count == 0 {
                    self.nodes[node].slots[offset] = XaSlot::Empty;
                    self.nodes[node].count = self.nodes[node].count.saturating_sub(1);
                    self.free_node(child);
                }
            }
        }
        Ok(())
    }

    fn alloc_node(&mut self, shift: u32) -> Result<usize, Errno> {
        for (index, node) in self.nodes.iter_mut().enumerate() {
            if !node.used {
                node.used = true;
                node.shift = shift;
                node.count = 0;
                node.slots = core::array::from_fn(|_| XaSlot::Empty);
                return Ok(index);
            }
        }
        Err(Errno::Nomem)
    }

    fn free_node(&mut self, index: usize) {
        if let Some(node) = self.nodes.get_mut(index) {
            node.used = false;
            node.shift = 0;
            node.count = 0;
            node.slots = core::array::from_fn(|_| XaSlot::Empty);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena() -> [XaNode<u32>; 16] {
        core::array::from_fn(|_| XaNode::vacant())
    }

    #[test]
    fn store_load_erase_round_trip() {
        let mut nodes = arena();
        let mut xa = XArray::new(&mut nodes);
        assert!(xa.is_empty());
        assert_eq!(xa.store(0, Some(10)).unwrap(), None);
        assert_eq!(xa.store(63, Some(20)).unwrap(), None);
        assert_eq!(xa.store(64, Some(30)).unwrap(), None);
        assert_eq!(xa.load(0), Some(&10));
        assert_eq!(xa.load(63), Some(&20));
        assert_eq!(xa.load(64), Some(&30));
        assert_eq!(xa.load(1), None);
        assert_eq!(xa.store(0, Some(11)).unwrap(), Some(10));
        assert_eq!(xa.erase(63).unwrap(), Some(20));
        assert_eq!(xa.load(63), None);
        assert!(!xa.is_empty());
        xa.erase(0).unwrap();
        xa.erase(64).unwrap();
        assert!(xa.is_empty());
    }

    #[test]
    fn insert_and_cmpxchg() {
        let mut nodes = arena();
        let mut xa = XArray::new(&mut nodes);
        xa.insert(7, 70).unwrap();
        assert_eq!(xa.insert(7, 71).unwrap_err(), Errno::Busy);
        assert_eq!(xa.cmpxchg(7, Some(&70), Some(71)).unwrap(), Some(70));
        assert_eq!(xa.load(7), Some(&71));
        assert_eq!(xa.cmpxchg(7, Some(&70), Some(72)).unwrap(), Some(71));
        assert_eq!(xa.load(7), Some(&71));
        assert_eq!(xa.cmpxchg(8, None, Some(80)).unwrap(), None);
        assert_eq!(xa.load(8), Some(&80));
    }

    #[test]
    fn find_walks_present_indices() {
        let mut nodes = arena();
        let mut xa = XArray::new(&mut nodes);
        xa.store(2, Some(2)).unwrap();
        xa.store(100, Some(100)).unwrap();
        xa.store(4096, Some(1)).unwrap();
        let mut index = 0;
        assert_eq!(xa.find(&mut index), Some(&2));
        assert_eq!(index, 2);
        index = 3;
        assert_eq!(xa.find(&mut index), Some(&100));
        assert_eq!(index, 100);
        index = 101;
        assert_eq!(xa.find(&mut index), Some(&1));
        assert_eq!(index, 4096);
        index = 4097;
        assert_eq!(xa.find(&mut index), None);
    }

    #[test]
    fn exhausted_arena_returns_enomem() {
        let mut nodes = [XaNode::vacant()];
        let mut xa = XArray::new(&mut nodes);
        xa.store(0, Some(1)).unwrap();
        assert_eq!(xa.store(64, Some(2)).unwrap_err(), Errno::Nomem);
    }

    #[test]
    fn alloc_and_cyclic_reuse_ids() {
        let mut nodes = arena();
        let mut xa = XArray::new(&mut nodes);
        let limit = XaLimit { min: 1, max: 3 };
        assert_eq!(xa.alloc(10, limit).unwrap(), 1);
        assert_eq!(xa.alloc(20, limit).unwrap(), 2);
        assert_eq!(xa.alloc(30, limit).unwrap(), 3);
        assert_eq!(xa.alloc(40, limit).unwrap_err(), Errno::Busy);
        xa.erase(2).unwrap();
        let mut next = 3;
        assert_eq!(xa.alloc_cyclic(22, limit, &mut next).unwrap(), (2, true));
        assert_eq!(next, 3);
        assert_eq!(xa.load(2), Some(&22));
    }
}
