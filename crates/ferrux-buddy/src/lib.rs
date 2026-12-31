//! Deterministic, zero-allocation binary buddy allocator over flat state arrays.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeState {
    Free,
    Split,
    Allocated,
}

/// Zero-allocation binary buddy allocator managing `1 << MAX_ORDER` blocks.
///
/// The const generic `NODES` must equal `(1 << (MAX_ORDER + 1)) - 1`, verified by [`Self::new`].
#[derive(Debug, Clone, Copy)]
pub struct BuddyAllocator<const MAX_ORDER: usize, const NODES: usize> {
    states: [NodeState; NODES],
    free_blocks: usize,
}

impl<const MAX_ORDER: usize, const NODES: usize> BuddyAllocator<MAX_ORDER, NODES> {
    /// Creates a new buddy allocator with one free block covering all `1 << MAX_ORDER` units.
    ///
    /// Returns [`Errno::Einval`] if `MAX_ORDER` would overflow `usize` or if
    /// `NODES != (1 << (MAX_ORDER + 1)) - 1`.
    pub const fn new() -> Result<Self, Errno> {
        let max_allowed = (usize::BITS as usize).saturating_sub(2);
        if MAX_ORDER > max_allowed {
            return Err(Errno::Einval);
        }
        let expected_nodes = (1usize << MAX_ORDER.saturating_add(1)).saturating_sub(1);
        if NODES != expected_nodes {
            return Err(Errno::Einval);
        }
        Ok(Self {
            states: [NodeState::Free; NODES],
            free_blocks: 1usize << MAX_ORDER,
        })
    }

    /// Returns total managed blocks (`1 << MAX_ORDER`).
    #[must_use]
    pub const fn total_blocks(&self) -> usize {
        1usize << MAX_ORDER
    }

    /// Returns currently free blocks.
    #[must_use]
    pub const fn free_blocks(&self) -> usize {
        self.free_blocks
    }

    /// Returns currently allocated blocks.
    #[must_use]
    pub const fn allocated_blocks(&self) -> usize {
        self.total_blocks().saturating_sub(self.free_blocks)
    }

    fn node_is_available(&self, node: usize) -> bool {
        if node == 0 {
            return self.states.first().copied() == Some(NodeState::Free);
        }
        let mut cur = node;
        if self.states.get(cur).copied() != Some(NodeState::Free) {
            return false;
        }
        // Every ancestor must be marked Split for this node to be an active free block.
        while cur > 0 {
            let parent = cur.saturating_sub(1) / 2;
            if self.states.get(parent).copied() != Some(NodeState::Split) {
                return false;
            }
            cur = parent;
        }
        true
    }

    fn find_free_at_order(&self, order: usize) -> Option<(usize, usize)> {
        let level = MAX_ORDER.checked_sub(order)?;
        let count = 1usize << level;
        let level_start = count.checked_sub(1)?;
        for pos in 0..count {
            let node = level_start.checked_add(pos)?;
            if self.node_is_available(node) {
                let block_index = pos.checked_shl(order as u32)?;
                return Some((node, block_index));
            }
        }
        None
    }

    /// Allocates a block of `1 << order` contiguous units and returns its aligned block index.
    ///
    /// Splits larger free blocks on demand. Returns [`Errno::Einval`] if `order > MAX_ORDER`,
    /// or [`Errno::Enomem`] if no suitable block is available.
    pub fn alloc_order(&mut self, order: usize) -> Result<usize, Errno> {
        if order > MAX_ORDER {
            return Err(Errno::Einval);
        }

        let mut search_order = order;
        let (mut node, mut block_index) = loop {
            if let Some(found) = self.find_free_at_order(search_order) {
                break found;
            }
            if search_order == MAX_ORDER {
                return Err(Errno::Enomem);
            }
            search_order = search_order.saturating_add(1);
        };

        while search_order > order {
            if let Some(slot) = self.states.get_mut(node) {
                *slot = NodeState::Split;
            }
            let left = node.checked_mul(2).and_then(|n| n.checked_add(1)).ok_or(Errno::Enomem)?;
            let right = left.checked_add(1).ok_or(Errno::Enomem)?;
            if let Some(slot) = self.states.get_mut(left) {
                *slot = NodeState::Free;
            }
            if let Some(slot) = self.states.get_mut(right) {
                *slot = NodeState::Free;
            }
            node = left;
            search_order = search_order.saturating_sub(1);
        }

        if let Some(slot) = self.states.get_mut(node) {
            *slot = NodeState::Allocated;
        }
        let block_size = 1usize << order;
        self.free_blocks = self.free_blocks.saturating_sub(block_size);
        let _ = block_index;
        let level = MAX_ORDER.saturating_sub(order);
        let level_start = (1usize << level).saturating_sub(1);
        let pos = node.saturating_sub(level_start);
        block_index = pos.checked_shl(order as u32).ok_or(Errno::Enomem)?;
        Ok(block_index)
    }

    /// Frees a previously allocated block at `block_index` of `order`, coalescing free buddies.
    ///
    /// Rejects invalid order, out-of-bounds/misaligned indices, and double-free with
    /// [`Errno::Einval`].
    pub fn free_order(&mut self, block_index: usize, order: usize) -> Result<(), Errno> {
        if order > MAX_ORDER {
            return Err(Errno::Einval);
        }
        let block_size = 1usize << order;
        if block_index >= self.total_blocks() || !block_index.is_multiple_of(block_size) {
            return Err(Errno::Einval);
        }

        let level = MAX_ORDER.saturating_sub(order);
        let level_start = (1usize << level).saturating_sub(1);
        let pos = block_index >> order;
        let mut node = level_start.checked_add(pos).ok_or(Errno::Einval)?;

        if self.states.get(node).copied() != Some(NodeState::Allocated) {
            return Err(Errno::Einval);
        }
        if let Some(slot) = self.states.get_mut(node) {
            *slot = NodeState::Free;
        }
        self.free_blocks = self.free_blocks.saturating_add(block_size);

        while node > 0 {
            let buddy = if node.is_multiple_of(2) {
                node.saturating_sub(1)
            } else {
                node.saturating_add(1)
            };
            if self.states.get(buddy).copied() != Some(NodeState::Free) {
                break;
            }
            let parent = node.saturating_sub(1) / 2;
            if let Some(slot) = self.states.get_mut(parent) {
                *slot = NodeState::Free;
            }
            node = parent;
        }

        Ok(())
    }
}
