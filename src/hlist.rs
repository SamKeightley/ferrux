// SPDX-License-Identifier: GPL-2.0-only
//! Hash lists matching Linux `hlist_head` / `hlist_node` operations.
//!
//! Heads store a single first-link, matching Linux hash-table lists. Links are
//! arena indices so the port stays `forbid(unsafe_code)`.

use crate::errno::Errno;

/// Hash-list head with a single first pointer, matching Linux `HLIST_HEAD`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HlistHead {
    first: Option<usize>,
}

/// One hash-list node in a caller-owned arena.
#[derive(Clone, Debug)]
pub struct HlistNode<T> {
    next: Option<usize>,
    prev: Option<usize>,
    hashed: bool,
    /// Payload stored with the node.
    pub value: T,
}

impl HlistHead {
    /// Linux `INIT_HLIST_HEAD`.
    #[must_use]
    pub const fn new() -> Self {
        Self { first: None }
    }

    /// Linux `hlist_empty`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.first.is_none()
    }

    /// First node index, or `None` when empty.
    #[must_use]
    pub const fn first(self) -> Option<usize> {
        self.first
    }
}

impl Default for HlistHead {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HlistNode<T> {
    /// Linux `INIT_HLIST_NODE`: unhashed node.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            next: None,
            prev: None,
            hashed: false,
            value,
        }
    }

    /// Linux `hlist_unhashed`.
    #[must_use]
    pub const fn unhashed(&self) -> bool {
        !self.hashed
    }
}

fn node_ref<T>(nodes: &[HlistNode<T>], index: usize) -> Result<&HlistNode<T>, Errno> {
    nodes.get(index).ok_or(Errno::Inval)
}

fn node_mut<T>(nodes: &mut [HlistNode<T>], index: usize) -> Result<&mut HlistNode<T>, Errno> {
    nodes.get_mut(index).ok_or(Errno::Inval)
}

fn set_pprev<T>(
    nodes: &mut [HlistNode<T>],
    head: &mut HlistHead,
    prev: Option<usize>,
    node: Option<usize>,
) {
    match prev {
        None => head.first = node,
        Some(prev) => {
            if let Some(prev_node) = nodes.get_mut(prev) {
                prev_node.next = node;
            }
        }
    }
}

/// Linux `hlist_add_head`: insert at the front of the list.
pub fn hlist_add_head<T>(
    nodes: &mut [HlistNode<T>],
    head: &mut HlistHead,
    new: usize,
) -> Result<(), Errno> {
    let first = head.first;
    if let Some(first) = first {
        node_ref(nodes, first)?;
    }
    {
        let node = node_mut(nodes, new)?;
        if node.hashed {
            return Err(Errno::Busy);
        }
        node.next = first;
        node.prev = None;
        node.hashed = true;
    }
    if let Some(first) = first {
        node_mut(nodes, first)?.prev = Some(new);
    }
    head.first = Some(new);
    Ok(())
}

/// Linux `hlist_add_before`: insert `new` immediately before `next`.
pub fn hlist_add_before<T>(
    nodes: &mut [HlistNode<T>],
    head: &mut HlistHead,
    new: usize,
    next: usize,
) -> Result<(), Errno> {
    if new == next {
        return Err(Errno::Inval);
    }
    let prev = {
        let next_node = node_ref(nodes, next)?;
        if !next_node.hashed {
            return Err(Errno::Inval);
        }
        next_node.prev
    };
    {
        let node = node_mut(nodes, new)?;
        if node.hashed {
            return Err(Errno::Busy);
        }
        node.prev = prev;
        node.next = Some(next);
        node.hashed = true;
    }
    node_mut(nodes, next)?.prev = Some(new);
    set_pprev(nodes, head, prev, Some(new));
    Ok(())
}

/// Linux `hlist_add_behind`: insert `new` immediately after `prev`.
pub fn hlist_add_behind<T>(
    nodes: &mut [HlistNode<T>],
    new: usize,
    prev: usize,
) -> Result<(), Errno> {
    if new == prev {
        return Err(Errno::Inval);
    }
    let next = {
        let prev_node = node_ref(nodes, prev)?;
        if !prev_node.hashed {
            return Err(Errno::Inval);
        }
        prev_node.next
    };
    if let Some(next) = next {
        node_ref(nodes, next)?;
    }
    {
        let node = node_mut(nodes, new)?;
        if node.hashed {
            return Err(Errno::Busy);
        }
        node.next = next;
        node.prev = Some(prev);
        node.hashed = true;
    }
    node_mut(nodes, prev)?.next = Some(new);
    if let Some(next) = next {
        node_mut(nodes, next)?.prev = Some(new);
    }
    Ok(())
}

fn hlist_unlink<T>(
    nodes: &mut [HlistNode<T>],
    head: &mut HlistHead,
    entry: usize,
) -> Result<(), Errno> {
    let (prev, next) = {
        let node = node_ref(nodes, entry)?;
        if !node.hashed {
            return Err(Errno::Inval);
        }
        (node.prev, node.next)
    };
    set_pprev(nodes, head, prev, next);
    if let Some(next) = next {
        node_mut(nodes, next)?.prev = prev;
    }
    Ok(())
}

/// Linux `hlist_del`: unlink and leave the node hashed-looking but detached.
pub fn hlist_del<T>(
    nodes: &mut [HlistNode<T>],
    head: &mut HlistHead,
    entry: usize,
) -> Result<(), Errno> {
    hlist_unlink(nodes, head, entry)?;
    let node = node_mut(nodes, entry)?;
    node.next = None;
    node.prev = None;
    node.hashed = true;
    Ok(())
}

/// Linux `hlist_del_init`: unlink and leave the node unhashed.
pub fn hlist_del_init<T>(
    nodes: &mut [HlistNode<T>],
    head: &mut HlistHead,
    entry: usize,
) -> Result<(), Errno> {
    if node_ref(nodes, entry)?.unhashed() {
        return Ok(());
    }
    hlist_unlink(nodes, head, entry)?;
    let node = node_mut(nodes, entry)?;
    node.next = None;
    node.prev = None;
    node.hashed = false;
    Ok(())
}

/// Linux `hlist_move_list`: move every node from `old` onto empty `new`.
pub fn hlist_move_list<T>(
    nodes: &mut [HlistNode<T>],
    old: &mut HlistHead,
    new: &mut HlistHead,
) -> Result<(), Errno> {
    if !new.is_empty() {
        return Err(Errno::Busy);
    }
    new.first = old.first;
    if let Some(first) = new.first {
        node_mut(nodes, first)?.prev = None;
    }
    old.first = None;
    Ok(())
}

/// Linux `hlist_is_singular_node`.
pub fn hlist_is_singular_node<T>(
    nodes: &[HlistNode<T>],
    head: HlistHead,
    node: usize,
) -> Result<bool, Errno> {
    let entry = node_ref(nodes, node)?;
    Ok(entry.next.is_none() && entry.prev.is_none() && head.first == Some(node))
}

/// Walk from the head and count nodes.
pub fn hlist_count_nodes<T>(nodes: &[HlistNode<T>], head: HlistHead) -> Result<usize, Errno> {
    let mut count = 0usize;
    let mut cursor = head.first;
    while let Some(index) = cursor {
        count = count.checked_add(1).ok_or(Errno::Overflow)?;
        if count > nodes.len() {
            return Err(Errno::Loop);
        }
        cursor = node_ref(nodes, index)?.next;
    }
    Ok(count)
}

/// Collect node indices from first to last.
pub fn hlist_indices<T>(
    nodes: &[HlistNode<T>],
    head: HlistHead,
) -> Result<([usize; 64], usize), Errno> {
    let mut out = [0usize; 64];
    let mut len = 0usize;
    let mut cursor = head.first;
    while let Some(index) = cursor {
        if len >= out.len() {
            return Err(Errno::Overflow);
        }
        out[len] = index;
        len += 1;
        cursor = node_ref(nodes, index)?.next;
        if len > nodes.len() {
            return Err(Errno::Loop);
        }
    }
    Ok((out, len))
}

/// Next node after `entry`, or `None` at the end.
pub fn hlist_next<T>(nodes: &[HlistNode<T>], entry: usize) -> Result<Option<usize>, Errno> {
    Ok(node_ref(nodes, entry)?.next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena() -> [HlistNode<u32>; 4] {
        [
            HlistNode::new(10),
            HlistNode::new(20),
            HlistNode::new(30),
            HlistNode::new(40),
        ]
    }

    fn collect(nodes: &[HlistNode<u32>], head: HlistHead) -> [u32; 4] {
        let (idx, len) = hlist_indices(nodes, head).unwrap();
        let mut out = [0u32; 4];
        for i in 0..len {
            out[i] = nodes[idx[i]].value;
        }
        out
    }

    #[test]
    fn add_head_is_stack_order() {
        let mut nodes = arena();
        let mut head = HlistHead::new();
        assert!(head.is_empty());
        hlist_add_head(&mut nodes, &mut head, 0).unwrap();
        hlist_add_head(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(collect(&nodes, head), [20, 10, 0, 0]);
        assert_eq!(hlist_count_nodes(&nodes, head).unwrap(), 2);
        assert!(!nodes[0].unhashed());
        assert!(!hlist_is_singular_node(&nodes, head, 1).unwrap());
    }

    #[test]
    fn add_before_and_behind() {
        let mut nodes = arena();
        let mut head = HlistHead::new();
        hlist_add_head(&mut nodes, &mut head, 0).unwrap();
        hlist_add_behind(&mut nodes, 1, 0).unwrap();
        hlist_add_before(&mut nodes, &mut head, 2, 0).unwrap();
        assert_eq!(collect(&nodes, head), [30, 10, 20, 0]);
        hlist_del_init(&mut nodes, &mut head, 0).unwrap();
        assert!(nodes[0].unhashed());
        assert_eq!(collect(&nodes, head), [30, 20, 0, 0]);
    }

    #[test]
    fn move_list_transfers_nodes() {
        let mut nodes = arena();
        let mut old = HlistHead::new();
        let mut new = HlistHead::new();
        hlist_add_head(&mut nodes, &mut old, 0).unwrap();
        hlist_add_head(&mut nodes, &mut old, 1).unwrap();
        hlist_move_list(&mut nodes, &mut old, &mut new).unwrap();
        assert!(old.is_empty());
        assert_eq!(collect(&nodes, new), [20, 10, 0, 0]);
        let mut occupied = HlistHead::new();
        hlist_add_head(&mut nodes, &mut occupied, 2).unwrap();
        assert_eq!(
            hlist_move_list(&mut nodes, &mut new, &mut occupied).unwrap_err(),
            Errno::Busy
        );
    }

    #[test]
    fn rejects_double_hash_and_bad_index() {
        let mut nodes = arena();
        let mut head = HlistHead::new();
        hlist_add_head(&mut nodes, &mut head, 0).unwrap();
        assert_eq!(
            hlist_add_head(&mut nodes, &mut head, 0).unwrap_err(),
            Errno::Busy
        );
        assert_eq!(
            hlist_add_head(&mut nodes, &mut head, 9).unwrap_err(),
            Errno::Inval
        );
        hlist_del(&mut nodes, &mut head, 0).unwrap();
        assert!(head.is_empty());
        assert!(!nodes[0].unhashed());
    }
}
