// SPDX-License-Identifier: GPL-2.0-only
//! Lockless-style NULL-terminated lists matching Linux `llist` operations.
//!
//! This slice ports the sequential list semantics: newest-first order,
//! `llist_add`, `llist_del_first`, `llist_del_all`, and `llist_reverse_order`.
//! Links are arena indices so the port stays `forbid(unsafe_code)`. Concurrent
//! cmpxchg use is left for a later SMP slice.

use crate::errno::Errno;

/// Link state for an `llist_node`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Next {
    /// Linux `init_llist_node`: `next == node`, not on any list.
    OffList,
    /// On a list and last (`next == NULL`).
    End,
    /// On a list and followed by another node.
    Node(usize),
}

/// Lockless list head, matching Linux `LLIST_HEAD`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LlistHead {
    first: Option<usize>,
}

/// One lockless-list node in a caller-owned arena.
#[derive(Clone, Debug)]
pub struct LlistNode<T> {
    next: Next,
    /// Payload stored with the node.
    pub value: T,
}

impl LlistHead {
    /// Linux `init_llist_head`.
    #[must_use]
    pub const fn new() -> Self {
        Self { first: None }
    }

    /// Linux `llist_empty`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.first.is_none()
    }

    /// First node index, or `None` when empty.
    #[must_use]
    pub const fn first(self) -> Option<usize> {
        self.first
    }

    /// Rebuild a head from a detached chain, matching a non-empty `llist_head`.
    #[must_use]
    pub const fn from_first(first: Option<usize>) -> Self {
        Self { first }
    }
}

impl Default for LlistHead {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> LlistNode<T> {
    /// Linux `init_llist_node`.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            next: Next::OffList,
            value,
        }
    }

    /// Linux `llist_on_list`.
    #[must_use]
    pub const fn on_list(&self) -> bool {
        !matches!(self.next, Next::OffList)
    }
}

fn node_ref<T>(nodes: &[LlistNode<T>], index: usize) -> Result<&LlistNode<T>, Errno> {
    nodes.get(index).ok_or(Errno::Inval)
}

fn node_mut<T>(nodes: &mut [LlistNode<T>], index: usize) -> Result<&mut LlistNode<T>, Errno> {
    nodes.get_mut(index).ok_or(Errno::Inval)
}

fn successor(next: Next) -> Option<usize> {
    match next {
        Next::Node(index) => Some(index),
        Next::OffList | Next::End => None,
    }
}

/// Linux `llist_next` for an on-list node.
pub fn llist_next<T>(nodes: &[LlistNode<T>], node: usize) -> Result<Option<usize>, Errno> {
    Ok(successor(node_ref(nodes, node)?.next))
}

/// Linux `llist_add`. Returns `true` if the list was empty before the add.
pub fn llist_add<T>(
    nodes: &mut [LlistNode<T>],
    head: &mut LlistHead,
    new: usize,
) -> Result<bool, Errno> {
    llist_add_batch(nodes, head, new, new)
}

/// Linux `llist_add_batch`. A singleton must be off-list; a longer batch must
/// already be linked from `new_first` through `new_last`.
pub fn llist_add_batch<T>(
    nodes: &mut [LlistNode<T>],
    head: &mut LlistHead,
    new_first: usize,
    new_last: usize,
) -> Result<bool, Errno> {
    node_ref(nodes, new_first)?;
    node_ref(nodes, new_last)?;
    if new_first == new_last {
        if node_ref(nodes, new_first)?.on_list() {
            return Err(Errno::Busy);
        }
    } else if !node_ref(nodes, new_first)?.on_list() {
        return Err(Errno::Inval);
    }
    let was_empty = head.first.is_none();
    let last_next = match head.first {
        None => Next::End,
        Some(first) => Next::Node(first),
    };
    node_mut(nodes, new_last)?.next = last_next;
    head.first = Some(new_first);
    Ok(was_empty)
}

/// Linux `llist_del_first`. Returns the newest node, still marked on-list.
pub fn llist_del_first<T>(
    nodes: &mut [LlistNode<T>],
    head: &mut LlistHead,
) -> Result<Option<usize>, Errno> {
    let Some(entry) = head.first else {
        return Ok(None);
    };
    let next = successor(node_ref(nodes, entry)?.next);
    head.first = next;
    Ok(Some(entry))
}

/// Linux `llist_del_first_init`.
pub fn llist_del_first_init<T>(
    nodes: &mut [LlistNode<T>],
    head: &mut LlistHead,
) -> Result<Option<usize>, Errno> {
    let entry = llist_del_first(nodes, head)?;
    if let Some(index) = entry {
        node_mut(nodes, index)?.next = Next::OffList;
    }
    Ok(entry)
}

/// Linux `llist_del_first_this`.
pub fn llist_del_first_this<T>(
    nodes: &mut [LlistNode<T>],
    head: &mut LlistHead,
    this: usize,
) -> Result<bool, Errno> {
    node_ref(nodes, this)?;
    if head.first != Some(this) {
        return Ok(false);
    }
    llist_del_first(nodes, head)?;
    Ok(true)
}

/// Linux `llist_del_all`. Returns the detached newest-first chain.
pub fn llist_del_all(head: &mut LlistHead) -> Option<usize> {
    let first = head.first;
    head.first = None;
    first
}

/// Linux `llist_reverse_order` on a detached chain. Returns the new first node.
pub fn llist_reverse_order<T>(
    nodes: &mut [LlistNode<T>],
    mut head: Option<usize>,
) -> Result<Option<usize>, Errno> {
    let mut new_head = None;
    while let Some(index) = head {
        let next = successor(node_ref(nodes, index)?.next);
        node_mut(nodes, index)?.next = match new_head {
            None => Next::End,
            Some(prev) => Next::Node(prev),
        };
        new_head = Some(index);
        head = next;
    }
    Ok(new_head)
}

/// Collect a detached or live chain newest-first.
pub fn llist_indices<T>(
    nodes: &[LlistNode<T>],
    mut head: Option<usize>,
) -> Result<([usize; 64], usize), Errno> {
    let mut out = [0usize; 64];
    let mut len = 0usize;
    while let Some(index) = head {
        if len >= out.len() {
            return Err(Errno::Overflow);
        }
        out[len] = index;
        len += 1;
        head = successor(node_ref(nodes, index)?.next);
        if len > nodes.len() {
            return Err(Errno::Loop);
        }
    }
    Ok((out, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena() -> [LlistNode<u32>; 4] {
        [
            LlistNode::new(10),
            LlistNode::new(20),
            LlistNode::new(30),
            LlistNode::new(40),
        ]
    }

    fn collect(nodes: &[LlistNode<u32>], head: Option<usize>) -> [u32; 4] {
        let (idx, len) = llist_indices(nodes, head).unwrap();
        let mut out = [0u32; 4];
        for i in 0..len {
            out[i] = nodes[idx[i]].value;
        }
        out
    }

    #[test]
    fn add_is_newest_first_and_reports_empty() {
        let mut nodes = arena();
        let mut head = LlistHead::new();
        assert!(head.is_empty());
        assert!(llist_add(&mut nodes, &mut head, 0).unwrap());
        assert!(!llist_add(&mut nodes, &mut head, 1).unwrap());
        llist_add(&mut nodes, &mut head, 2).unwrap();
        assert_eq!(collect(&nodes, head.first()), [30, 20, 10, 0]);
        assert!(nodes[2].on_list());
        assert_eq!(llist_next(&nodes, 2).unwrap(), Some(1));
    }

    #[test]
    fn del_first_and_del_all() {
        let mut nodes = arena();
        let mut head = LlistHead::new();
        llist_add(&mut nodes, &mut head, 0).unwrap();
        llist_add(&mut nodes, &mut head, 1).unwrap();
        llist_add(&mut nodes, &mut head, 2).unwrap();
        assert_eq!(llist_del_first(&mut nodes, &mut head).unwrap(), Some(2));
        assert_eq!(collect(&nodes, head.first()), [20, 10, 0, 0]);
        assert!(!llist_del_first_this(&mut nodes, &mut head, 0).unwrap());
        assert!(llist_del_first_this(&mut nodes, &mut head, 1).unwrap());
        let detached = llist_del_all(&mut head);
        assert!(head.is_empty());
        assert_eq!(collect(&nodes, detached), [10, 0, 0, 0]);
        assert_eq!(llist_del_first(&mut nodes, &mut head).unwrap(), None);
    }

    #[test]
    fn reverse_and_del_first_init() {
        let mut nodes = arena();
        let mut head = LlistHead::new();
        llist_add(&mut nodes, &mut head, 0).unwrap();
        llist_add(&mut nodes, &mut head, 1).unwrap();
        llist_add(&mut nodes, &mut head, 2).unwrap();
        let chain = llist_del_all(&mut head);
        let reversed = llist_reverse_order(&mut nodes, chain).unwrap();
        assert_eq!(collect(&nodes, reversed), [10, 20, 30, 0]);
        head = LlistHead::from_first(reversed);
        assert_eq!(
            llist_del_first_init(&mut nodes, &mut head).unwrap(),
            Some(0)
        );
        assert!(!nodes[0].on_list());
    }
}
