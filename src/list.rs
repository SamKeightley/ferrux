// SPDX-License-Identifier: GPL-2.0-only
//! Circular doubly-linked lists matching Linux `list_head` operations.
//!
//! Links are arena indices rather than pointers so the port stays
//! `forbid(unsafe_code)`. Semantics follow `include/linux/list.h`.

use crate::errno::Errno;

/// Sentinel link that stands for the list head, matching `head->next == head`.
pub(crate) const SENTINEL: usize = usize::MAX;

/// One intrusive list node stored in a caller-owned arena.
#[derive(Clone, Debug)]
pub struct ListNode<T> {
    prev: usize,
    next: usize,
    linked: bool,
    /// Payload stored with the node.
    pub value: T,
}

impl<T> ListNode<T> {
    /// Create an unlinked node, matching a freshly declared entry.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            prev: SENTINEL,
            next: SENTINEL,
            linked: false,
            value,
        }
    }

    pub(crate) const fn next_index(&self) -> usize {
        self.next
    }

    pub(crate) const fn prev_index(&self) -> usize {
        self.prev
    }

    pub(crate) fn set_next_index(&mut self, next: usize) {
        self.next = next;
    }

    pub(crate) fn set_prev_index(&mut self, prev: usize) {
        self.prev = prev;
    }
}

/// Circular list head, matching Linux `LIST_HEAD`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListHead {
    next: usize,
    prev: usize,
}

impl ListHead {
    /// Linux `INIT_LIST_HEAD`: an empty list points at itself.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next: SENTINEL,
            prev: SENTINEL,
        }
    }

    /// Linux `list_empty`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.next == SENTINEL
    }

    /// Linux `list_is_singular`.
    #[must_use]
    pub const fn is_singular(self) -> bool {
        !self.is_empty() && self.next == self.prev
    }

    /// First node index, or `None` when empty.
    #[must_use]
    pub const fn first(self) -> Option<usize> {
        if self.next == SENTINEL {
            None
        } else {
            Some(self.next)
        }
    }

    /// Last node index, or `None` when empty.
    #[must_use]
    pub const fn last(self) -> Option<usize> {
        if self.prev == SENTINEL {
            None
        } else {
            Some(self.prev)
        }
    }

    pub(crate) const fn next_index(self) -> usize {
        self.next
    }

    pub(crate) const fn prev_index(self) -> usize {
        self.prev
    }

    pub(crate) fn set_next_index(&mut self, next: usize) {
        self.next = next;
    }

    pub(crate) fn set_prev_index(&mut self, prev: usize) {
        self.prev = prev;
    }
}

impl Default for ListHead {
    fn default() -> Self {
        Self::new()
    }
}

fn node_mut<T>(nodes: &mut [ListNode<T>], index: usize) -> Result<&mut ListNode<T>, Errno> {
    nodes.get_mut(index).ok_or(Errno::Inval)
}

fn node_ref<T>(nodes: &[ListNode<T>], index: usize) -> Result<&ListNode<T>, Errno> {
    nodes.get(index).ok_or(Errno::Inval)
}

fn set_next<T>(nodes: &mut [ListNode<T>], head: &mut ListHead, link: usize, next: usize) {
    if link == SENTINEL {
        head.next = next;
    } else if let Some(node) = nodes.get_mut(link) {
        node.next = next;
    }
}

fn set_prev<T>(nodes: &mut [ListNode<T>], head: &mut ListHead, link: usize, prev: usize) {
    if link == SENTINEL {
        head.prev = prev;
    } else if let Some(node) = nodes.get_mut(link) {
        node.prev = prev;
    }
}

/// Linux `__list_add`: insert `new` between `prev` and `next`.
fn list_add_between<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    new: usize,
    prev: usize,
    next: usize,
) -> Result<(), Errno> {
    {
        let node = node_mut(nodes, new)?;
        if node.linked {
            return Err(Errno::Busy);
        }
        node.prev = prev;
        node.next = next;
        node.linked = true;
    }
    set_next(nodes, head, prev, new);
    set_prev(nodes, head, next, new);
    Ok(())
}

/// Linux `list_add`: insert after the head (stack).
pub fn list_add<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    new: usize,
) -> Result<(), Errno> {
    list_add_between(nodes, head, new, SENTINEL, head.next)
}

/// Linux `list_add_tail`: insert before the head (queue).
pub fn list_add_tail<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    new: usize,
) -> Result<(), Errno> {
    list_add_between(nodes, head, new, head.prev, SENTINEL)
}

/// Linux `list_del`: unlink `entry`. The node is left unlinked, not poisoned.
pub fn list_del<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    entry: usize,
) -> Result<(), Errno> {
    let (prev, next) = {
        let node = node_ref(nodes, entry)?;
        if !node.linked {
            return Err(Errno::Inval);
        }
        (node.prev, node.next)
    };
    set_next(nodes, head, prev, next);
    set_prev(nodes, head, next, prev);
    let node = node_mut(nodes, entry)?;
    node.prev = SENTINEL;
    node.next = SENTINEL;
    node.linked = false;
    Ok(())
}

/// Linux `list_del_init`: unlink and reinitialize the entry.
pub fn list_del_init<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    entry: usize,
) -> Result<(), Errno> {
    list_del(nodes, head, entry)
}

/// Linux `list_replace`: put `new` in `old`'s position.
pub fn list_replace<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    old: usize,
    new: usize,
) -> Result<(), Errno> {
    if old == new {
        return Ok(());
    }
    let (prev, next) = {
        let old_node = node_ref(nodes, old)?;
        if !old_node.linked {
            return Err(Errno::Inval);
        }
        (old_node.prev, old_node.next)
    };
    {
        let new_node = node_mut(nodes, new)?;
        if new_node.linked {
            return Err(Errno::Busy);
        }
        new_node.prev = prev;
        new_node.next = next;
        new_node.linked = true;
    }
    set_next(nodes, head, prev, new);
    set_prev(nodes, head, next, new);
    let old_node = node_mut(nodes, old)?;
    old_node.prev = SENTINEL;
    old_node.next = SENTINEL;
    old_node.linked = false;
    Ok(())
}

/// Linux `list_move`: unlink `entry` and `list_add` it on `head`.
pub fn list_move<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    entry: usize,
) -> Result<(), Errno> {
    list_del(nodes, head, entry)?;
    list_add(nodes, head, entry)
}

/// Linux `list_move_tail`.
pub fn list_move_tail<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    entry: usize,
) -> Result<(), Errno> {
    list_del(nodes, head, entry)?;
    list_add_tail(nodes, head, entry)
}

/// Linux `list_rotate_left`.
pub fn list_rotate_left<T>(nodes: &mut [ListNode<T>], head: &mut ListHead) -> Result<(), Errno> {
    if let Some(first) = head.first() {
        list_move_tail(nodes, head, first)?;
    }
    Ok(())
}

/// Linux `list_is_first`.
pub fn list_is_first(head: ListHead, entry: usize) -> bool {
    head.next == entry
}

/// Linux `list_is_last`.
pub fn list_is_last(head: ListHead, entry: usize) -> bool {
    head.prev == entry
}

/// Linux `list_empty_careful` for this single-threaded port: both ends agree.
#[must_use]
pub fn list_empty_careful(head: ListHead) -> bool {
    head.next == SENTINEL && head.prev == SENTINEL
}

/// Count nodes by walking from the head, matching `list_count_nodes`.
pub fn list_count_nodes<T>(nodes: &[ListNode<T>], head: ListHead) -> Result<usize, Errno> {
    let mut count = 0usize;
    let mut cursor = head.next;
    while cursor != SENTINEL {
        count = count.checked_add(1).ok_or(Errno::Overflow)?;
        if count > nodes.len() {
            return Err(Errno::Loop);
        }
        cursor = node_ref(nodes, cursor)?.next;
    }
    Ok(count)
}

/// Collect node indices from first to last.
pub fn list_indices<T>(
    nodes: &[ListNode<T>],
    head: ListHead,
) -> Result<([usize; 64], usize), Errno> {
    let mut out = [0usize; 64];
    let mut len = 0usize;
    let mut cursor = head.next;
    while cursor != SENTINEL {
        if len >= out.len() {
            return Err(Errno::Overflow);
        }
        out[len] = cursor;
        len += 1;
        cursor = node_ref(nodes, cursor)?.next;
        if len > nodes.len() {
            return Err(Errno::Loop);
        }
    }
    Ok((out, len))
}

/// Linux `list_splice`: insert `from` after `head` (stack order).
pub fn list_splice<T>(
    nodes: &mut [ListNode<T>],
    from: &mut ListHead,
    head: &mut ListHead,
) -> Result<(), Errno> {
    splice_between(nodes, from, head, SENTINEL, head.next)
}

/// Linux `list_splice_tail`: insert `from` before `head` (queue order).
pub fn list_splice_tail<T>(
    nodes: &mut [ListNode<T>],
    from: &mut ListHead,
    head: &mut ListHead,
) -> Result<(), Errno> {
    splice_between(nodes, from, head, head.prev, SENTINEL)
}

/// Linux `list_splice_init`.
pub fn list_splice_init<T>(
    nodes: &mut [ListNode<T>],
    from: &mut ListHead,
    head: &mut ListHead,
) -> Result<(), Errno> {
    list_splice(nodes, from, head)?;
    *from = ListHead::new();
    Ok(())
}

fn splice_between<T>(
    nodes: &mut [ListNode<T>],
    from: &ListHead,
    head: &mut ListHead,
    prev: usize,
    next: usize,
) -> Result<(), Errno> {
    if from.is_empty() {
        return Ok(());
    }
    let first = from.next;
    let last = from.prev;
    node_ref(nodes, first)?;
    node_ref(nodes, last)?;
    set_prev(nodes, head, first, prev);
    set_next(nodes, head, prev, first);
    set_next(nodes, head, last, next);
    set_prev(nodes, head, next, last);
    Ok(())
}

/// Next node after `entry`, or `None` at the end.
pub fn list_next<T>(nodes: &[ListNode<T>], entry: usize) -> Result<Option<usize>, Errno> {
    let next = node_ref(nodes, entry)?.next;
    if next == SENTINEL {
        Ok(None)
    } else {
        Ok(Some(next))
    }
}

/// Previous node before `entry`, or `None` at the start.
pub fn list_prev<T>(nodes: &[ListNode<T>], entry: usize) -> Result<Option<usize>, Errno> {
    let prev = node_ref(nodes, entry)?.prev;
    if prev == SENTINEL {
        Ok(None)
    } else {
        Ok(Some(prev))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena() -> [ListNode<u32>; 4] {
        [
            ListNode::new(10),
            ListNode::new(20),
            ListNode::new(30),
            ListNode::new(40),
        ]
    }

    fn collect(nodes: &[ListNode<u32>], head: ListHead) -> [u32; 4] {
        let (idx, len) = list_indices(nodes, head).unwrap();
        let mut out = [0u32; 4];
        for i in 0..len {
            out[i] = nodes[idx[i]].value;
        }
        out
    }

    #[test]
    fn add_is_stack_and_add_tail_is_queue() {
        let mut nodes = arena();
        let mut head = ListHead::new();
        assert!(head.is_empty());
        list_add(&mut nodes, &mut head, 0).unwrap();
        list_add(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(collect(&nodes, head), [20, 10, 0, 0]);
        list_add_tail(&mut nodes, &mut head, 2).unwrap();
        assert_eq!(collect(&nodes, head), [20, 10, 30, 0]);
        assert_eq!(list_count_nodes(&nodes, head).unwrap(), 3);
        assert!(!head.is_singular());
        assert!(list_is_first(head, 1));
        assert!(list_is_last(head, 2));
    }

    #[test]
    fn del_and_replace_and_rotate() {
        let mut nodes = arena();
        let mut head = ListHead::new();
        list_add_tail(&mut nodes, &mut head, 0).unwrap();
        list_add_tail(&mut nodes, &mut head, 1).unwrap();
        list_add_tail(&mut nodes, &mut head, 2).unwrap();
        list_del(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(collect(&nodes, head), [10, 30, 0, 0]);
        list_replace(&mut nodes, &mut head, 0, 3).unwrap();
        assert_eq!(collect(&nodes, head), [40, 30, 0, 0]);
        list_rotate_left(&mut nodes, &mut head).unwrap();
        assert_eq!(collect(&nodes, head), [30, 40, 0, 0]);
        list_del_init(&mut nodes, &mut head, 2).unwrap();
        list_del_init(&mut nodes, &mut head, 3).unwrap();
        assert!(head.is_empty());
        assert!(list_empty_careful(head));
    }

    #[test]
    fn splice_moves_nodes_in_linux_order() {
        let mut nodes = arena();
        let mut a = ListHead::new();
        let mut b = ListHead::new();
        list_add_tail(&mut nodes, &mut a, 0).unwrap();
        list_add_tail(&mut nodes, &mut a, 1).unwrap();
        list_add_tail(&mut nodes, &mut b, 2).unwrap();
        list_add_tail(&mut nodes, &mut b, 3).unwrap();
        list_splice(&mut nodes, &mut b, &mut a).unwrap();
        assert_eq!(collect(&nodes, a), [30, 40, 10, 20]);
        let mut c = ListHead::new();
        let mut d = ListHead::new();
        // Rebuild two queues and splice_tail.
        list_del(&mut nodes, &mut a, 2).unwrap();
        list_del(&mut nodes, &mut a, 3).unwrap();
        list_del(&mut nodes, &mut a, 0).unwrap();
        list_del(&mut nodes, &mut a, 1).unwrap();
        list_add_tail(&mut nodes, &mut c, 0).unwrap();
        list_add_tail(&mut nodes, &mut c, 1).unwrap();
        list_add_tail(&mut nodes, &mut d, 2).unwrap();
        list_add_tail(&mut nodes, &mut d, 3).unwrap();
        list_splice_tail(&mut nodes, &mut d, &mut c).unwrap();
        assert_eq!(collect(&nodes, c), [10, 20, 30, 40]);
    }

    #[test]
    fn rejects_double_add_and_bad_index() {
        let mut nodes = arena();
        let mut head = ListHead::new();
        list_add(&mut nodes, &mut head, 0).unwrap();
        assert_eq!(list_add(&mut nodes, &mut head, 0).unwrap_err(), Errno::Busy);
        assert_eq!(
            list_add(&mut nodes, &mut head, 9).unwrap_err(),
            Errno::Inval
        );
        assert_eq!(
            list_del(&mut nodes, &mut head, 1).unwrap_err(),
            Errno::Inval
        );
    }
}
