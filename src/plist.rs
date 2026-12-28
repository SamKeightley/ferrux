// SPDX-License-Identifier: GPL-2.0-or-later
//! Priority-sorted lists matching Linux `lib/plist.c`.
//!
//! Links are arena indices so the port stays `forbid(unsafe_code)`.
//! `INT_MIN` is the highest priority and `INT_MAX` is the lowest. Nodes with
//! the same priority stay in FIFO order.

use crate::errno::Errno;

const SENTINEL: usize = usize::MAX;

/// One plist node stored in a caller-owned arena.
#[derive(Clone, Debug)]
pub struct PlistNode<T> {
    /// Node priority. Smaller numbers sort first.
    pub prio: i32,
    node_prev: usize,
    node_next: usize,
    prio_prev: usize,
    prio_next: usize,
    linked: bool,
    /// Payload stored with the node.
    pub value: T,
}

impl<T> PlistNode<T> {
    /// Linux `plist_node_init`. `index` is this node's arena slot.
    #[must_use]
    pub const fn new(index: usize, prio: i32, value: T) -> Self {
        Self {
            prio,
            node_prev: SENTINEL,
            node_next: SENTINEL,
            prio_prev: index,
            prio_next: index,
            linked: false,
            value,
        }
    }

    /// Linux `plist_node_empty`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.linked
    }
}

/// Priority-list head, matching Linux `PLIST_HEAD`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlistHead {
    next: usize,
    prev: usize,
}

impl PlistHead {
    /// Linux `plist_head_init`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next: SENTINEL,
            prev: SENTINEL,
        }
    }

    /// Linux `plist_head_empty`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.next == SENTINEL
    }

    /// Linux `plist_first`. Returns `None` when empty.
    #[must_use]
    pub const fn first(self) -> Option<usize> {
        if self.next == SENTINEL {
            None
        } else {
            Some(self.next)
        }
    }

    /// Linux `plist_last`. Returns `None` when empty.
    #[must_use]
    pub const fn last(self) -> Option<usize> {
        if self.prev == SENTINEL {
            None
        } else {
            Some(self.prev)
        }
    }
}

impl Default for PlistHead {
    fn default() -> Self {
        Self::new()
    }
}

fn node_mut<T>(nodes: &mut [PlistNode<T>], index: usize) -> Result<&mut PlistNode<T>, Errno> {
    nodes.get_mut(index).ok_or(Errno::Inval)
}

fn node_ref<T>(nodes: &[PlistNode<T>], index: usize) -> Result<&PlistNode<T>, Errno> {
    nodes.get(index).ok_or(Errno::Inval)
}

fn prio_empty<T>(nodes: &[PlistNode<T>], index: usize) -> Result<bool, Errno> {
    Ok(node_ref(nodes, index)?.prio_next == index)
}

fn prio_next<T>(nodes: &[PlistNode<T>], index: usize) -> Result<usize, Errno> {
    Ok(node_ref(nodes, index)?.prio_next)
}

fn prio_prev<T>(nodes: &[PlistNode<T>], index: usize) -> Result<usize, Errno> {
    Ok(node_ref(nodes, index)?.prio_prev)
}

/// Linux `plist_next`. Returns `None` at the end of the list.
pub fn plist_next<T>(
    nodes: &[PlistNode<T>],
    head: PlistHead,
    pos: usize,
) -> Result<Option<usize>, Errno> {
    let _ = head;
    let next = node_ref(nodes, pos)?.node_next;
    if next == SENTINEL {
        Ok(None)
    } else {
        Ok(Some(next))
    }
}

/// Linux `plist_prev`. Returns `None` at the start of the list.
pub fn plist_prev<T>(
    nodes: &[PlistNode<T>],
    head: PlistHead,
    pos: usize,
) -> Result<Option<usize>, Errno> {
    let prev = node_ref(nodes, pos)?.node_prev;
    if prev == SENTINEL {
        Ok(None)
    } else {
        let _ = head;
        Ok(Some(prev))
    }
}

fn set_node_next<T>(nodes: &mut [PlistNode<T>], head: &mut PlistHead, link: usize, next: usize) {
    if link == SENTINEL {
        head.next = next;
    } else if let Some(node) = nodes.get_mut(link) {
        node.node_next = next;
    }
}

fn set_node_prev<T>(nodes: &mut [PlistNode<T>], head: &mut PlistHead, link: usize, prev: usize) {
    if link == SENTINEL {
        head.prev = prev;
    } else if let Some(node) = nodes.get_mut(link) {
        node.node_prev = prev;
    }
}

fn node_add_tail<T>(
    nodes: &mut [PlistNode<T>],
    head: &mut PlistHead,
    new: usize,
    before: usize,
) -> Result<(), Errno> {
    let prev = if before == SENTINEL {
        head.prev
    } else {
        node_ref(nodes, before)?.node_prev
    };
    {
        let node = node_mut(nodes, new)?;
        if node.linked {
            return Err(Errno::Busy);
        }
        node.node_prev = prev;
        node.node_next = before;
        node.linked = true;
    }
    set_node_next(nodes, head, prev, new);
    set_node_prev(nodes, head, before, new);
    Ok(())
}

fn node_del_init<T>(
    nodes: &mut [PlistNode<T>],
    head: &mut PlistHead,
    entry: usize,
) -> Result<(), Errno> {
    let (prev, next) = {
        let node = node_ref(nodes, entry)?;
        if !node.linked {
            return Err(Errno::Inval);
        }
        (node.node_prev, node.node_next)
    };
    set_node_next(nodes, head, prev, next);
    set_node_prev(nodes, head, next, prev);
    let node = node_mut(nodes, entry)?;
    node.node_prev = SENTINEL;
    node.node_next = SENTINEL;
    node.linked = false;
    Ok(())
}

fn prio_add_tail<T>(nodes: &mut [PlistNode<T>], new: usize, before: usize) -> Result<(), Errno> {
    let prev = prio_prev(nodes, before)?;
    {
        let node = node_mut(nodes, new)?;
        node.prio_prev = prev;
        node.prio_next = before;
    }
    node_mut(nodes, prev)?.prio_next = new;
    node_mut(nodes, before)?.prio_prev = new;
    Ok(())
}

fn prio_add<T>(nodes: &mut [PlistNode<T>], new: usize, after: usize) -> Result<(), Errno> {
    let next = prio_next(nodes, after)?;
    {
        let node = node_mut(nodes, new)?;
        node.prio_prev = after;
        node.prio_next = next;
    }
    node_mut(nodes, after)?.prio_next = new;
    node_mut(nodes, next)?.prio_prev = new;
    Ok(())
}

fn prio_del_init<T>(nodes: &mut [PlistNode<T>], entry: usize) -> Result<(), Errno> {
    let (prev, next) = {
        let node = node_ref(nodes, entry)?;
        (node.prio_prev, node.prio_next)
    };
    if prev != entry {
        node_mut(nodes, prev)?.prio_next = next;
        node_mut(nodes, next)?.prio_prev = prev;
    }
    let node = node_mut(nodes, entry)?;
    node.prio_prev = entry;
    node.prio_next = entry;
    Ok(())
}

/// Linux `plist_add`.
pub fn plist_add<T>(
    nodes: &mut [PlistNode<T>],
    head: &mut PlistHead,
    node: usize,
) -> Result<(), Errno> {
    if !node_ref(nodes, node)?.is_empty() || !prio_empty(nodes, node)? {
        return Err(Errno::Busy);
    }
    let mut node_next = SENTINEL;
    if !head.is_empty() {
        let first = head.first().ok_or(Errno::Inval)?;
        let mut iter = first;
        let last = prio_prev(nodes, first)?;
        let mut reverse_iter = last;
        let mut prev = None;
        loop {
            if node_ref(nodes, node)?.prio < node_ref(nodes, iter)?.prio {
                node_next = iter;
                break;
            } else if node_ref(nodes, node)?.prio >= node_ref(nodes, reverse_iter)?.prio {
                prev = Some(reverse_iter);
                iter = prio_next(nodes, reverse_iter)?;
                if reverse_iter != last {
                    node_next = iter;
                }
                break;
            }
            prev = Some(iter);
            iter = prio_next(nodes, iter)?;
            reverse_iter = prio_prev(nodes, reverse_iter)?;
            if iter == first {
                break;
            }
        }
        let same_bucket = match prev {
            Some(prev_idx) => node_ref(nodes, prev_idx)?.prio == node_ref(nodes, node)?.prio,
            None => false,
        };
        if !same_bucket {
            prio_add_tail(nodes, node, iter)?;
        }
    }
    node_add_tail(nodes, head, node, node_next)
}

/// Linux `plist_del`.
pub fn plist_del<T>(
    nodes: &mut [PlistNode<T>],
    head: &mut PlistHead,
    node: usize,
) -> Result<(), Errno> {
    if node_ref(nodes, node)?.is_empty() {
        return Err(Errno::Inval);
    }
    if !prio_empty(nodes, node)? {
        let next = node_ref(nodes, node)?.node_next;
        if next != SENTINEL && prio_empty(nodes, next)? {
            prio_add(nodes, next, node)?;
        }
        prio_del_init(nodes, node)?;
    }
    node_del_init(nodes, head, node)
}

/// Linux `plist_requeue`. Moves `node` after any other same-priority entries.
pub fn plist_requeue<T>(
    nodes: &mut [PlistNode<T>],
    head: &mut PlistHead,
    node: usize,
) -> Result<(), Errno> {
    if head.is_empty() || node_ref(nodes, node)?.is_empty() {
        return Err(Errno::Inval);
    }
    if head.last() == Some(node) {
        return Ok(());
    }
    let mut iter = node_ref(nodes, node)?.node_next;
    if iter == SENTINEL {
        return Ok(());
    }
    if node_ref(nodes, node)?.prio != node_ref(nodes, iter)?.prio {
        return Ok(());
    }
    let prio = node_ref(nodes, node)?.prio;
    plist_del(nodes, head, node)?;

    let mut node_next = SENTINEL;
    if !prio_empty(nodes, iter)? {
        let first = head.first().ok_or(Errno::Inval)?;
        if prio_next(nodes, iter)? == first {
            node_next = SENTINEL;
        } else {
            iter = prio_next(nodes, iter)?;
            node_next = iter;
        }
    } else {
        while iter != SENTINEL {
            if node_ref(nodes, iter)?.prio != prio {
                node_next = iter;
                break;
            }
            iter = node_ref(nodes, iter)?.node_next;
        }
    }
    node_add_tail(nodes, head, node, node_next)
}

/// True when this node is a priority-bucket head on a multi-bucket ring.
pub fn plist_prio_linked<T>(nodes: &[PlistNode<T>], index: usize) -> Result<bool, Errno> {
    Ok(!prio_empty(nodes, index)?)
}

/// Next bucket head on the `prio_list` ring.
pub fn plist_prio_next<T>(nodes: &[PlistNode<T>], index: usize) -> Result<usize, Errno> {
    prio_next(nodes, index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_nodes() -> ([PlistNode<i32>; 24], PlistHead) {
        let nodes = core::array::from_fn(|i| PlistNode::new(i, 0, i as i32));
        (nodes, PlistHead::new())
    }

    fn verify<T>(nodes: &[PlistNode<T>], head: PlistHead) -> usize {
        if head.is_empty() {
            assert_eq!(head.prev, SENTINEL);
            return 0;
        }
        let first = head.first().unwrap();
        let mut prev = None;
        let mut nr_nodes = 0usize;
        let mut nr_heads = 0usize;
        let mut pos = first;
        loop {
            nr_nodes += 1;
            assert!(nr_nodes <= 4096);
            if let Some(prev_idx) = prev {
                assert_eq!(nodes[pos].node_prev, prev_idx);
                assert!(nodes[prev_idx].prio <= nodes[pos].prio);
                if nodes[prev_idx].prio == nodes[pos].prio {
                    assert!(prio_empty(nodes, pos).unwrap());
                } else {
                    assert!(!prio_empty(nodes, pos).unwrap());
                    nr_heads += 1;
                }
            } else {
                assert_eq!(nodes[pos].node_prev, SENTINEL);
                nr_heads += 1;
            }
            prev = Some(pos);
            if nodes[pos].node_next == SENTINEL {
                break;
            }
            pos = nodes[pos].node_next;
        }
        assert_eq!(prev, head.last());
        if nr_heads == 1 {
            assert!(prio_empty(nodes, first).unwrap());
            return nr_nodes;
        }
        assert!(!prio_empty(nodes, first).unwrap());
        let mut ring = first;
        let mut nr_ring = 0usize;
        loop {
            nr_ring += 1;
            assert!(nr_ring <= nr_heads);
            assert!(!prio_empty(nodes, ring).unwrap());
            let next = nodes[ring].prio_next;
            assert_eq!(nodes[next].prio_prev, ring);
            if next != first {
                assert!(nodes[ring].prio < nodes[next].prio);
            }
            ring = next;
            if ring == first {
                break;
            }
        }
        assert_eq!(nr_ring, nr_heads);
        nr_nodes
    }

    fn order(nodes: &[PlistNode<i32>], head: PlistHead) -> [Option<usize>; 8] {
        let mut out = [None; 8];
        let mut i = 0;
        let mut pos = head.first();
        while let Some(idx) = pos {
            out[i] = Some(idx);
            i += 1;
            pos = if nodes[idx].node_next == SENTINEL {
                None
            } else {
                Some(nodes[idx].node_next)
            };
        }
        out
    }

    #[test]
    fn add_empty_matches_linux_kunit() {
        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 10, 0);
        assert!(head.is_empty());
        assert!(nodes[0].is_empty());
        plist_add(&mut nodes, &mut head, 0).unwrap();
        assert_eq!(verify(&nodes, head), 1);
        assert!(!head.is_empty());
        assert!(!nodes[0].is_empty());
        assert_eq!(head.first(), Some(0));
        assert_eq!(head.last(), Some(0));
    }

    #[test]
    fn add_order_matches_linux_kunit() {
        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 30, 0);
        nodes[1] = PlistNode::new(1, 10, 1);
        nodes[2] = PlistNode::new(2, 40, 2);
        nodes[3] = PlistNode::new(3, 20, 3);
        for i in 0..4 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        assert_eq!(verify(&nodes, head), 4);
        assert_eq!(
            order(&nodes, head)[..4],
            [Some(1), Some(3), Some(0), Some(2)]
        );
    }

    #[test]
    fn add_duplicates_matches_linux_kunit() {
        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 5, 0);
        nodes[1] = PlistNode::new(1, 5, 1);
        nodes[2] = PlistNode::new(2, 9, 2);
        nodes[3] = PlistNode::new(3, 5, 3);
        nodes[4] = PlistNode::new(4, 7, 4);
        for i in 0..5 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        assert_eq!(verify(&nodes, head), 5);
        assert_eq!(
            order(&nodes, head)[..5],
            [Some(0), Some(1), Some(3), Some(4), Some(2)]
        );
        assert!(plist_prio_linked(&nodes, 0).unwrap());
        assert!(!plist_prio_linked(&nodes, 1).unwrap());
        assert!(!plist_prio_linked(&nodes, 3).unwrap());
        assert!(plist_prio_linked(&nodes, 4).unwrap());
        assert!(plist_prio_linked(&nodes, 2).unwrap());
        assert_eq!(plist_prio_next(&nodes, 0).unwrap(), 4);
        assert_eq!(plist_prio_next(&nodes, 4).unwrap(), 2);
        assert_eq!(plist_prio_next(&nodes, 2).unwrap(), 0);
    }

    #[test]
    fn add_ascending_and_descending_match_linux_kunit() {
        let mut nodes: [PlistNode<i32>; 16] = core::array::from_fn(|i| PlistNode::new(i, 0, 0));
        let mut head = PlistHead::new();
        for i in 0..16 {
            nodes[i] = PlistNode::new(i, i as i32, 0);
            plist_add(&mut nodes, &mut head, i).unwrap();
            assert_eq!(verify(&nodes, head), i + 1);
        }
        assert_eq!(head.first(), Some(0));
        assert_eq!(head.last(), Some(15));

        let mut nodes: [PlistNode<i32>; 16] = core::array::from_fn(|i| PlistNode::new(i, 0, 0));
        let mut head = PlistHead::new();
        for i in 0..16 {
            nodes[i] = PlistNode::new(i, (16 - i) as i32, 0);
            plist_add(&mut nodes, &mut head, i).unwrap();
            assert_eq!(verify(&nodes, head), i + 1);
        }
        assert_eq!(head.first(), Some(15));
        assert_eq!(head.last(), Some(0));
    }

    #[test]
    fn add_extremes_matches_linux_kunit() {
        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 0, 0);
        nodes[1] = PlistNode::new(1, i32::MAX, 1);
        nodes[2] = PlistNode::new(2, i32::MIN, 2);
        plist_add(&mut nodes, &mut head, 0).unwrap();
        plist_add(&mut nodes, &mut head, 1).unwrap();
        plist_add(&mut nodes, &mut head, 2).unwrap();
        assert_eq!(verify(&nodes, head), 3);
        assert_eq!(order(&nodes, head)[..3], [Some(2), Some(0), Some(1)]);
    }

    #[test]
    fn del_cases_match_linux_kunit() {
        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 1, 0);
        nodes[1] = PlistNode::new(1, 1, 1);
        nodes[2] = PlistNode::new(2, 2, 2);
        for i in 0..3 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_del(&mut nodes, &mut head, 0).unwrap();
        assert_eq!(verify(&nodes, head), 2);
        assert!(nodes[0].is_empty());
        assert!(plist_prio_linked(&nodes, 1).unwrap());
        assert_eq!(head.first(), Some(1));
        plist_del(&mut nodes, &mut head, 2).unwrap();
        plist_del(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(verify(&nodes, head), 0);
        plist_add(&mut nodes, &mut head, 0).unwrap();
        assert_eq!(head.first(), Some(0));

        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 1, 0);
        nodes[1] = PlistNode::new(1, 1, 1);
        nodes[2] = PlistNode::new(2, 2, 2);
        for i in 0..3 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_del(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(verify(&nodes, head), 2);
        assert_eq!(plist_next(&nodes, head, 0).unwrap(), Some(2));
        assert_eq!(plist_prio_next(&nodes, 0).unwrap(), 2);

        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 1, 0);
        nodes[1] = PlistNode::new(1, 2, 1);
        nodes[2] = PlistNode::new(2, 3, 2);
        for i in 0..3 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_del(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(verify(&nodes, head), 2);
        assert_eq!(plist_prio_next(&nodes, 0).unwrap(), 2);

        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 1, 0);
        nodes[1] = PlistNode::new(1, 2, 1);
        nodes[2] = PlistNode::new(2, 2, 2);
        for i in 0..3 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_del(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(verify(&nodes, head), 2);
        assert!(plist_prio_linked(&nodes, 2).unwrap());
        assert_eq!(plist_prio_next(&nodes, 0).unwrap(), 2);
    }

    #[test]
    fn requeue_cases_match_linux_kunit() {
        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 1, 0);
        nodes[1] = PlistNode::new(1, 2, 1);
        nodes[2] = PlistNode::new(2, 2, 2);
        for i in 0..3 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_requeue(&mut nodes, &mut head, 0).unwrap();
        assert_eq!(head.first(), Some(0));
        plist_requeue(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(order(&nodes, head)[..3], [Some(0), Some(2), Some(1)]);
        plist_requeue(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(head.last(), Some(1));
        plist_requeue(&mut nodes, &mut head, 2).unwrap();
        assert_eq!(order(&nodes, head)[..3], [Some(0), Some(1), Some(2)]);

        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 1, 0);
        nodes[1] = PlistNode::new(1, 2, 1);
        nodes[2] = PlistNode::new(2, 2, 2);
        nodes[3] = PlistNode::new(3, 3, 3);
        for i in 0..4 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_requeue(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(
            order(&nodes, head)[..4],
            [Some(0), Some(2), Some(1), Some(3)]
        );
        plist_requeue(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(plist_next(&nodes, head, 2).unwrap(), Some(1));

        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 0, 0);
        nodes[1] = PlistNode::new(1, 1, 1);
        nodes[2] = PlistNode::new(2, 1, 2);
        for i in 0..3 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_requeue(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(order(&nodes, head)[..3], [Some(0), Some(2), Some(1)]);
        nodes[3] = PlistNode::new(3, 2, 3);
        nodes[4] = PlistNode::new(4, 2, 4);
        plist_add(&mut nodes, &mut head, 3).unwrap();
        plist_add(&mut nodes, &mut head, 4).unwrap();
        plist_requeue(&mut nodes, &mut head, 3).unwrap();
        assert_eq!(
            order(&nodes, head)[..5],
            [Some(0), Some(2), Some(1), Some(4), Some(3)]
        );

        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 1, 0);
        nodes[1] = PlistNode::new(1, 1, 1);
        nodes[2] = PlistNode::new(2, 2, 2);
        for i in 0..3 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_requeue(&mut nodes, &mut head, 0).unwrap();
        assert_eq!(order(&nodes, head)[..3], [Some(1), Some(0), Some(2)]);
        assert!(!plist_prio_linked(&nodes, 0).unwrap());
        assert!(plist_prio_linked(&nodes, 1).unwrap());
        assert_eq!(plist_prio_next(&nodes, 1).unwrap(), 2);
    }

    #[test]
    fn requeue_bucket_edges_match_linux_kunit() {
        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 1, 0);
        nodes[1] = PlistNode::new(1, 1, 1);
        nodes[2] = PlistNode::new(2, 1, 2);
        for i in 0..3 {
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        plist_requeue(&mut nodes, &mut head, 0).unwrap();
        assert_eq!(order(&nodes, head)[..3], [Some(1), Some(2), Some(0)]);
        assert!(!plist_prio_linked(&nodes, 1).unwrap());
        plist_requeue(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(head.first(), Some(2));
        assert_eq!(head.last(), Some(1));
        nodes[3] = PlistNode::new(3, 1, 3);
        nodes[4] = PlistNode::new(4, 2, 4);
        plist_add(&mut nodes, &mut head, 3).unwrap();
        plist_add(&mut nodes, &mut head, 4).unwrap();
        plist_requeue(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(
            order(&nodes, head)[..5],
            [Some(2), Some(0), Some(3), Some(1), Some(4)]
        );
    }

    #[test]
    fn first_last_and_extremes_ops_match_linux_kunit() {
        let (mut nodes, mut head) = init_nodes();
        for i in 0..3 {
            nodes[i] = PlistNode::new(i, (i + 1) as i32, i as i32);
            plist_add(&mut nodes, &mut head, i).unwrap();
        }
        assert_eq!(nodes[head.first().unwrap()].value, 0);
        assert_eq!(nodes[head.last().unwrap()].value, 2);
        assert_eq!(nodes[plist_next(&nodes, head, 0).unwrap().unwrap()].prio, 2);
        assert_eq!(nodes[plist_prev(&nodes, head, 2).unwrap().unwrap()].prio, 2);

        let (mut nodes, mut head) = init_nodes();
        nodes[0] = PlistNode::new(0, 0, 0);
        nodes[1] = PlistNode::new(1, i32::MAX, 1);
        nodes[2] = PlistNode::new(2, i32::MIN, 2);
        plist_add(&mut nodes, &mut head, 2).unwrap();
        plist_add(&mut nodes, &mut head, 0).unwrap();
        plist_add(&mut nodes, &mut head, 1).unwrap();
        plist_del(&mut nodes, &mut head, 2).unwrap();
        assert_eq!(head.first(), Some(0));
        plist_requeue(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(head.last(), Some(1));
        plist_del(&mut nodes, &mut head, 1).unwrap();
        assert_eq!(verify(&nodes, head), 1);
        assert!(!plist_prio_linked(&nodes, 0).unwrap());
    }

    #[test]
    fn random_churn_matches_linux_kunit() {
        let mut nodes: [PlistNode<i32>; 24] = core::array::from_fn(|i| PlistNode::new(i, 0, 0));
        let mut head = PlistHead::new();
        let mut r = 12345u32;
        let mut nr_expect = 0usize;
        let mut nr_requeued = 0usize;
        for _ in 0..1000 {
            r = r.wrapping_mul(193939) % 47629;
            let i = (r as usize) % 24;
            if nodes[i].is_empty() {
                r = r.wrapping_mul(193939) % 47629;
                nodes[i] = PlistNode::new(i, (r % 8) as i32, 0);
                plist_add(&mut nodes, &mut head, i).unwrap();
                nr_expect += 1;
            } else {
                plist_del(&mut nodes, &mut head, i).unwrap();
                nr_expect -= 1;
            }
            assert_eq!(verify(&nodes, head), nr_expect);
            for i in 0..24 {
                if nodes[i].is_empty() || head.last() == Some(i) {
                    continue;
                }
                let next = plist_next(&nodes, head, i).unwrap().unwrap();
                if nodes[next].prio != nodes[i].prio {
                    continue;
                }
                plist_requeue(&mut nodes, &mut head, i).unwrap();
                nr_requeued += 1;
                assert_eq!(verify(&nodes, head), nr_expect);
                if head.last() != Some(i) {
                    let next = plist_next(&nodes, head, i).unwrap().unwrap();
                    assert_ne!(nodes[i].prio, nodes[next].prio);
                }
                break;
            }
        }
        assert!(nr_requeued > 0);
        for i in 0..24 {
            if nodes[i].is_empty() {
                continue;
            }
            plist_del(&mut nodes, &mut head, i).unwrap();
            nr_expect -= 1;
            assert_eq!(verify(&nodes, head), nr_expect);
        }
        assert!(head.is_empty());
    }
}
