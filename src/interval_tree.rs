// SPDX-License-Identifier: GPL-2.0
//! Interval tree matching Linux `lib/interval_tree.c`.
//!
//! Nodes live in a caller-owned arena and are addressed by index so the port
//! stays `forbid(unsafe_code)`. Each node stores `subtree_last`, the largest
//! `last` in its subtree. Equal starts insert to the right, matching Linux.

use crate::errno::Errno;
use crate::rbtree::Color;

/// One interval-tree node in a caller-owned arena.
#[derive(Clone, Debug)]
pub struct IntervalTreeNode {
    parent: Option<usize>,
    left: Option<usize>,
    right: Option<usize>,
    color: Color,
    linked: bool,
    /// Inclusive start of the interval.
    pub start: u64,
    /// Inclusive last index of the interval.
    pub last: u64,
    /// Largest `last` in this node's subtree.
    pub subtree_last: u64,
}

impl IntervalTreeNode {
    /// Create an unlinked node for `[start, last]`.
    #[must_use]
    pub const fn new(start: u64, last: u64) -> Self {
        Self {
            parent: None,
            left: None,
            right: None,
            color: Color::Red,
            linked: false,
            start,
            last,
            subtree_last: last,
        }
    }
}

/// Interval tree over a caller-owned node arena.
#[derive(Debug)]
pub struct IntervalTree<'a> {
    nodes: &'a mut [IntervalTreeNode],
    root: Option<usize>,
    leftmost: Option<usize>,
    len: usize,
}

/// Span classified as a hole or a used range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntervalSpanKind {
    /// No stored interval covers this span.
    Hole,
    /// At least one stored interval covers this span.
    Used,
}

/// Linux `interval_tree_span_iter`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IntervalTreeSpanIter {
    nodes: [Option<usize>; 2],
    first_index: u64,
    last_index: u64,
    start: u64,
    last: u64,
    kind: Option<IntervalSpanKind>,
}

impl IntervalTreeSpanIter {
    /// Inclusive start of the current span.
    #[must_use]
    pub fn start(&self) -> u64 {
        self.start
    }

    /// Inclusive end of the current span.
    #[must_use]
    pub fn last(&self) -> u64 {
        self.last
    }

    /// Whether the current span is a hole, used, or finished.
    #[must_use]
    pub fn kind(&self) -> Option<IntervalSpanKind> {
        self.kind
    }

    /// Linux `interval_tree_span_iter_done`.
    #[must_use]
    pub fn done(&self) -> bool {
        self.kind.is_none()
    }
}

impl<'a> IntervalTree<'a> {
    /// Wrap an arena. All nodes must start unlinked.
    pub fn new(nodes: &'a mut [IntervalTreeNode]) -> Self {
        Self {
            nodes,
            root: None,
            leftmost: None,
            len: 0,
        }
    }

    /// Whether the tree has no linked nodes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Number of linked nodes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Linux `interval_tree_insert`.
    pub fn insert(&mut self, index: usize) -> Result<(), Errno> {
        if index >= self.nodes.len() {
            return Err(Errno::Inval);
        }
        if self.nodes[index].linked {
            return Err(Errno::Busy);
        }
        let start = self.nodes[index].start;
        let last = self.nodes[index].last;
        let mut parent = None;
        let mut cursor = self.root;
        let mut went_left = false;
        while let Some(current) = cursor {
            parent = Some(current);
            if self.nodes[current].subtree_last < last {
                self.nodes[current].subtree_last = last;
            }
            if start < self.nodes[current].start {
                cursor = self.nodes[current].left;
                went_left = true;
            } else {
                cursor = self.nodes[current].right;
                went_left = false;
            }
        }
        self.nodes[index].subtree_last = last;
        self.link_node(index, parent, went_left);
        self.insert_color(index);
        self.nodes[index].linked = true;
        self.len += 1;
        self.recompute_all();
        self.leftmost = self.first();
        Ok(())
    }

    /// Linux `interval_tree_remove`.
    pub fn remove(&mut self, index: usize) -> Result<(), Errno> {
        if index >= self.nodes.len() || !self.nodes[index].linked {
            return Err(Errno::Inval);
        }
        let rebalance = self.erase_node(index);
        if let Some(parent) = rebalance {
            self.erase_color(parent);
        }
        self.clear_node(index);
        self.len -= 1;
        self.recompute_all();
        self.leftmost = self.first();
        Ok(())
    }

    /// Linux `interval_tree_iter_first`.
    #[must_use]
    pub fn iter_first(&self, start: u64, last: u64) -> Option<usize> {
        let root = self.root?;
        if self.nodes[root].subtree_last < start {
            return None;
        }
        let leftmost = self.leftmost?;
        if self.nodes[leftmost].start > last {
            return None;
        }
        self.subtree_search(root, start, last)
    }

    /// Linux `interval_tree_iter_next`.
    #[must_use]
    pub fn iter_next(&self, mut node: usize, start: u64, last: u64) -> Option<usize> {
        if node >= self.nodes.len() || !self.nodes[node].linked {
            return None;
        }
        let mut rb = self.nodes[node].right;
        loop {
            if let Some(right) = rb
                && start <= self.nodes[right].subtree_last
            {
                return self.subtree_search(right, start, last);
            }
            loop {
                let parent = self.nodes[node].parent?;
                let prev = node;
                node = parent;
                rb = self.nodes[node].right;
                if rb != Some(prev) {
                    break;
                }
            }
            if last < self.nodes[node].start {
                return None;
            }
            if start <= self.nodes[node].last {
                return Some(node);
            }
        }
    }

    /// Linux `interval_tree_subtree_search`.
    #[must_use]
    pub fn subtree_search(&self, mut node: usize, start: u64, last: u64) -> Option<usize> {
        if node >= self.nodes.len() || !self.nodes[node].linked {
            return None;
        }
        loop {
            if let Some(left) = self.nodes[node].left
                && start <= self.nodes[left].subtree_last
            {
                node = left;
                continue;
            }
            if self.nodes[node].start <= last {
                if start <= self.nodes[node].last {
                    return Some(node);
                }
                node = self.nodes[node].right?;
                continue;
            }
            return None;
        }
    }

    /// Linux `interval_tree_span_iter_first`.
    #[must_use]
    pub fn span_iter_first(&self, first_index: u64, last_index: u64) -> IntervalTreeSpanIter {
        let mut iter = IntervalTreeSpanIter {
            nodes: [None, None],
            first_index,
            last_index,
            start: first_index,
            last: last_index,
            kind: Some(IntervalSpanKind::Hole),
        };
        iter.nodes[1] = self.iter_first(first_index, last_index);
        let Some(first) = iter.nodes[1] else {
            return iter;
        };
        if self.nodes[first].start > first_index {
            iter.start = first_index;
            iter.last = self.nodes[first].start - 1;
            iter.kind = Some(IntervalSpanKind::Hole);
            self.span_iter_next_gap(&mut iter);
            return iter;
        }
        iter.start = first_index;
        iter.kind = Some(IntervalSpanKind::Used);
        self.span_iter_next_gap(&mut iter);
        if let Some(cover) = iter.nodes[0] {
            iter.last = self.nodes[cover].last;
            if iter.last >= last_index {
                iter.last = last_index;
                iter.nodes = [None, None];
            }
        }
        iter
    }

    /// Linux `interval_tree_span_iter_next`.
    pub fn span_iter_next(&self, iter: &mut IntervalTreeSpanIter) {
        if iter.nodes[0].is_none() && iter.nodes[1].is_none() {
            iter.kind = None;
            return;
        }
        if iter.kind == Some(IntervalSpanKind::Hole) {
            let Some(cover) = iter.nodes[0] else {
                iter.kind = None;
                return;
            };
            let Some(start) = iter.last.checked_add(1) else {
                iter.kind = None;
                return;
            };
            iter.start = start;
            iter.last = self.nodes[cover].last;
            if iter.last >= iter.last_index {
                iter.last = iter.last_index;
                iter.nodes = [None, None];
            }
            iter.kind = Some(IntervalSpanKind::Used);
            return;
        }
        let Some(cover) = iter.nodes[0] else {
            iter.kind = None;
            return;
        };
        let Some(start) = self.nodes[cover].last.checked_add(1) else {
            iter.kind = None;
            iter.nodes = [None, None];
            return;
        };
        if iter.nodes[1].is_none() {
            iter.start = start;
            iter.last = iter.last_index;
            iter.nodes[0] = None;
            iter.kind = Some(IntervalSpanKind::Hole);
            return;
        }
        let Some(next) = iter.nodes[1] else {
            iter.kind = None;
            return;
        };
        let Some(end) = self.nodes[next].start.checked_sub(1) else {
            iter.kind = None;
            iter.nodes = [None, None];
            return;
        };
        iter.start = start;
        iter.last = end;
        iter.kind = Some(IntervalSpanKind::Hole);
        self.span_iter_next_gap(iter);
    }

    /// Linux `interval_tree_span_iter_advance`.
    pub fn span_iter_advance(
        &self,
        iter: &mut IntervalTreeSpanIter,
        new_index: u64,
    ) -> IntervalTreeSpanIter {
        if iter.done() {
            return *iter;
        }
        iter.first_index = new_index;
        if new_index > iter.last_index {
            iter.kind = None;
            return *iter;
        }
        if iter.start <= new_index && new_index <= iter.last {
            iter.start = new_index;
            return *iter;
        }
        if iter.last.checked_add(1) == Some(new_index) {
            self.span_iter_next(iter);
            *iter
        } else {
            *iter = self.span_iter_first(new_index, iter.last_index);
            *iter
        }
    }

    fn span_iter_next_gap(&self, state: &mut IntervalTreeSpanIter) {
        let mut cur = state.nodes[1];
        state.nodes[0] = cur;
        while let Some(index) = cur {
            let Some(cover) = state.nodes[0] else {
                break;
            };
            if self.nodes[index].last > self.nodes[cover].last {
                state.nodes[0] = Some(index);
            }
            cur = self.iter_next(index, state.first_index, state.last_index);
            let Some(cover) = state.nodes[0] else {
                break;
            };
            if let Some(next) = cur {
                let adjacent = self.nodes[cover].last.saturating_add(1) == self.nodes[next].start;
                if self.nodes[cover].last < self.nodes[next].start && !adjacent {
                    break;
                }
            }
        }
        state.nodes[1] = cur;
    }

    fn first(&self) -> Option<usize> {
        let mut node = self.root?;
        while let Some(left) = self.nodes[node].left {
            node = left;
        }
        Some(node)
    }

    fn recompute_all(&mut self) {
        if let Some(root) = self.root {
            let _ = self.recompute_subtree(root);
        }
    }

    fn recompute_subtree(&mut self, node: usize) -> u64 {
        let mut max = self.nodes[node].last;
        if let Some(left) = self.nodes[node].left {
            max = max.max(self.recompute_subtree(left));
        }
        if let Some(right) = self.nodes[node].right {
            max = max.max(self.recompute_subtree(right));
        }
        self.nodes[node].subtree_last = max;
        max
    }

    fn link_node(&mut self, node: usize, parent: Option<usize>, went_left: bool) {
        self.nodes[node].parent = parent;
        self.nodes[node].left = None;
        self.nodes[node].right = None;
        self.nodes[node].color = Color::Red;
        match parent {
            None => self.root = Some(node),
            Some(p) if went_left => self.nodes[p].left = Some(node),
            Some(p) => self.nodes[p].right = Some(node),
        }
    }

    fn clear_node(&mut self, node: usize) {
        self.nodes[node].parent = None;
        self.nodes[node].left = None;
        self.nodes[node].right = None;
        self.nodes[node].color = Color::Red;
        self.nodes[node].linked = false;
        self.nodes[node].subtree_last = self.nodes[node].last;
    }

    fn color(&self, node: Option<usize>) -> Color {
        match node {
            Some(index) => self.nodes[index].color,
            None => Color::Black,
        }
    }

    fn set_parent_color(&mut self, node: usize, parent: Option<usize>, color: Color) {
        self.nodes[node].parent = parent;
        self.nodes[node].color = color;
    }

    fn change_child(&mut self, old: usize, new: Option<usize>, parent: Option<usize>) {
        match parent {
            None => self.root = new,
            Some(p) if self.nodes[p].left == Some(old) => self.nodes[p].left = new,
            Some(p) => self.nodes[p].right = new,
        }
    }

    fn rotate_set_parents(&mut self, old: usize, new: usize, color: Color) {
        let parent = self.nodes[old].parent;
        let old_color = self.nodes[old].color;
        self.nodes[new].parent = parent;
        self.nodes[new].color = old_color;
        self.set_parent_color(old, Some(new), color);
        self.change_child(old, Some(new), parent);
    }

    fn insert_color(&mut self, mut node: usize) {
        loop {
            let Some(parent) = self.nodes[node].parent else {
                self.nodes[node].color = Color::Black;
                break;
            };
            if self.nodes[parent].color == Color::Black {
                break;
            }
            let Some(gparent) = self.nodes[parent].parent else {
                break;
            };
            if self.nodes[gparent].right != Some(parent) {
                if self.recolor_or_rotate_left_side(node, parent, gparent) {
                    node = gparent;
                    continue;
                }
                break;
            }
            if self.recolor_or_rotate_right_side(node, parent, gparent) {
                node = gparent;
                continue;
            }
            break;
        }
    }

    fn recolor_or_rotate_left_side(
        &mut self,
        node: usize,
        mut parent: usize,
        gparent: usize,
    ) -> bool {
        if let Some(uncle) = self.nodes[gparent].right
            && self.nodes[uncle].color == Color::Red
        {
            self.set_parent_color(uncle, Some(gparent), Color::Black);
            self.set_parent_color(parent, Some(gparent), Color::Black);
            let gp_parent = self.nodes[gparent].parent;
            self.set_parent_color(gparent, gp_parent, Color::Red);
            return true;
        }
        if self.nodes[parent].right == Some(node) {
            let tmp = self.nodes[node].left;
            self.nodes[parent].right = tmp;
            self.nodes[node].left = Some(parent);
            if let Some(tmp) = tmp {
                self.set_parent_color(tmp, Some(parent), Color::Black);
            }
            self.set_parent_color(parent, Some(node), Color::Red);
            parent = node;
        }
        let tmp = self.nodes[parent].right;
        self.nodes[gparent].left = tmp;
        self.nodes[parent].right = Some(gparent);
        if let Some(tmp) = tmp {
            self.set_parent_color(tmp, Some(gparent), Color::Black);
        }
        self.rotate_set_parents(gparent, parent, Color::Red);
        false
    }

    fn recolor_or_rotate_right_side(
        &mut self,
        node: usize,
        mut parent: usize,
        gparent: usize,
    ) -> bool {
        if let Some(uncle) = self.nodes[gparent].left
            && self.nodes[uncle].color == Color::Red
        {
            self.set_parent_color(uncle, Some(gparent), Color::Black);
            self.set_parent_color(parent, Some(gparent), Color::Black);
            let gp_parent = self.nodes[gparent].parent;
            self.set_parent_color(gparent, gp_parent, Color::Red);
            return true;
        }
        if self.nodes[parent].left == Some(node) {
            let tmp = self.nodes[node].right;
            self.nodes[parent].left = tmp;
            self.nodes[node].right = Some(parent);
            if let Some(tmp) = tmp {
                self.set_parent_color(tmp, Some(parent), Color::Black);
            }
            self.set_parent_color(parent, Some(node), Color::Red);
            parent = node;
        }
        let tmp = self.nodes[parent].left;
        self.nodes[gparent].right = tmp;
        self.nodes[parent].left = Some(gparent);
        if let Some(tmp) = tmp {
            self.set_parent_color(tmp, Some(gparent), Color::Black);
        }
        self.rotate_set_parents(gparent, parent, Color::Red);
        false
    }

    fn erase_node(&mut self, node: usize) -> Option<usize> {
        let child = self.nodes[node].right;
        match (self.nodes[node].left, child) {
            (None, child) => {
                let pc_parent = self.nodes[node].parent;
                let pc_color = self.nodes[node].color;
                self.change_child(node, child, pc_parent);
                if let Some(child) = child {
                    self.set_parent_color(child, pc_parent, pc_color);
                    None
                } else if pc_color == Color::Black {
                    pc_parent
                } else {
                    None
                }
            }
            (Some(left), None) => {
                let pc_parent = self.nodes[node].parent;
                let pc_color = self.nodes[node].color;
                self.set_parent_color(left, pc_parent, pc_color);
                self.change_child(node, Some(left), pc_parent);
                None
            }
            (Some(left), Some(right)) => self.erase_two_children(node, left, right),
        }
    }

    fn erase_two_children(&mut self, node: usize, left: usize, right: usize) -> Option<usize> {
        let mut successor = right;
        let mut tmp = self.nodes[right].left;
        let mut parent;
        let child2;
        if tmp.is_none() {
            parent = successor;
            child2 = self.nodes[successor].right;
        } else {
            loop {
                parent = successor;
                let Some(next) = tmp else {
                    break;
                };
                successor = next;
                tmp = self.nodes[successor].left;
                if tmp.is_none() {
                    break;
                }
            }
            child2 = self.nodes[successor].right;
            self.nodes[parent].left = child2;
            self.nodes[successor].right = Some(right);
            self.nodes[right].parent = Some(successor);
        }
        self.nodes[successor].left = Some(left);
        self.nodes[left].parent = Some(successor);
        let pc_parent = self.nodes[node].parent;
        let pc_color = self.nodes[node].color;
        self.change_child(node, Some(successor), pc_parent);
        let rebalance = if let Some(child2) = child2 {
            self.set_parent_color(child2, Some(parent), Color::Black);
            None
        } else if self.nodes[successor].color == Color::Black {
            Some(parent)
        } else {
            None
        };
        self.nodes[successor].parent = pc_parent;
        self.nodes[successor].color = pc_color;
        rebalance
    }

    fn erase_color(&mut self, mut parent: usize) {
        let mut node: Option<usize> = None;
        loop {
            if self.nodes[parent].right != node {
                if self.erase_left_cases(&mut node, &mut parent) {
                    continue;
                }
                break;
            }
            if self.erase_right_cases(&mut node, &mut parent) {
                continue;
            }
            break;
        }
    }

    fn erase_left_cases(&mut self, node: &mut Option<usize>, parent: &mut usize) -> bool {
        let Some(mut sibling) = self.nodes[*parent].right else {
            return false;
        };
        if self.nodes[sibling].color == Color::Red {
            let Some(tmp1) = self.nodes[sibling].left else {
                return false;
            };
            self.nodes[*parent].right = Some(tmp1);
            self.nodes[sibling].left = Some(*parent);
            self.set_parent_color(tmp1, Some(*parent), Color::Black);
            self.rotate_set_parents(*parent, sibling, Color::Red);
            sibling = tmp1;
        }
        let tmp1 = self.nodes[sibling].right;
        if self.color(tmp1) == Color::Black {
            let tmp2 = self.nodes[sibling].left;
            if self.color(tmp2) == Color::Black {
                self.set_parent_color(sibling, Some(*parent), Color::Red);
                if self.nodes[*parent].color == Color::Red {
                    self.nodes[*parent].color = Color::Black;
                } else {
                    *node = Some(*parent);
                    if let Some(next_parent) = self.nodes[*parent].parent {
                        *parent = next_parent;
                        return true;
                    }
                }
                return false;
            }
            let Some(tmp2) = tmp2 else {
                return false;
            };
            let inner = self.nodes[tmp2].right;
            self.nodes[sibling].left = inner;
            self.nodes[tmp2].right = Some(sibling);
            self.nodes[*parent].right = Some(tmp2);
            if let Some(inner) = inner {
                self.set_parent_color(inner, Some(sibling), Color::Black);
            }
            sibling = tmp2;
        }
        let tmp2 = self.nodes[sibling].left;
        let tmp1 = self.nodes[sibling].right;
        self.nodes[*parent].right = tmp2;
        self.nodes[sibling].left = Some(*parent);
        if let Some(tmp1) = tmp1 {
            self.set_parent_color(tmp1, Some(sibling), Color::Black);
        }
        if let Some(tmp2) = tmp2 {
            self.nodes[tmp2].parent = Some(*parent);
        }
        self.rotate_set_parents(*parent, sibling, Color::Black);
        false
    }

    fn erase_right_cases(&mut self, node: &mut Option<usize>, parent: &mut usize) -> bool {
        let Some(mut sibling) = self.nodes[*parent].left else {
            return false;
        };
        if self.nodes[sibling].color == Color::Red {
            let Some(tmp1) = self.nodes[sibling].right else {
                return false;
            };
            self.nodes[*parent].left = Some(tmp1);
            self.nodes[sibling].right = Some(*parent);
            self.set_parent_color(tmp1, Some(*parent), Color::Black);
            self.rotate_set_parents(*parent, sibling, Color::Red);
            sibling = tmp1;
        }
        let tmp1 = self.nodes[sibling].left;
        if self.color(tmp1) == Color::Black {
            let tmp2 = self.nodes[sibling].right;
            if self.color(tmp2) == Color::Black {
                self.set_parent_color(sibling, Some(*parent), Color::Red);
                if self.nodes[*parent].color == Color::Red {
                    self.nodes[*parent].color = Color::Black;
                } else {
                    *node = Some(*parent);
                    if let Some(next_parent) = self.nodes[*parent].parent {
                        *parent = next_parent;
                        return true;
                    }
                }
                return false;
            }
            let Some(tmp2) = tmp2 else {
                return false;
            };
            let inner = self.nodes[tmp2].left;
            self.nodes[sibling].right = inner;
            self.nodes[tmp2].left = Some(sibling);
            self.nodes[*parent].left = Some(tmp2);
            if let Some(inner) = inner {
                self.set_parent_color(inner, Some(sibling), Color::Black);
            }
            sibling = tmp2;
        }
        let tmp2 = self.nodes[sibling].right;
        let tmp1 = self.nodes[sibling].left;
        self.nodes[*parent].left = tmp2;
        self.nodes[sibling].right = Some(*parent);
        if let Some(tmp1) = tmp1 {
            self.set_parent_color(tmp1, Some(sibling), Color::Black);
        }
        if let Some(tmp2) = tmp2 {
            self.nodes[tmp2].parent = Some(*parent);
        }
        self.rotate_set_parents(*parent, sibling, Color::Black);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(tree: &IntervalTree<'_>, start: u64, last: u64) -> [Option<(u64, u64)>; 8] {
        let mut out = [None; 8];
        let mut n = 0usize;
        let mut cursor = tree.iter_first(start, last);
        while let Some(index) = cursor {
            out[n] = Some((tree.nodes[index].start, tree.nodes[index].last));
            n += 1;
            cursor = tree.iter_next(index, start, last);
        }
        out
    }

    #[test]
    fn insert_search_and_remove() {
        let mut nodes = [
            IntervalTreeNode::new(1, 3),
            IntervalTreeNode::new(2, 6),
            IntervalTreeNode::new(8, 10),
            IntervalTreeNode::new(5, 5),
        ];
        let mut tree = IntervalTree::new(&mut nodes);
        for i in 0..4 {
            tree.insert(i).unwrap();
        }
        assert_eq!(tree.len(), 4);
        assert_eq!(
            collect(&tree, 4, 5),
            [
                Some((2, 6)),
                Some((5, 5)),
                None,
                None,
                None,
                None,
                None,
                None
            ]
        );
        assert_eq!(tree.iter_first(11, 12), None);
        tree.remove(1).unwrap();
        assert_eq!(
            collect(&tree, 4, 5),
            [Some((5, 5)), None, None, None, None, None, None, None]
        );
        assert_eq!(tree.insert(1), Ok(()));
        assert_eq!(tree.insert(1), Err(Errno::Busy));
    }

    #[test]
    fn equal_starts_and_point_queries() {
        let mut nodes = [
            IntervalTreeNode::new(4, 4),
            IntervalTreeNode::new(4, 9),
            IntervalTreeNode::new(0, 1),
        ];
        let mut tree = IntervalTree::new(&mut nodes);
        tree.insert(0).unwrap();
        tree.insert(1).unwrap();
        tree.insert(2).unwrap();
        assert_eq!(
            collect(&tree, 4, 4),
            [
                Some((4, 4)),
                Some((4, 9)),
                None,
                None,
                None,
                None,
                None,
                None
            ]
        );
        assert_eq!(tree.iter_first(2, 3), None);
        let root = tree.root.unwrap();
        assert_eq!(tree.nodes[root].subtree_last, 9);
    }

    #[test]
    fn span_iter_reports_holes_and_used() {
        let mut nodes = [
            IntervalTreeNode::new(2, 4),
            IntervalTreeNode::new(6, 8),
            IntervalTreeNode::new(5, 5),
        ];
        let mut tree = IntervalTree::new(&mut nodes);
        tree.insert(0).unwrap();
        tree.insert(1).unwrap();
        let mut span = tree.span_iter_first(0, 10);
        assert_eq!(span.kind(), Some(IntervalSpanKind::Hole));
        assert_eq!((span.start(), span.last()), (0, 1));
        tree.span_iter_next(&mut span);
        assert_eq!(span.kind(), Some(IntervalSpanKind::Used));
        assert_eq!((span.start(), span.last()), (2, 4));
        tree.span_iter_next(&mut span);
        assert_eq!(span.kind(), Some(IntervalSpanKind::Hole));
        assert_eq!((span.start(), span.last()), (5, 5));
        tree.span_iter_next(&mut span);
        assert_eq!(span.kind(), Some(IntervalSpanKind::Used));
        assert_eq!((span.start(), span.last()), (6, 8));
        tree.span_iter_next(&mut span);
        assert_eq!(span.kind(), Some(IntervalSpanKind::Hole));
        assert_eq!((span.start(), span.last()), (9, 10));
        tree.span_iter_next(&mut span);
        assert!(span.done());

        tree.insert(2).unwrap();
        let mut merged = tree.span_iter_first(0, 10);
        tree.span_iter_next(&mut merged);
        assert_eq!(merged.kind(), Some(IntervalSpanKind::Used));
        assert_eq!((merged.start(), merged.last()), (2, 8));
        let advanced = tree.span_iter_advance(&mut merged, 4);
        assert_eq!(advanced.kind(), Some(IntervalSpanKind::Used));
        assert_eq!((advanced.start(), advanced.last()), (4, 8));
    }

    #[test]
    fn span_iter_advance_writes_back_and_handles_u64_max() {
        let mut nodes = [
            IntervalTreeNode::new(2, 4),
            IntervalTreeNode::new(10, 12),
            IntervalTreeNode::new(u64::MAX - 2, u64::MAX),
        ];
        let mut tree = IntervalTree::new(&mut nodes);
        tree.insert(0).unwrap();
        tree.insert(1).unwrap();
        tree.insert(2).unwrap();

        // Jump over multiple spans (else branch) must write back into iter.
        let mut span = tree.span_iter_first(0, 20);
        assert_eq!((span.start(), span.last()), (0, 1));
        let jumped = tree.span_iter_advance(&mut span, 11);
        assert_eq!(jumped, span);
        assert_eq!(span.kind(), Some(IntervalSpanKind::Used));
        assert_eq!((span.start(), span.last()), (11, 12));
        tree.span_iter_next(&mut span);
        assert_eq!(span.kind(), Some(IntervalSpanKind::Hole));
        assert_eq!((span.start(), span.last()), (13, 20));

        // u64::MAX boundary must not overflow in span_iter_advance / span_iter_next.
        let mut hi = tree.span_iter_first(u64::MAX - 5, u64::MAX);
        assert_eq!(hi.kind(), Some(IntervalSpanKind::Hole));
        assert_eq!((hi.start(), hi.last()), (u64::MAX - 5, u64::MAX - 3));
        tree.span_iter_next(&mut hi);
        assert_eq!(hi.kind(), Some(IntervalSpanKind::Used));
        assert_eq!((hi.start(), hi.last()), (u64::MAX - 2, u64::MAX));
        let same = tree.span_iter_advance(&mut hi, u64::MAX);
        assert_eq!(same, hi);
        assert_eq!((hi.start(), hi.last()), (u64::MAX, u64::MAX));
        // Advancing backwards from u64::MAX (hits else branch with iter.last == u64::MAX).
        let back = tree.span_iter_advance(&mut hi, u64::MAX - 4);
        assert_eq!(back, hi);
        assert_eq!(hi.kind(), Some(IntervalSpanKind::Hole));
        assert_eq!((hi.start(), hi.last()), (u64::MAX - 4, u64::MAX - 3));
    }
}
