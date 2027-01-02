// SPDX-License-Identifier: GPL-2.0-only
//! Red-black tree matching Linux `lib/rbtree.c` insert and erase.
//!
//! Nodes live in a caller-owned arena and are addressed by index so the port
//! stays `forbid(unsafe_code)`. Search is keyed, unlike the unkeyed C core.

use crate::errno::Errno;

/// Node color. Linux stores red as 0 and black as 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Color {
    /// Linux `RB_RED`.
    Red,
    /// Linux `RB_BLACK`.
    Black,
}

/// One red-black tree node in a caller-owned arena.
#[derive(Clone, Debug)]
pub struct RbNode<K, V> {
    parent: Option<usize>,
    left: Option<usize>,
    right: Option<usize>,
    color: Color,
    linked: bool,
    /// Search key.
    pub key: K,
    /// Stored value.
    pub value: V,
}

impl<K, V> RbNode<K, V> {
    /// Create an unlinked node, matching `RB_CLEAR_NODE`.
    #[must_use]
    pub const fn new(key: K, value: V) -> Self {
        Self {
            parent: None,
            left: None,
            right: None,
            color: Color::Red,
            linked: false,
            key,
            value,
        }
    }
}

/// Red-black tree over a caller-owned node arena.
#[derive(Debug)]
pub struct RbTree<'a, K, V> {
    nodes: &'a mut [RbNode<K, V>],
    root: Option<usize>,
    len: usize,
}

impl<'a, K, V> RbTree<'a, K, V> {
    /// Wrap an arena. All nodes must start unlinked.
    pub fn new(nodes: &'a mut [RbNode<K, V>]) -> Self {
        Self {
            nodes,
            root: None,
            len: 0,
        }
    }

    /// Linux `RB_EMPTY_ROOT`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Number of linked nodes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Linux `rb_first`.
    #[must_use]
    pub fn first(&self) -> Option<usize> {
        let mut node = self.root?;
        while let Some(left) = self.nodes[node].left {
            node = left;
        }
        Some(node)
    }

    /// Linux `rb_last`.
    #[must_use]
    pub fn last(&self) -> Option<usize> {
        let mut node = self.root?;
        while let Some(right) = self.nodes[node].right {
            node = right;
        }
        Some(node)
    }

    /// Linux `rb_next`.
    #[must_use]
    pub fn next(&self, mut node: usize) -> Option<usize> {
        if !self.nodes.get(node).map(|n| n.linked).unwrap_or(false) {
            return None;
        }
        if let Some(mut right) = self.nodes[node].right {
            while let Some(left) = self.nodes[right].left {
                right = left;
            }
            return Some(right);
        }
        while let Some(parent) = self.nodes[node].parent {
            if self.nodes[parent].right != Some(node) {
                return Some(parent);
            }
            node = parent;
        }
        None
    }

    /// Linux `rb_prev`.
    #[must_use]
    pub fn prev(&self, mut node: usize) -> Option<usize> {
        if !self.nodes.get(node).map(|n| n.linked).unwrap_or(false) {
            return None;
        }
        if let Some(mut left) = self.nodes[node].left {
            while let Some(right) = self.nodes[left].right {
                left = right;
            }
            return Some(left);
        }
        while let Some(parent) = self.nodes[node].parent {
            if self.nodes[parent].left != Some(node) {
                return Some(parent);
            }
            node = parent;
        }
        None
    }

    /// Insert `index` by its key. Duplicate keys return `EEXIST`.
    pub fn insert(&mut self, index: usize) -> Result<(), Errno>
    where
        K: Ord,
    {
        if index >= self.nodes.len() {
            return Err(Errno::Inval);
        }
        if self.nodes[index].linked {
            return Err(Errno::Busy);
        }
        let mut parent = None;
        let mut cursor = self.root;
        let mut went_left = false;
        while let Some(current) = cursor {
            parent = Some(current);
            match self.nodes[index].key.cmp(&self.nodes[current].key) {
                core::cmp::Ordering::Less => {
                    cursor = self.nodes[current].left;
                    went_left = true;
                }
                core::cmp::Ordering::Greater => {
                    cursor = self.nodes[current].right;
                    went_left = false;
                }
                core::cmp::Ordering::Equal => return Err(Errno::Exist),
            }
        }
        self.link_node(index, parent, went_left);
        self.insert_color(index);
        self.nodes[index].linked = true;
        self.len += 1;
        Ok(())
    }

    /// Linux `rb_erase` of a linked node.
    pub fn erase(&mut self, index: usize) -> Result<(), Errno> {
        if index >= self.nodes.len() || !self.nodes[index].linked {
            return Err(Errno::Inval);
        }
        let rebalance = self.erase_node(index);
        if let Some(parent) = rebalance {
            self.erase_color(parent);
        }
        self.clear_node(index);
        self.len -= 1;
        Ok(())
    }
}

impl<'a, K: Ord, V> RbTree<'a, K, V> {
    /// Find a node index by key.
    #[must_use]
    pub fn find(&self, key: &K) -> Option<usize> {
        let mut cursor = self.root;
        while let Some(index) = cursor {
            match key.cmp(&self.nodes[index].key) {
                core::cmp::Ordering::Less => cursor = self.nodes[index].left,
                core::cmp::Ordering::Greater => cursor = self.nodes[index].right,
                core::cmp::Ordering::Equal => return Some(index),
            }
        }
        None
    }
}

impl<'a, K, V> RbTree<'a, K, V> {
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

    /// Returns true when Case 1 recolors and the loop must continue at gparent.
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
impl<K: Ord, V> RbTree<'_, K, V> {
    fn assert_invariants(&self) {
        let mut count = 0usize;
        if let Some(root) = self.root {
            assert_eq!(self.nodes[root].color, Color::Black);
            assert!(self.nodes[root].parent.is_none());
            let _ = self.verify_subtree(Some(root), None, None, None, &mut count);
        }
        assert_eq!(count, self.len);
        // Verify forward/reverse iteration matches count and strict sorted order.
        let mut fwd = 0usize;
        let mut prev_key: Option<&K> = None;
        let mut cursor = self.first();
        while let Some(idx) = cursor {
            if let Some(pk) = prev_key {
                assert!(pk < &self.nodes[idx].key);
            }
            prev_key = Some(&self.nodes[idx].key);
            fwd += 1;
            assert!(fwd <= self.len);
            cursor = self.next(idx);
        }
        assert_eq!(fwd, self.len);

        let mut rev = 0usize;
        let mut next_key: Option<&K> = None;
        let mut cursor = self.last();
        while let Some(idx) = cursor {
            if let Some(nk) = next_key {
                assert!(&self.nodes[idx].key < nk);
            }
            next_key = Some(&self.nodes[idx].key);
            rev += 1;
            assert!(rev <= self.len);
            cursor = self.prev(idx);
        }
        assert_eq!(rev, self.len);
    }

    fn verify_subtree(
        &self,
        node: Option<usize>,
        expected_parent: Option<usize>,
        min_key: Option<&K>,
        max_key: Option<&K>,
        count: &mut usize,
    ) -> u32 {
        let Some(index) = node else {
            return 1;
        };
        assert!(self.nodes[index].linked);
        assert_eq!(self.nodes[index].parent, expected_parent);
        if let Some(lo) = min_key {
            assert!(lo < &self.nodes[index].key);
        }
        if let Some(hi) = max_key {
            assert!(&self.nodes[index].key < hi);
        }
        if self.nodes[index].color == Color::Red {
            assert_eq!(self.color(self.nodes[index].left), Color::Black);
            assert_eq!(self.color(self.nodes[index].right), Color::Black);
        }
        *count += 1;
        let left = self.verify_subtree(
            self.nodes[index].left,
            Some(index),
            min_key,
            Some(&self.nodes[index].key),
            count,
        );
        let right = self.verify_subtree(
            self.nodes[index].right,
            Some(index),
            Some(&self.nodes[index].key),
            max_key,
            count,
        );
        assert_eq!(left, right);
        left + u32::from(self.nodes[index].color == Color::Black)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill_nodes() -> [RbNode<u32, u32>; 16] {
        core::array::from_fn(|i| RbNode::new(i as u32, (i as u32) * 10))
    }

    fn inorder(tree: &RbTree<'_, u32, u32>) -> [u32; 16] {
        let mut out = [0u32; 16];
        let mut n = 0usize;
        let mut cursor = tree.first();
        while let Some(index) = cursor {
            out[n] = tree.nodes[index].key;
            n += 1;
            cursor = tree.next(index);
        }
        out
    }

    #[test]
    fn insert_keeps_sorted_order_and_rb_invariants() {
        let mut nodes = fill_nodes();
        let mut tree = RbTree::new(&mut nodes);
        let order = [7u32, 3, 11, 1, 5, 9, 13, 0, 2, 4, 6, 8, 10, 12, 14, 15];
        for key in order {
            tree.insert(key as usize).unwrap();
            tree.assert_invariants();
        }
        assert_eq!(tree.len(), 16);
        assert_eq!(
            inorder(&tree),
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        assert_eq!(tree.find(&9), Some(9));
        assert_eq!(tree.nodes[tree.find(&9).unwrap()].value, 90);
        assert_eq!(tree.insert(3).unwrap_err(), Errno::Busy);
    }

    #[test]
    fn erase_preserves_invariants_and_order() {
        let mut nodes = fill_nodes();
        let mut tree = RbTree::new(&mut nodes);
        for i in 0..16 {
            tree.insert(i).unwrap();
        }
        for key in [0usize, 15, 7, 3, 8, 1, 14] {
            tree.erase(key).unwrap();
            tree.assert_invariants();
            assert!(tree.find(&(key as u32)).is_none());
        }
        assert_eq!(tree.len(), 9);
        let keys = inorder(&tree);
        assert_eq!(&keys[..9], &[2, 4, 5, 6, 9, 10, 11, 12, 13]);
        assert_eq!(tree.erase(0).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn first_last_next_prev_walk_the_tree() {
        let mut nodes = fill_nodes();
        let mut tree = RbTree::new(&mut nodes);
        for i in [4usize, 2, 6, 1, 3, 5, 7] {
            tree.insert(i).unwrap();
        }
        let first = tree.first().unwrap();
        let last = tree.last().unwrap();
        assert_eq!(tree.nodes[first].key, 1);
        assert_eq!(tree.nodes[last].key, 7);
        let second = tree.next(first).unwrap();
        assert_eq!(tree.nodes[second].key, 2);
        assert_eq!(tree.prev(second), Some(first));
        assert_eq!(tree.next(last), None);
        assert_eq!(tree.prev(first), None);
    }

    #[test]
    fn erase_case3_to_case4_preserves_parent_pointers_and_invariants() {
        // Explicit left and right Case 3->4 triggers plus multi-seed stress test.
        let mut state = 0x1234_5678u32;
        let next_rand = |s: &mut u32| -> usize {
            *s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            (*s >> 16) as usize
        };

        for round in 0..40 {
            let mut nodes: [RbNode<u32, u32>; 32] =
                core::array::from_fn(|i| RbNode::new(i as u32, i as u32));
            let mut order: [usize; 32] = core::array::from_fn(|i| i);
            // Fisher-Yates shuffle for insertion order.
            for i in (1..32).rev() {
                let j = next_rand(&mut state) % (i + 1);
                order.swap(i, j);
            }
            let mut erase_order = order;
            for i in (1..32).rev() {
                let j = next_rand(&mut state) % (i + 1);
                erase_order.swap(i, j);
            }
            if round == 0 {
                // Ascending insert, descending erase.
                order = core::array::from_fn(|i| i);
                erase_order = core::array::from_fn(|i| 31 - i);
            } else if round == 1 {
                // Descending insert, ascending erase.
                order = core::array::from_fn(|i| 31 - i);
                erase_order = core::array::from_fn(|i| i);
            }
            let mut tree = RbTree::new(&mut nodes);
            for &idx in &order {
                tree.insert(idx).unwrap();
                tree.assert_invariants();
            }
            for &idx in &erase_order {
                tree.erase(idx).unwrap();
                tree.assert_invariants();
                assert_eq!(tree.find(&(idx as u32)), None);
            }
            assert!(tree.is_empty());
        }
    }
}
