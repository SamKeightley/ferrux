// SPDX-License-Identifier: GPL-2.0-only
//! Union-find matching Linux `lib/union_find.c`.
//!
//! Parents are arena indices rather than pointers so the port stays
//! `forbid(unsafe_code)`. Find uses Linux path-halving. Union uses rank.

use crate::errno::Errno;

/// One union-find node stored in a caller-owned arena.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UfNode {
    parent: usize,
    rank: u32,
}

impl UfNode {
    /// Linux `uf_node_init` for arena index `index`.
    #[must_use]
    pub const fn new(index: usize) -> Self {
        Self {
            parent: index,
            rank: 0,
        }
    }

    /// Parent arena index.
    #[must_use]
    pub const fn parent(self) -> usize {
        self.parent
    }

    /// Union-find rank.
    #[must_use]
    pub const fn rank(self) -> u32 {
        self.rank
    }
}

fn check_index(nodes: &[UfNode], index: usize) -> Result<(), Errno> {
    if index < nodes.len() {
        Ok(())
    } else {
        Err(Errno::Inval)
    }
}

/// Linux `uf_node_init`.
pub fn uf_node_init(nodes: &mut [UfNode], index: usize) -> Result<(), Errno> {
    check_index(nodes, index)?;
    nodes[index] = UfNode::new(index);
    Ok(())
}

/// Find the root of `index` and perform Linux path-halving.
pub fn uf_find(nodes: &mut [UfNode], mut index: usize) -> Result<usize, Errno> {
    check_index(nodes, index)?;
    while nodes[index].parent != index {
        let parent = nodes[index].parent;
        check_index(nodes, parent)?;
        let grandparent = nodes[parent].parent;
        check_index(nodes, grandparent)?;
        nodes[index].parent = grandparent;
        index = parent;
    }
    Ok(index)
}

/// Merge the sets containing `node1` and `node2` by rank.
pub fn uf_union(nodes: &mut [UfNode], node1: usize, node2: usize) -> Result<(), Errno> {
    let root1 = uf_find(nodes, node1)?;
    let root2 = uf_find(nodes, node2)?;
    if root1 == root2 {
        return Ok(());
    }
    if nodes[root1].rank < nodes[root2].rank {
        nodes[root1].parent = root2;
    } else if nodes[root1].rank > nodes[root2].rank {
        nodes[root2].parent = root1;
    } else {
        nodes[root2].parent = root1;
        nodes[root1].rank = nodes[root1].rank.wrapping_add(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena(n: usize) -> [UfNode; 8] {
        let mut nodes = [UfNode::new(0); 8];
        let mut i = 0;
        while i < n {
            nodes[i] = UfNode::new(i);
            i += 1;
        }
        nodes
    }

    #[test]
    fn init_points_parent_at_self() {
        let mut nodes = arena(3);
        assert_eq!(nodes[1].parent(), 1);
        assert_eq!(nodes[1].rank(), 0);
        assert_eq!(uf_find(&mut nodes, 1), Ok(1));
    }

    #[test]
    fn union_merges_sets_by_rank() {
        let mut nodes = arena(4);
        uf_union(&mut nodes, 0, 1).unwrap();
        assert_eq!(uf_find(&mut nodes, 0), uf_find(&mut nodes, 1));
        assert_eq!(uf_find(&mut nodes, 0), Ok(0));
        assert_eq!(nodes[0].rank(), 1);
        uf_union(&mut nodes, 2, 3).unwrap();
        uf_union(&mut nodes, 1, 3).unwrap();
        assert_eq!(uf_find(&mut nodes, 0), uf_find(&mut nodes, 3));
        uf_union(&mut nodes, 0, 3).unwrap();
        assert_eq!(uf_find(&mut nodes, 2), uf_find(&mut nodes, 1));
    }

    #[test]
    fn find_halves_the_path() {
        let mut nodes = arena(4);
        nodes[1].parent = 0;
        nodes[2].parent = 1;
        nodes[3].parent = 2;
        assert_eq!(uf_find(&mut nodes, 3), Ok(0));
        assert_eq!(nodes[3].parent(), 1);
        assert_eq!(nodes[1].parent(), 0);
    }

    #[test]
    fn rejects_out_of_range_index() {
        let mut nodes = arena(2);
        assert_eq!(uf_find(&mut nodes[..2], 2), Err(Errno::Inval));
        assert_eq!(uf_union(&mut nodes[..2], 0, 9), Err(Errno::Inval));
        assert_eq!(uf_node_init(&mut nodes[..2], 9), Err(Errno::Inval));
    }
}
