// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity Common Clock Framework (CCF) tree for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - Clock node kinds: [`ClkKind::FixedRate`], [`ClkKind::Gate`],
//!   [`ClkKind::Divider`], and [`ClkKind::Mux`].
//! - Parent links with explicit cycle rejection (`Errno::Einval`).
//! - Refcounted [`ClkTree::enable`] / [`ClkTree::disable`] propagating up the
//!   active parent chain (including safe parent refcount handoff on
//!   [`ClkTree::set_mux_parent`] and [`ClkTree::set_parent`]).
//! - Checked-arithmetic [`ClkTree::recalc_rate`] from root to leaf.
//! - Deterministic [`ClkTree::hash_state`] and [`ClkTree::verify_invariants`]
//!   helpers for deterministic simulation testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::{DeterministicHasher, Errno};

/// Canonical clock node identifier.
pub type ClkId = u32;

/// Maximum byte length of a clock node name.
pub const CLK_MAX_NAME_LEN: usize = 32;
/// Maximum number of clock nodes in a [`ClkTree`].
pub const CLK_MAX_NODES: usize = 32;
/// Maximum number of selectable parents in a [`ClkKind::Mux`] node.
pub const CLK_MAX_MUX_PARENTS: usize = 8;

/// Validated fixed-capacity clock name (non-empty, no NUL bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ClkName {
    bytes: [u8; CLK_MAX_NAME_LEN],
    len: usize,
}

impl PartialOrd for ClkName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ClkName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl ClkName {
    /// Validates and constructs a [`ClkName`] from raw bytes.
    pub fn new(name: &[u8]) -> Result<Self, Errno> {
        if name.is_empty() || name.len() > CLK_MAX_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; CLK_MAX_NAME_LEN];
        for (idx, &b) in name.iter().enumerate() {
            if b == 0 {
                return Err(Errno::Einval);
            }
            let slot = bytes.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = b;
        }
        Ok(Self {
            bytes,
            len: name.len(),
        })
    }

    /// Returns the valid name prefix as a byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    fn verify_invariants(&self) -> bool {
        if self.len == 0 || self.len > CLK_MAX_NAME_LEN {
            return false;
        }
        for (idx, &b) in self.bytes.iter().enumerate() {
            if idx < self.len {
                if b == 0 {
                    return false;
                }
            } else if b != 0 {
                return false;
            }
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_bytes(self.as_bytes());
    }
}

/// Clock node classification matching Linux Common Clock Framework primitives.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ClkKind {
    FixedRate {
        rate_hz: u64,
    },
    Gate {
        parent: ClkId,
    },
    Divider {
        parent: ClkId,
        div: u32,
    },
    Mux {
        parents: [ClkId; CLK_MAX_MUX_PARENTS],
        parent_count: usize,
        selected: usize,
    },
}

impl ClkKind {
    /// Returns the currently active parent clock ID, if any.
    #[must_use]
    pub fn active_parent(&self) -> Option<ClkId> {
        match self {
            Self::FixedRate { .. } => None,
            Self::Gate { parent } | Self::Divider { parent, .. } => Some(*parent),
            Self::Mux {
                parents, selected, ..
            } => parents.get(*selected).copied(),
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::FixedRate { rate_hz } => {
                hasher.write_u32(1);
                hasher.write_u64(*rate_hz);
            }
            Self::Gate { parent } => {
                hasher.write_u32(2);
                hasher.write_u32(*parent);
            }
            Self::Divider { parent, div } => {
                hasher.write_u32(3);
                hasher.write_u32(*parent);
                hasher.write_u32(*div);
            }
            Self::Mux {
                parents,
                parent_count,
                selected,
            } => {
                hasher.write_u32(4);
                hasher.write_u64(u64::try_from(*parent_count).unwrap_or(0));
                hasher.write_u64(u64::try_from(*selected).unwrap_or(0));
                for &p in parents.iter().take(*parent_count) {
                    hasher.write_u32(p);
                }
            }
        }
    }
}

/// Single node inside a [`ClkTree`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ClkNode {
    pub id: ClkId,
    pub name: ClkName,
    pub kind: ClkKind,
    pub enable_count: u32,
}

impl ClkNode {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.id);
        self.name.hash_into(hasher);
        self.kind.hash_into(hasher);
        hasher.write_u32(self.enable_count);
    }
}

/// Deterministic fixed-capacity Common Clock Framework tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClkTree {
    next_id: ClkId,
    nodes: [Option<ClkNode>; CLK_MAX_NODES],
}

impl Default for ClkTree {
    fn default() -> Self {
        Self::new()
    }
}

impl ClkTree {
    /// Creates an empty [`ClkTree`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            nodes: [None; CLK_MAX_NODES],
        }
    }

    fn find_idx(&self, id: ClkId) -> Option<usize> {
        for (idx, slot) in self.nodes.iter().enumerate() {
            if let Some(node) = slot
                && node.id == id
            {
                return Some(idx);
            }
        }
        None
    }

    fn get_node(&self, id: ClkId) -> Result<&ClkNode, Errno> {
        let idx = self.find_idx(id).ok_or(Errno::Enoent)?;
        self.nodes
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)
    }

    fn insert_node(&mut self, name: &[u8], kind: ClkKind) -> Result<ClkId, Errno> {
        let validated = ClkName::new(name)?;
        for node in self.nodes.iter().filter_map(Option::as_ref) {
            if node.name == validated {
                return Err(Errno::Eexist);
            }
        }
        let mut free_idx = None;
        for (idx, slot) in self.nodes.iter().enumerate() {
            if slot.is_none() {
                free_idx = Some(idx);
                break;
            }
        }
        let idx = free_idx.ok_or(Errno::Enospc)?;
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Errno::Enospc)?;
        let slot = self.nodes.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(ClkNode {
            id,
            name: validated,
            kind,
            enable_count: 0,
        });
        Ok(id)
    }

    /// Returns `true` if setting `node_id`'s parent to `candidate_parent` would form a cycle.
    fn would_create_cycle(&self, node_id: ClkId, candidate_parent: ClkId) -> bool {
        let mut cur = Some(candidate_parent);
        let mut steps: usize = 0;
        while let Some(cid) = cur {
            if cid == node_id || steps >= CLK_MAX_NODES {
                return true;
            }
            cur = match self.find_idx(cid).and_then(|i| self.nodes.get(i)) {
                Some(Some(node)) => node.kind.active_parent(),
                _ => None,
            };
            steps = steps.saturating_add(1);
        }
        false
    }

    /// Registers a root fixed-rate clock source.
    pub fn add_fixed_rate(&mut self, name: &[u8], rate_hz: u64) -> Result<ClkId, Errno> {
        self.insert_node(name, ClkKind::FixedRate { rate_hz })
    }

    /// Registers a clock gate attached to `parent`.
    pub fn add_gate(&mut self, name: &[u8], parent: ClkId) -> Result<ClkId, Errno> {
        let _ = self.get_node(parent)?;
        self.insert_node(name, ClkKind::Gate { parent })
    }

    /// Registers a clock divider attached to `parent` (`div >= 1`).
    pub fn add_divider(&mut self, name: &[u8], parent: ClkId, div: u32) -> Result<ClkId, Errno> {
        if div == 0 {
            return Err(Errno::Einval);
        }
        let _ = self.get_node(parent)?;
        self.insert_node(name, ClkKind::Divider { parent, div })
    }

    /// Registers a clock multiplexer selecting among `parents`.
    pub fn add_mux(
        &mut self,
        name: &[u8],
        parents: &[ClkId],
        selected: usize,
    ) -> Result<ClkId, Errno> {
        if parents.is_empty() || parents.len() > CLK_MAX_MUX_PARENTS || selected >= parents.len() {
            return Err(Errno::Einval);
        }
        let mut arr = [0u32; CLK_MAX_MUX_PARENTS];
        for (idx, &pid) in parents.iter().enumerate() {
            let _ = self.get_node(pid)?;
            let slot = arr.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = pid;
        }
        self.insert_node(
            name,
            ClkKind::Mux {
                parents: arr,
                parent_count: parents.len(),
                selected,
            },
        )
    }

    /// Reparents a `Gate` or `Divider` clock, transferring the full `enable_count`
    /// from `old_parent` to `new_parent` and rejecting cycles with [`Errno::Einval`].
    pub fn set_parent(&mut self, clk_id: ClkId, new_parent: ClkId) -> Result<(), Errno> {
        let _ = self.get_node(new_parent)?;
        let node = self.get_node(clk_id)?;
        let (old_parent, count) = match node.kind {
            ClkKind::Gate { parent } | ClkKind::Divider { parent, .. } => {
                (parent, node.enable_count)
            }
            _ => return Err(Errno::Einval),
        };
        if old_parent == new_parent {
            return Ok(());
        }
        if self.would_create_cycle(clk_id, new_parent) {
            return Err(Errno::Einval);
        }

        if count > 0 {
            self.check_sub_enable_count(old_parent, count)?;
            self.add_enable_count(new_parent, count)?;
        }
        let idx = self.find_idx(clk_id).ok_or(Errno::Enoent)?;
        if let Some(Some(n)) = self.nodes.get_mut(idx) {
            match &mut n.kind {
                ClkKind::Gate { parent } | ClkKind::Divider { parent, .. } => {
                    *parent = new_parent;
                }
                _ => return Err(Errno::Einval),
            }
        }
        if count > 0 {
            self.sub_enable_count(old_parent, count)?;
        }
        Ok(())
    }

    /// Selects a new parent index on a `Mux` clock, transferring the full `enable_count`
    /// from old parent to new parent and rejecting out-of-range indices and cycles.
    pub fn set_mux_parent(&mut self, clk_id: ClkId, parent_index: usize) -> Result<(), Errno> {
        let node = self.get_node(clk_id)?;
        let (old_parent, new_parent, count) = match node.kind {
            ClkKind::Mux {
                parents,
                parent_count,
                selected,
            } => {
                if parent_index >= parent_count {
                    return Err(Errno::Einval);
                }
                let old_p = parents.get(selected).copied().ok_or(Errno::Einval)?;
                let new_p = parents.get(parent_index).copied().ok_or(Errno::Einval)?;
                (old_p, new_p, node.enable_count)
            }
            _ => return Err(Errno::Einval),
        };
        if old_parent != new_parent && self.would_create_cycle(clk_id, new_parent) {
            return Err(Errno::Einval);
        }
        if count > 0 && old_parent != new_parent {
            self.check_sub_enable_count(old_parent, count)?;
            self.add_enable_count(new_parent, count)?;
        }
        let idx = self.find_idx(clk_id).ok_or(Errno::Enoent)?;
        if let Some(Some(n)) = self.nodes.get_mut(idx)
            && let ClkKind::Mux { selected, .. } = &mut n.kind
        {
            *selected = parent_index;
        }
        if count > 0 && old_parent != new_parent {
            self.sub_enable_count(old_parent, count)?;
        }
        Ok(())
    }

    /// Updates the divisor of a `Divider` clock (`div >= 1`).
    pub fn set_divider(&mut self, clk_id: ClkId, div: u32) -> Result<(), Errno> {
        if div == 0 {
            return Err(Errno::Einval);
        }
        let idx = self.find_idx(clk_id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        match &mut node.kind {
            ClkKind::Divider { div: cur, .. } => {
                *cur = div;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Collects the active chain from `clk_id` up to its root.
    fn collect_chain(&self, clk_id: ClkId) -> Result<([ClkId; CLK_MAX_NODES], usize), Errno> {
        let mut chain = [0u32; CLK_MAX_NODES];
        let mut len: usize = 0;
        let mut cur = Some(clk_id);

        while let Some(cid) = cur {
            if len >= CLK_MAX_NODES {
                return Err(Errno::Einval);
            }
            if chain.iter().take(len).any(|&seen| seen == cid) {
                return Err(Errno::Einval);
            }
            let node = self.get_node(cid)?;
            if let Some(slot) = chain.get_mut(len) {
                *slot = cid;
                len = len.saturating_add(1);
            }
            cur = node.kind.active_parent();
        }
        Ok((chain, len))
    }

    fn add_enable_count(&mut self, clk_id: ClkId, delta: u32) -> Result<(), Errno> {
        let (chain, len) = self.collect_chain(clk_id)?;
        for &cid in chain.iter().take(len) {
            let node = self.get_node(cid)?;
            if node.enable_count.checked_add(delta).is_none() {
                return Err(Errno::Eoverflow);
            }
        }
        for &cid in chain.iter().take(len) {
            if let Some(idx) = self.find_idx(cid)
                && let Some(Some(node)) = self.nodes.get_mut(idx)
            {
                node.enable_count = node.enable_count.saturating_add(delta);
            }
        }
        Ok(())
    }

    fn check_sub_enable_count(&self, clk_id: ClkId, delta: u32) -> Result<(), Errno> {
        let (chain, len) = self.collect_chain(clk_id)?;
        for &cid in chain.iter().take(len) {
            let node = self.get_node(cid)?;
            if node.enable_count < delta {
                return Err(Errno::Einval);
            }
        }
        Ok(())
    }

    fn sub_enable_count(&mut self, clk_id: ClkId, delta: u32) -> Result<(), Errno> {
        let (chain, len) = self.collect_chain(clk_id)?;
        for &cid in chain.iter().take(len) {
            let node = self.get_node(cid)?;
            if node.enable_count < delta {
                return Err(Errno::Einval);
            }
        }
        for &cid in chain.iter().take(len) {
            if let Some(idx) = self.find_idx(cid)
                && let Some(Some(node)) = self.nodes.get_mut(idx)
            {
                node.enable_count = node.enable_count.saturating_sub(delta);
            }
        }
        Ok(())
    }

    /// Increments the enable reference count on `clk_id` and every ancestor up to the root.
    pub fn enable(&mut self, clk_id: ClkId) -> Result<(), Errno> {
        self.add_enable_count(clk_id, 1)
    }

    /// Decrements the enable reference count on `clk_id` and every ancestor up to the root.
    pub fn disable(&mut self, clk_id: ClkId) -> Result<(), Errno> {
        self.sub_enable_count(clk_id, 1)
    }

    /// Returns whether `clk_id` currently has a non-zero enable refcount.
    pub fn is_enabled(&self, clk_id: ClkId) -> Result<bool, Errno> {
        self.get_node(clk_id).map(|n| n.enable_count > 0)
    }

    /// Returns the raw enable reference count for `clk_id`.
    pub fn enable_count(&self, clk_id: ClkId) -> Result<u32, Errno> {
        self.get_node(clk_id).map(|n| n.enable_count)
    }

    /// Recalculates the effective clock rate in Hz using checked arithmetic from root to leaf.
    pub fn recalc_rate(&self, clk_id: ClkId) -> Result<u64, Errno> {
        let (chain, len) = self.collect_chain(clk_id)?;
        if len == 0 {
            return Err(Errno::Enoent);
        }
        let mut rate_hz: u64 = 0;
        for &cid in chain.iter().take(len).rev() {
            let node = self.get_node(cid)?;
            match node.kind {
                ClkKind::FixedRate { rate_hz: root } => rate_hz = root,
                ClkKind::Gate { .. } | ClkKind::Mux { .. } => {}
                ClkKind::Divider { div, .. } => {
                    if div == 0 {
                        return Err(Errno::Einval);
                    }
                    rate_hz = rate_hz.checked_div(u64::from(div)).ok_or(Errno::Einval)?;
                }
            }
        }
        Ok(rate_hz)
    }

    /// Verifies structural, naming, divisor, and acyclicity invariants across all nodes.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.next_id == 0 {
            return false;
        }
        for node in self.nodes.iter().filter_map(Option::as_ref) {
            if node.id == 0 || node.id >= self.next_id || !node.name.verify_invariants() {
                return false;
            }
            if let ClkKind::Divider { div: 0, .. } = node.kind {
                return false;
            }
            if let ClkKind::Mux {
                parent_count,
                selected,
                ..
            } = node.kind
                && (parent_count == 0
                    || parent_count > CLK_MAX_MUX_PARENTS
                    || selected >= parent_count)
            {
                return false;
            }
            if self.collect_chain(node.id).is_err() {
                return false;
            }
        }
        true
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the clock tree.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.next_id);
        for slot in &self.nodes {
            match slot {
                None => hasher.write_u32(0),
                Some(node) => {
                    hasher.write_u32(1);
                    node.hash_into(&mut hasher);
                }
            }
        }
        hasher.finish()
    }
}
