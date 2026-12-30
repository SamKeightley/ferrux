//! Deterministic, zero-allocation Linux interconnect bandwidth aggregation and
//! constraint model.
//!
//! Models fixed-capacity tables of interconnect nodes (`IccNodeTable`) and
//! client bandwidth requests (`IccReqTable`), computing saturating average-sum
//! and peak-max aggregates with `max_bw_kbps` ceiling enforcement and optional
//! clamping, plus deterministic FNV-1a state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Default maximum number of interconnect nodes in [`IccNodeTable`].
pub const MAX_ICC_NODES: usize = 16;
/// Default maximum number of client requests in [`IccReqTable`].
pub const MAX_ICC_REQS: usize = 32;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// An interconnect bus node with current aggregated and ceiling bandwidths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IccNode {
    /// Unique node identifier.
    pub id: u32,
    /// Last aggregated average bandwidth in kB/s.
    pub avg_bw_kbps: u64,
    /// Last aggregated peak bandwidth in kB/s.
    pub peak_bw_kbps: u64,
    /// Maximum allowed bandwidth ceiling in kB/s.
    pub max_bw_kbps: u64,
}

/// A single client's bandwidth vote targeting an interconnect node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IccReq {
    /// Unique request identifier.
    pub req_id: u32,
    /// Target interconnect node identifier.
    pub node_id: u32,
    /// Requested average bandwidth in kB/s.
    pub avg_bw_kbps: u64,
    /// Requested peak bandwidth in kB/s.
    pub peak_bw_kbps: u64,
    /// Whether this request participates in aggregation.
    pub enabled: bool,
}

/// Aggregated bandwidth result for a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IccAggregate {
    /// Sum (saturating) of enabled requests' `avg_bw_kbps`.
    pub avg_bw_kbps: u64,
    /// Maximum of enabled requests' `peak_bw_kbps`.
    pub peak_bw_kbps: u64,
}

/// Fixed-capacity table of interconnect nodes.
#[derive(Clone, Copy, Debug)]
pub struct IccNodeTable<const N: usize = MAX_ICC_NODES> {
    nodes: [Option<IccNode>; N],
}

impl<const N: usize> Default for IccNodeTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IccNodeTable<N> {
    /// Creates an empty node table.
    #[must_use]
    pub const fn new() -> Self {
        Self { nodes: [None; N] }
    }

    /// Registers a new node with ceiling `max_bw_kbps`.
    ///
    /// Returns `Errno::Eexist` if `id` is already registered or `Errno::Enospc`
    /// if the table is full.
    pub fn register(&mut self, id: u32, max_bw_kbps: u64) -> Result<(), Errno> {
        if self.nodes.iter().flatten().any(|n| n.id == id) {
            return Err(Errno::Eexist);
        }
        let slot = self
            .nodes
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(IccNode {
            id,
            avg_bw_kbps: 0,
            peak_bw_kbps: 0,
            max_bw_kbps,
        });
        Ok(())
    }

    /// Returns a reference to the node with `id`, if registered.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<&IccNode> {
        self.nodes.iter().flatten().find(|n| n.id == id)
    }

    /// Returns a mutable reference to the node with `id`, if registered.
    pub fn get_mut(&mut self, id: u32) -> Option<&mut IccNode> {
        self.nodes.iter_mut().flatten().find(|n| n.id == id)
    }

    /// Returns the number of registered nodes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no nodes are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Deterministic 64-bit FNV-1a hash of the node table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        for slot in &self.nodes {
            match slot {
                Some(n) => {
                    h = fnv1a_update(h, &[1]);
                    h = fnv1a_update(h, &n.id.to_le_bytes());
                    h = fnv1a_update(h, &n.avg_bw_kbps.to_le_bytes());
                    h = fnv1a_update(h, &n.peak_bw_kbps.to_le_bytes());
                    h = fnv1a_update(h, &n.max_bw_kbps.to_le_bytes());
                }
                None => {
                    h = fnv1a_update(h, &[0]);
                }
            }
        }
        h
    }
}

/// Fixed-capacity table of client interconnect bandwidth requests.
#[derive(Clone, Copy, Debug)]
pub struct IccReqTable<const R: usize = MAX_ICC_REQS> {
    reqs: [Option<IccReq>; R],
}

impl<const R: usize> Default for IccReqTable<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const R: usize> IccReqTable<R> {
    /// Creates an empty request table.
    #[must_use]
    pub const fn new() -> Self {
        Self { reqs: [None; R] }
    }

    /// Adds a client request.
    ///
    /// Returns `Errno::Eexist` if `req_id` already exists or `Errno::Enospc` if
    /// the table is full.
    pub fn add(
        &mut self,
        req_id: u32,
        node_id: u32,
        avg_bw_kbps: u64,
        peak_bw_kbps: u64,
        enabled: bool,
    ) -> Result<(), Errno> {
        if self.reqs.iter().flatten().any(|r| r.req_id == req_id) {
            return Err(Errno::Eexist);
        }
        let slot = self
            .reqs
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(IccReq {
            req_id,
            node_id,
            avg_bw_kbps,
            peak_bw_kbps,
            enabled,
        });
        Ok(())
    }

    /// Enables or disables an existing request.
    pub fn set_enabled(&mut self, req_id: u32, enabled: bool) -> Result<(), Errno> {
        let req = self
            .reqs
            .iter_mut()
            .flatten()
            .find(|r| r.req_id == req_id)
            .ok_or(Errno::Enoent)?;
        req.enabled = enabled;
        Ok(())
    }

    /// Updates bandwidth values for an existing request.
    pub fn set_bw(&mut self, req_id: u32, avg_bw_kbps: u64, peak_bw_kbps: u64) -> Result<(), Errno> {
        let req = self
            .reqs
            .iter_mut()
            .flatten()
            .find(|r| r.req_id == req_id)
            .ok_or(Errno::Enoent)?;
        req.avg_bw_kbps = avg_bw_kbps;
        req.peak_bw_kbps = peak_bw_kbps;
        Ok(())
    }

    /// Removes an existing request.
    pub fn remove(&mut self, req_id: u32) -> Result<IccReq, Errno> {
        let slot = self
            .reqs
            .iter_mut()
            .find(|s| s.is_some_and(|r| r.req_id == req_id))
            .ok_or(Errno::Enoent)?;
        slot.take().ok_or(Errno::Enoent)
    }

    /// Returns a reference to the request with `req_id`, if present.
    #[must_use]
    pub fn get(&self, req_id: u32) -> Option<&IccReq> {
        self.reqs.iter().flatten().find(|r| r.req_id == req_id)
    }

    /// Returns the number of stored requests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.reqs.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no requests are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn compute_raw(&self, node_id: u32) -> IccAggregate {
        let mut avg_sum = 0u64;
        let mut peak_max = 0u64;
        for req in self.reqs.iter().flatten() {
            if req.enabled && req.node_id == node_id {
                avg_sum = avg_sum.saturating_add(req.avg_bw_kbps);
                if req.peak_bw_kbps > peak_max {
                    peak_max = req.peak_bw_kbps;
                }
            }
        }
        IccAggregate {
            avg_bw_kbps: avg_sum,
            peak_bw_kbps: peak_max,
        }
    }

    /// Deterministic 64-bit FNV-1a hash of the request table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        for slot in &self.reqs {
            match slot {
                Some(r) => {
                    h = fnv1a_update(h, &[1]);
                    h = fnv1a_update(h, &r.req_id.to_le_bytes());
                    h = fnv1a_update(h, &r.node_id.to_le_bytes());
                    h = fnv1a_update(h, &r.avg_bw_kbps.to_le_bytes());
                    h = fnv1a_update(h, &r.peak_bw_kbps.to_le_bytes());
                    h = fnv1a_update(h, &[u8::from(r.enabled)]);
                }
                None => {
                    h = fnv1a_update(h, &[0]);
                }
            }
        }
        h
    }
}

/// Aggregates all enabled requests on `node_id` using saturating sum for
/// `avg_bw_kbps` and max for `peak_bw_kbps`.
///
/// Returns `Errno::Enoent` if `node_id` is not registered, or `Errno::Erange`
/// if either aggregated value exceeds the node's `max_bw_kbps` ceiling (leaving
/// the node's cached values unchanged).
pub fn aggregate<const N: usize, const R: usize>(
    nodes: &mut IccNodeTable<N>,
    reqs: &IccReqTable<R>,
    node_id: u32,
) -> Result<IccAggregate, Errno> {
    let agg = reqs.compute_raw(node_id);
    let node = nodes.get_mut(node_id).ok_or(Errno::Enoent)?;
    if agg.avg_bw_kbps > node.max_bw_kbps || agg.peak_bw_kbps > node.max_bw_kbps {
        return Err(Errno::Erange);
    }
    node.avg_bw_kbps = agg.avg_bw_kbps;
    node.peak_bw_kbps = agg.peak_bw_kbps;
    Ok(agg)
}

/// Aggregates all enabled requests on `node_id`, clamping both `avg_bw_kbps`
/// and `peak_bw_kbps` to the node's `max_bw_kbps` ceiling.
pub fn aggregate_clamped<const N: usize, const R: usize>(
    nodes: &mut IccNodeTable<N>,
    reqs: &IccReqTable<R>,
    node_id: u32,
) -> Result<IccAggregate, Errno> {
    let raw = reqs.compute_raw(node_id);
    let node = nodes.get_mut(node_id).ok_or(Errno::Enoent)?;
    let agg = IccAggregate {
        avg_bw_kbps: raw.avg_bw_kbps.min(node.max_bw_kbps),
        peak_bw_kbps: raw.peak_bw_kbps.min(node.max_bw_kbps),
    };
    node.avg_bw_kbps = agg.avg_bw_kbps;
    node.peak_bw_kbps = agg.peak_bw_kbps;
    Ok(agg)
}

/// Computes a deterministic 64-bit FNV-1a hash across both node and request
/// tables.
#[must_use]
pub fn hash_state<const N: usize, const R: usize>(
    nodes: &IccNodeTable<N>,
    reqs: &IccReqTable<R>,
) -> u64 {
    let h = fnv1a_update(FNV_OFFSET_BASIS, &nodes.hash_state().to_le_bytes());
    fnv1a_update(h, &reqs.hash_state().to_le_bytes())
}
