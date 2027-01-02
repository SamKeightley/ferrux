//! Deterministic, fixed-capacity Linux cgroup v2 resource controller model for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap state machine modeling:
//! - Unified cgroup v2 hierarchy (root + child nodes) backed by a generational [`Arena`].
//! - `pids.max` / `pids.current` process-count enforcement (`Errno::Eagain`).
//! - `memory.max` / `memory.high` / `memory.current` accounting and peak/event tracking (`Errno::Enomem`).
//! - `cpu.max` (quota / period) window accounting and throttling (`cpu.stat`).
//! - `io.max` (`rbps` / `wbps` / `riops` / `wiops`) window accounting and throttling (`io.stat`).
//! - Atomic process attach, detach, and LCA-aware cross-subtree migration.
//! - Deterministic OOM threshold evaluation and canonical victim selection.
//! - `cgroup.stat` snapshots and deterministic FNV-1a state hashing (`hash_state`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, Pid};

/// Maximum number of cgroups in the hierarchy (including root).
pub const MAX_CGROUPS: usize = 32;

/// Maximum number of tracked processes across the entire hierarchy.
pub const MAX_PIDS_PER_SYSTEM: usize = 64;

/// Maximum byte length of a single cgroup node name.
pub const MAX_CGROUP_NAME_LEN: usize = 32;

/// Maximum hierarchy depth below root (`root` has depth `0`).
pub const MAX_DEPTH: usize = 8;

/// Default Linux `cpu.max` period in microseconds (100 ms).
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;

/// Default `io.max` accounting window in microseconds (1 s).
pub const DEFAULT_IO_PERIOD_US: u64 = 1_000_000;

/// Stable generational identifier for a cgroup node inside [`CgroupTree`].
pub type CgroupId = GenId<CgroupNode>;

/// Resource limit representing either Linux `"max"` (unlimited) or a bounded `u64` value.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub enum Limit {
    #[default]
    Max,
    Value(u64),
}

impl Limit {
    /// Returns `true` if `current + delta` is permitted without exceeding this limit.
    #[must_use]
    pub const fn allows_add(self, current: u64, delta: u64) -> bool {
        match self {
            Self::Max => true,
            Self::Value(limit) => match current.checked_add(delta) {
                Some(total) => total <= limit,
                None => false,
            },
        }
    }

    /// Returns `true` if `current` strictly exceeds this limit.
    #[must_use]
    pub const fn is_exceeded_by(self, current: u64) -> bool {
        match self {
            Self::Max => false,
            Self::Value(limit) => current > limit,
        }
    }

    /// Returns `true` if `current` has reached or exceeded this limit.
    #[must_use]
    pub const fn is_at_or_above(self, current: u64) -> bool {
        match self {
            Self::Max => false,
            Self::Value(limit) => current >= limit,
        }
    }

    /// Deterministic integer encoding for hashing (`u64::MAX` sentinel for `Max`).
    #[must_use]
    const fn hash_tag_and_value(self) -> (u32, u64) {
        match self {
            Self::Max => (0, u64::MAX),
            Self::Value(v) => (1, v),
        }
    }
}

/// Outcome of charging CPU execution time against a cgroup's `cpu.max` quota.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum CpuChargeOutcome {
    /// Full requested duration was granted within the current quota window.
    Allowed { remaining_us: Limit },
    /// Quota was exhausted; part or all of the request was throttled until `next_period_us`.
    Throttled {
        granted_us: u64,
        throttled_us: u64,
        next_period_us: u64,
    },
}

/// Outcome of charging an I/O operation against a cgroup's `io.max` limits.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum IoChargeOutcome {
    /// Full I/O request was granted within the current window.
    Allowed,
    /// Request exceeded byte-rate or IOPS budget for the current window.
    Throttled {
        granted_bytes: u64,
        throttled_bytes: u64,
        iops_exceeded: bool,
        next_period_us: u64,
    },
}

/// Deterministic decision returned by [`CgroupTree::check_oom`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum OomDecision {
    /// Usage is within both `memory.high` and `memory.max`.
    Clear,
    /// Usage exceeds `memory.high` (soft reclaim pressure) but is below `memory.max`.
    HighPressure {
        cgroup: CgroupId,
        current: u64,
        high: u64,
    },
    /// Usage has reached or exceeded `memory.max`; `victim` is the deterministic candidate.
    OomTriggered {
        cgroup: CgroupId,
        current: u64,
        max: u64,
        victim: Option<Pid>,
    },
}

/// Per-cgroup `pids` controller state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PidsController {
    pub max: Limit,
    pub current: u64,
    pub max_events: u64,
}

/// Per-cgroup `memory` controller state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct MemoryController {
    pub max: Limit,
    pub high: Limit,
    pub current: u64,
    pub peak: u64,
    pub high_events: u64,
    pub max_events: u64,
    pub oom_events: u64,
    pub oom_kill_events: u64,
}

/// Per-cgroup `cpu.max` quota/period state and `cpu.stat` counters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct CpuController {
    pub quota: Limit,
    pub period_us: u64,
    pub window_start_us: u64,
    pub window_consumed_us: u64,
    pub throttled_in_window: bool,
    pub usage_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

impl Default for CpuController {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuController {
    /// Creates an unlimited `cpu.max` controller using [`DEFAULT_CPU_PERIOD_US`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            quota: Limit::Max,
            period_us: DEFAULT_CPU_PERIOD_US,
            window_start_us: 0,
            window_consumed_us: 0,
            throttled_in_window: false,
            usage_usec: 0,
            nr_periods: 0,
            nr_throttled: 0,
            throttled_usec: 0,
        }
    }

    fn advance_window(&mut self, now_us: u64) {
        if self.period_us == 0 || now_us < self.window_start_us {
            return;
        }
        let elapsed = now_us.saturating_sub(self.window_start_us);
        let periods = elapsed.checked_div(self.period_us).unwrap_or(0);
        if periods > 0 {
            let advance = periods.saturating_mul(self.period_us);
            self.window_start_us = self.window_start_us.saturating_add(advance);
            self.window_consumed_us = 0;
            self.throttled_in_window = false;
            self.nr_periods = self.nr_periods.saturating_add(periods);
        }
    }

    fn charge(&mut self, now_us: u64, delta_us: u64) -> CpuChargeOutcome {
        self.advance_window(now_us);
        match self.quota {
            Limit::Max => {
                self.window_consumed_us = self.window_consumed_us.saturating_add(delta_us);
                self.usage_usec = self.usage_usec.saturating_add(delta_us);
                CpuChargeOutcome::Allowed {
                    remaining_us: Limit::Max,
                }
            }
            Limit::Value(quota) => {
                let remaining = quota.saturating_sub(self.window_consumed_us);
                if delta_us <= remaining {
                    self.window_consumed_us = self.window_consumed_us.saturating_add(delta_us);
                    self.usage_usec = self.usage_usec.saturating_add(delta_us);
                    CpuChargeOutcome::Allowed {
                        remaining_us: Limit::Value(remaining.saturating_sub(delta_us)),
                    }
                } else {
                    let granted = remaining;
                    let throttled = delta_us.saturating_sub(granted);
                    self.window_consumed_us = quota;
                    self.usage_usec = self.usage_usec.saturating_add(granted);
                    self.throttled_usec = self.throttled_usec.saturating_add(throttled);
                    if !self.throttled_in_window {
                        self.throttled_in_window = true;
                        self.nr_throttled = self.nr_throttled.saturating_add(1);
                    }
                    CpuChargeOutcome::Throttled {
                        granted_us: granted,
                        throttled_us: throttled,
                        next_period_us: self.window_start_us.saturating_add(self.period_us),
                    }
                }
            }
        }
    }
}

/// Per-cgroup `io.max` limit configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct IoLimits {
    pub rbps_max: Limit,
    pub wbps_max: Limit,
    pub riops_max: Limit,
    pub wiops_max: Limit,
}

/// Per-cgroup `io.max` throttle state and `io.stat` counters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct IoController {
    pub limits: IoLimits,
    pub period_us: u64,
    pub window_start_us: u64,
    pub window_read_bytes: u64,
    pub window_write_bytes: u64,
    pub window_read_ios: u64,
    pub window_write_ios: u64,
    pub total_read_bytes: u64,
    pub total_write_bytes: u64,
    pub total_read_ios: u64,
    pub total_write_ios: u64,
    pub throttled_read_bytes: u64,
    pub throttled_write_bytes: u64,
    pub throttled_ios: u64,
}

impl Default for IoController {
    fn default() -> Self {
        Self::new()
    }
}

impl IoController {
    /// Creates an unlimited `io.max` controller using [`DEFAULT_IO_PERIOD_US`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            limits: IoLimits {
                rbps_max: Limit::Max,
                wbps_max: Limit::Max,
                riops_max: Limit::Max,
                wiops_max: Limit::Max,
            },
            period_us: DEFAULT_IO_PERIOD_US,
            window_start_us: 0,
            window_read_bytes: 0,
            window_write_bytes: 0,
            window_read_ios: 0,
            window_write_ios: 0,
            total_read_bytes: 0,
            total_write_bytes: 0,
            total_read_ios: 0,
            total_write_ios: 0,
            throttled_read_bytes: 0,
            throttled_write_bytes: 0,
            throttled_ios: 0,
        }
    }

    fn advance_window(&mut self, now_us: u64) {
        if self.period_us == 0 || now_us < self.window_start_us {
            return;
        }
        let elapsed = now_us.saturating_sub(self.window_start_us);
        let periods = elapsed.checked_div(self.period_us).unwrap_or(0);
        if periods > 0 {
            let advance = periods.saturating_mul(self.period_us);
            self.window_start_us = self.window_start_us.saturating_add(advance);
            self.window_read_bytes = 0;
            self.window_write_bytes = 0;
            self.window_read_ios = 0;
            self.window_write_ios = 0;
        }
    }

    fn charge_read(&mut self, now_us: u64, bytes: u64) -> IoChargeOutcome {
        self.advance_window(now_us);
        let iops_ok = self.limits.riops_max.allows_add(self.window_read_ios, 1);
        if !iops_ok {
            self.throttled_ios = self.throttled_ios.saturating_add(1);
            self.throttled_read_bytes = self.throttled_read_bytes.saturating_add(bytes);
            return IoChargeOutcome::Throttled {
                granted_bytes: 0,
                throttled_bytes: bytes,
                iops_exceeded: true,
                next_period_us: self.window_start_us.saturating_add(self.period_us),
            };
        }

        match self.limits.rbps_max {
            Limit::Max => {
                self.window_read_bytes = self.window_read_bytes.saturating_add(bytes);
                self.window_read_ios = self.window_read_ios.saturating_add(1);
                self.total_read_bytes = self.total_read_bytes.saturating_add(bytes);
                self.total_read_ios = self.total_read_ios.saturating_add(1);
                IoChargeOutcome::Allowed
            }
            Limit::Value(max_bps) => {
                let remaining = max_bps.saturating_sub(self.window_read_bytes);
                if bytes <= remaining {
                    self.window_read_bytes = self.window_read_bytes.saturating_add(bytes);
                    self.window_read_ios = self.window_read_ios.saturating_add(1);
                    self.total_read_bytes = self.total_read_bytes.saturating_add(bytes);
                    self.total_read_ios = self.total_read_ios.saturating_add(1);
                    IoChargeOutcome::Allowed
                } else {
                    let granted = remaining;
                    let throttled = bytes.saturating_sub(granted);
                    self.window_read_bytes = max_bps;
                    self.window_read_ios = self.window_read_ios.saturating_add(1);
                    self.total_read_bytes = self.total_read_bytes.saturating_add(granted);
                    self.total_read_ios = self.total_read_ios.saturating_add(1);
                    self.throttled_read_bytes = self.throttled_read_bytes.saturating_add(throttled);
                    IoChargeOutcome::Throttled {
                        granted_bytes: granted,
                        throttled_bytes: throttled,
                        iops_exceeded: false,
                        next_period_us: self.window_start_us.saturating_add(self.period_us),
                    }
                }
            }
        }
    }

    fn charge_write(&mut self, now_us: u64, bytes: u64) -> IoChargeOutcome {
        self.advance_window(now_us);
        let iops_ok = self.limits.wiops_max.allows_add(self.window_write_ios, 1);
        if !iops_ok {
            self.throttled_ios = self.throttled_ios.saturating_add(1);
            self.throttled_write_bytes = self.throttled_write_bytes.saturating_add(bytes);
            return IoChargeOutcome::Throttled {
                granted_bytes: 0,
                throttled_bytes: bytes,
                iops_exceeded: true,
                next_period_us: self.window_start_us.saturating_add(self.period_us),
            };
        }

        match self.limits.wbps_max {
            Limit::Max => {
                self.window_write_bytes = self.window_write_bytes.saturating_add(bytes);
                self.window_write_ios = self.window_write_ios.saturating_add(1);
                self.total_write_bytes = self.total_write_bytes.saturating_add(bytes);
                self.total_write_ios = self.total_write_ios.saturating_add(1);
                IoChargeOutcome::Allowed
            }
            Limit::Value(max_bps) => {
                let remaining = max_bps.saturating_sub(self.window_write_bytes);
                if bytes <= remaining {
                    self.window_write_bytes = self.window_write_bytes.saturating_add(bytes);
                    self.window_write_ios = self.window_write_ios.saturating_add(1);
                    self.total_write_bytes = self.total_write_bytes.saturating_add(bytes);
                    self.total_write_ios = self.total_write_ios.saturating_add(1);
                    IoChargeOutcome::Allowed
                } else {
                    let granted = remaining;
                    let throttled = bytes.saturating_sub(granted);
                    self.window_write_bytes = max_bps;
                    self.window_write_ios = self.window_write_ios.saturating_add(1);
                    self.total_write_bytes = self.total_write_bytes.saturating_add(granted);
                    self.total_write_ios = self.total_write_ios.saturating_add(1);
                    self.throttled_write_bytes =
                        self.throttled_write_bytes.saturating_add(throttled);
                    IoChargeOutcome::Throttled {
                        granted_bytes: granted,
                        throttled_bytes: throttled,
                        iops_exceeded: false,
                        next_period_us: self.window_start_us.saturating_add(self.period_us),
                    }
                }
            }
        }
    }
}

/// Snapshot of a cgroup's `cgroup.stat` and controller counters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct CgroupStat {
    pub nr_descendants: u32,
    pub nr_dying_descendants: u32,
    pub depth: u8,
    pub populated: bool,
    pub pids_current: u64,
    pub pids_max: Limit,
    pub pids_max_events: u64,
    pub memory_current: u64,
    pub memory_high: Limit,
    pub memory_max: Limit,
    pub memory_peak: u64,
    pub memory_high_events: u64,
    pub memory_max_events: u64,
    pub memory_oom_events: u64,
    pub memory_oom_kill_events: u64,
    pub cpu_quota: Limit,
    pub cpu_period_us: u64,
    pub cpu_usage_usec: u64,
    pub cpu_nr_periods: u64,
    pub cpu_nr_throttled: u64,
    pub cpu_throttled_usec: u64,
    pub io_rbytes: u64,
    pub io_wbytes: u64,
    pub io_rios: u64,
    pub io_wios: u64,
    pub io_throttled_rbytes: u64,
    pub io_throttled_wbytes: u64,
    pub io_throttled_ios: u64,
}

/// Internal node stored in the generational [`Arena`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CgroupNode {
    name: [u8; MAX_CGROUP_NAME_LEN],
    name_len: u8,
    parent: Option<CgroupId>,
    depth: u8,
    nr_children: u32,
    nr_descendants: u32,
    local_pids: u64,
    local_memory: u64,
    pids: PidsController,
    memory: MemoryController,
    cpu: CpuController,
    io: IoController,
}

impl CgroupNode {
    fn new(name_bytes: &[u8], parent: Option<CgroupId>, depth: u8) -> Result<Self, Errno> {
        if name_bytes.len() > MAX_CGROUP_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut name = [0u8; MAX_CGROUP_NAME_LEN];
        for (idx, &b) in name_bytes.iter().enumerate() {
            if let Some(slot) = name.get_mut(idx) {
                *slot = b;
            }
        }
        let name_len = u8::try_from(name_bytes.len()).map_err(|_| Errno::Einval)?;
        Ok(Self {
            name,
            name_len,
            parent,
            depth,
            nr_children: 0,
            nr_descendants: 0,
            local_pids: 0,
            local_memory: 0,
            pids: PidsController::default(),
            memory: MemoryController::default(),
            cpu: CpuController::new(),
            io: IoController::new(),
        })
    }

    /// Returns the raw UTF-8/ASCII name slice of this cgroup node.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        let len = usize::from(self.name_len);
        self.name.get(..len).unwrap_or(&[])
    }
}

/// Tracked process membership record kept sorted by [`Pid`] for deterministic iteration.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct ProcEntry {
    pid: Pid,
    cgroup: CgroupId,
    rss_bytes: u64,
}

/// Deterministic, fixed-capacity Linux cgroup v2 hierarchy and resource controller.
#[derive(Debug)]
pub struct CgroupTree {
    nodes: Arena<CgroupNode, MAX_CGROUPS>,
    root: CgroupId,
    procs: [Option<ProcEntry>; MAX_PIDS_PER_SYSTEM],
    proc_count: usize,
}

impl Default for CgroupTree {
    fn default() -> Self {
        Self::new()
    }
}

impl CgroupTree {
    /// Creates a new cgroup v2 tree containing only the root node (`""`).
    #[must_use]
    pub fn new() -> Self {
        let mut nodes: Arena<CgroupNode, MAX_CGROUPS> = Arena::new();
        let root_node = CgroupNode {
            name: [0u8; MAX_CGROUP_NAME_LEN],
            name_len: 0,
            parent: None,
            depth: 0,
            nr_children: 0,
            nr_descendants: 0,
            local_pids: 0,
            local_memory: 0,
            pids: PidsController::default(),
            memory: MemoryController::default(),
            cpu: CpuController::new(),
            io: IoController::new(),
        };
        // A freshly constructed Arena with MAX_CGROUPS >= 1 cannot fail this first insert.
        let root = match nodes.insert(root_node) {
            Ok(id) => id,
            Err(_) => {
                // Unreachable when MAX_CGROUPS >= 1; compile-time guard enforces this.
                const { assert!(MAX_CGROUPS >= 1) };
                #[expect(
                    clippy::empty_loop,
                    reason = "unreachable because MAX_CGROUPS >= 1 on a fresh Arena"
                )]
                loop {}
            }
        };
        Self {
            nodes,
            root,
            procs: [None; MAX_PIDS_PER_SYSTEM],
            proc_count: 0,
        }
    }

    /// Returns the root [`CgroupId`].
    #[must_use]
    pub const fn root(&self) -> CgroupId {
        self.root
    }

    /// Returns the total number of live processes currently attached in the tree.
    #[must_use]
    pub const fn proc_count(&self) -> usize {
        self.proc_count
    }

    /// Creates a child cgroup under `parent` with the given non-empty name (no `'/'`).
    pub fn create_cgroup(&mut self, parent: CgroupId, name: &[u8]) -> Result<CgroupId, Errno> {
        if name.is_empty() || name.len() > MAX_CGROUP_NAME_LEN || name.contains(&b'/') {
            return Err(Errno::Einval);
        }

        let parent_depth = match self.nodes.get(parent) {
            Some(p) => p.depth,
            None => return Err(Errno::Enoent),
        };
        let child_depth = parent_depth.checked_add(1).ok_or(Errno::Erange)?;
        if usize::from(child_depth) > MAX_DEPTH {
            return Err(Errno::Erange);
        }

        // Reject duplicate sibling names under the same parent.
        for (_, node) in self.nodes.iter() {
            if node.parent == Some(parent) && node.name() == name {
                return Err(Errno::Eexist);
            }
        }

        let child = CgroupNode::new(name, Some(parent), child_depth)?;
        let id = self.nodes.insert(child).map_err(|_| Errno::Enospc)?;

        // Update parent child count and ancestor descendant counts.
        if let Some(p) = self.nodes.get_mut(parent) {
            p.nr_children = p.nr_children.saturating_add(1);
        }
        let mut cur = Some(parent);
        let mut steps = 0usize;
        while let Some(cid) = cur {
            if steps > MAX_DEPTH {
                break;
            }
            steps = steps.saturating_add(1);
            if let Some(node) = self.nodes.get_mut(cid) {
                node.nr_descendants = node.nr_descendants.saturating_add(1);
                cur = node.parent;
            } else {
                break;
            }
        }
        Ok(id)
    }

    /// Removes an empty non-root cgroup. Returns `Errno::Ebusy` if it is root,
    /// has children, or has attached processes.
    pub fn remove_cgroup(&mut self, id: CgroupId) -> Result<(), Errno> {
        if id == self.root {
            return Err(Errno::Ebusy);
        }
        let (parent, nr_children, local_pids, pids_current) = match self.nodes.get(id) {
            Some(n) => (n.parent, n.nr_children, n.local_pids, n.pids.current),
            None => return Err(Errno::Enoent),
        };
        if nr_children > 0 || local_pids > 0 || pids_current > 0 {
            return Err(Errno::Ebusy);
        }

        let _removed = self.nodes.remove(id);
        if let Some(pid) = parent {
            if let Some(p) = self.nodes.get_mut(pid) {
                p.nr_children = p.nr_children.saturating_sub(1);
            }
            let mut cur = Some(pid);
            let mut steps = 0usize;
            while let Some(cid) = cur {
                if steps > MAX_DEPTH {
                    break;
                }
                steps = steps.saturating_add(1);
                if let Some(node) = self.nodes.get_mut(cid) {
                    node.nr_descendants = node.nr_descendants.saturating_sub(1);
                    cur = node.parent;
                } else {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Sets `pids.max` on `id`.
    pub fn set_pids_max(&mut self, id: CgroupId, max: Limit) -> Result<(), Errno> {
        let node = self.nodes.get_mut(id).ok_or(Errno::Enoent)?;
        node.pids.max = max;
        Ok(())
    }

    /// Sets `memory.max` and `memory.high` on `id`.
    pub fn set_memory_limits(
        &mut self,
        id: CgroupId,
        high: Limit,
        max: Limit,
    ) -> Result<(), Errno> {
        let node = self.nodes.get_mut(id).ok_or(Errno::Enoent)?;
        node.memory.high = high;
        node.memory.max = max;
        Ok(())
    }

    /// Sets `cpu.max` (`quota` per `period_us`) on `id`. Rejects `period_us == 0`.
    pub fn set_cpu_max(&mut self, id: CgroupId, quota: Limit, period_us: u64) -> Result<(), Errno> {
        if period_us == 0 {
            return Err(Errno::Einval);
        }
        let node = self.nodes.get_mut(id).ok_or(Errno::Enoent)?;
        node.cpu.quota = quota;
        node.cpu.period_us = period_us;
        Ok(())
    }

    /// Sets `io.max` limits on `id`. Rejects `period_us == 0`.
    pub fn set_io_max(
        &mut self,
        id: CgroupId,
        limits: IoLimits,
        period_us: u64,
    ) -> Result<(), Errno> {
        if period_us == 0 {
            return Err(Errno::Einval);
        }
        let node = self.nodes.get_mut(id).ok_or(Errno::Enoent)?;
        node.io.limits = limits;
        node.io.period_us = period_us;
        Ok(())
    }

    /// Returns the cgroup a process is currently attached to.
    #[must_use]
    pub fn proc_cgroup(&self, pid: Pid) -> Option<CgroupId> {
        self.find_proc_index(pid)
            .and_then(|idx| self.procs.get(idx).and_then(|e| *e))
            .map(|e| e.cgroup)
    }

    /// Returns the memory RSS currently accounted to `pid`.
    #[must_use]
    pub fn proc_memory(&self, pid: Pid) -> Option<u64> {
        self.find_proc_index(pid)
            .and_then(|idx| self.procs.get(idx).and_then(|e| *e))
            .map(|e| e.rss_bytes)
    }

    /// Attaches a new process `pid` with initial `rss_bytes` memory to `target`.
    ///
    /// Atomically verifies `pids.max` and `memory.max` along the entire path from
    /// `target` up to root before mutating any state.
    pub fn attach_proc(&mut self, target: CgroupId, pid: Pid, rss_bytes: u64) -> Result<(), Errno> {
        if self.nodes.get(target).is_none() {
            return Err(Errno::Enoent);
        }
        if self.find_proc_index(pid).is_some() {
            return Err(Errno::Eexist);
        }
        if self.proc_count >= MAX_PIDS_PER_SYSTEM {
            return Err(Errno::Enospc);
        }

        // Phase 1: check pids.max and memory.max along the ancestor chain.
        let (chain, len) = self.ancestor_chain(target, None)?;
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get(*cid)
                && !node.pids.max.allows_add(node.pids.current, 1)
            {
                if let Some(mut_node) = self.nodes.get_mut(*cid) {
                    mut_node.pids.max_events = mut_node.pids.max_events.saturating_add(1);
                }
                return Err(Errno::Eagain);
            }
        }
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get(*cid)
                && !node.memory.max.allows_add(node.memory.current, rss_bytes)
            {
                if let Some(mut_node) = self.nodes.get_mut(*cid) {
                    mut_node.memory.max_events = mut_node.memory.max_events.saturating_add(1);
                }
                return Err(Errno::Enomem);
            }
        }

        // Phase 2: commit accounting updates atomically.
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                node.pids.current = node.pids.current.saturating_add(1);
                node.memory.current = node.memory.current.saturating_add(rss_bytes);
                if node.memory.current > node.memory.peak {
                    node.memory.peak = node.memory.current;
                }
                if node.memory.high.is_exceeded_by(node.memory.current) {
                    node.memory.high_events = node.memory.high_events.saturating_add(1);
                }
            }
        }
        if let Some(node) = self.nodes.get_mut(target) {
            node.local_pids = node.local_pids.saturating_add(1);
            node.local_memory = node.local_memory.saturating_add(rss_bytes);
        }

        self.insert_proc_sorted(ProcEntry {
            pid,
            cgroup: target,
            rss_bytes,
        })?;
        Ok(())
    }

    /// Detaches `pid` from its cgroup and releases its PID and memory accounting up to root.
    pub fn detach_proc(&mut self, pid: Pid) -> Result<(), Errno> {
        let idx = self.find_proc_index(pid).ok_or(Errno::Enoent)?;
        let entry = match self.procs.get(idx).and_then(|e| *e) {
            Some(e) => e,
            None => return Err(Errno::Enoent),
        };

        let (chain, len) = self.ancestor_chain(entry.cgroup, None)?;
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                node.pids.current = node.pids.current.saturating_sub(1);
                node.memory.current = node.memory.current.saturating_sub(entry.rss_bytes);
            }
        }
        if let Some(node) = self.nodes.get_mut(entry.cgroup) {
            node.local_pids = node.local_pids.saturating_sub(1);
            node.local_memory = node.local_memory.saturating_sub(entry.rss_bytes);
        }

        self.remove_proc_at(idx);
        Ok(())
    }

    /// Migrates `pid` from its current cgroup to `dst` atomically.
    ///
    /// Uses lowest common ancestor (LCA) accounting: limits on ancestors at or above the
    /// LCA are not re-charged because the process already counts toward those totals.
    pub fn migrate_proc(&mut self, pid: Pid, dst: CgroupId) -> Result<(), Errno> {
        if self.nodes.get(dst).is_none() {
            return Err(Errno::Enoent);
        }
        let idx = self.find_proc_index(pid).ok_or(Errno::Enoent)?;
        let entry = match self.procs.get(idx).and_then(|e| *e) {
            Some(e) => e,
            None => return Err(Errno::Enoent),
        };
        let src = entry.cgroup;
        if src == dst {
            return Ok(());
        }

        let lca = self.lowest_common_ancestor(src, dst)?;
        let (dst_chain, dst_len) = self.ancestor_chain(dst, Some(lca))?;
        let (src_chain, src_len) = self.ancestor_chain(src, Some(lca))?;

        // Phase 1: check destination-only ancestors (strictly below LCA).
        for cid in dst_chain.iter().take(dst_len).flatten() {
            if let Some(node) = self.nodes.get(*cid)
                && !node.pids.max.allows_add(node.pids.current, 1)
            {
                if let Some(mut_node) = self.nodes.get_mut(*cid) {
                    mut_node.pids.max_events = mut_node.pids.max_events.saturating_add(1);
                }
                return Err(Errno::Eagain);
            }
        }
        for cid in dst_chain.iter().take(dst_len).flatten() {
            if let Some(node) = self.nodes.get(*cid)
                && !node
                    .memory
                    .max
                    .allows_add(node.memory.current, entry.rss_bytes)
            {
                if let Some(mut_node) = self.nodes.get_mut(*cid) {
                    mut_node.memory.max_events = mut_node.memory.max_events.saturating_add(1);
                }
                return Err(Errno::Enomem);
            }
        }

        // Phase 2: commit atomic move.
        for cid in src_chain.iter().take(src_len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                node.pids.current = node.pids.current.saturating_sub(1);
                node.memory.current = node.memory.current.saturating_sub(entry.rss_bytes);
            }
        }
        for cid in dst_chain.iter().take(dst_len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                node.pids.current = node.pids.current.saturating_add(1);
                node.memory.current = node.memory.current.saturating_add(entry.rss_bytes);
                if node.memory.current > node.memory.peak {
                    node.memory.peak = node.memory.current;
                }
                if node.memory.high.is_exceeded_by(node.memory.current) {
                    node.memory.high_events = node.memory.high_events.saturating_add(1);
                }
            }
        }
        if let Some(node) = self.nodes.get_mut(src) {
            node.local_pids = node.local_pids.saturating_sub(1);
            node.local_memory = node.local_memory.saturating_sub(entry.rss_bytes);
        }
        if let Some(node) = self.nodes.get_mut(dst) {
            node.local_pids = node.local_pids.saturating_add(1);
            node.local_memory = node.local_memory.saturating_add(entry.rss_bytes);
        }
        if let Some(Some(slot)) = self.procs.get_mut(idx) {
            slot.cgroup = dst;
        }
        Ok(())
    }

    /// Charges `bytes` of memory to `pid`, enforcing `memory.max` atomically up to root.
    pub fn charge_memory(&mut self, pid: Pid, bytes: u64) -> Result<(), Errno> {
        let idx = self.find_proc_index(pid).ok_or(Errno::Enoent)?;
        let cgroup = match self.procs.get(idx).and_then(|e| *e) {
            Some(e) => e.cgroup,
            None => return Err(Errno::Enoent),
        };

        let (chain, len) = self.ancestor_chain(cgroup, None)?;
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get(*cid)
                && !node.memory.max.allows_add(node.memory.current, bytes)
            {
                if let Some(mut_node) = self.nodes.get_mut(*cid) {
                    mut_node.memory.max_events = mut_node.memory.max_events.saturating_add(1);
                }
                return Err(Errno::Enomem);
            }
        }

        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                node.memory.current = node.memory.current.saturating_add(bytes);
                if node.memory.current > node.memory.peak {
                    node.memory.peak = node.memory.current;
                }
                if node.memory.high.is_exceeded_by(node.memory.current) {
                    node.memory.high_events = node.memory.high_events.saturating_add(1);
                }
            }
        }
        if let Some(node) = self.nodes.get_mut(cgroup) {
            node.local_memory = node.local_memory.saturating_add(bytes);
        }
        if let Some(Some(slot)) = self.procs.get_mut(idx) {
            slot.rss_bytes = slot.rss_bytes.saturating_add(bytes);
        }
        Ok(())
    }

    /// Uncharges up to `bytes` of memory from `pid` (clamped to the process's current RSS).
    pub fn uncharge_memory(&mut self, pid: Pid, bytes: u64) -> Result<(), Errno> {
        let idx = self.find_proc_index(pid).ok_or(Errno::Enoent)?;
        let (cgroup, actual) = match self.procs.get(idx).and_then(|e| *e) {
            Some(e) => (e.cgroup, bytes.min(e.rss_bytes)),
            None => return Err(Errno::Enoent),
        };

        let (chain, len) = self.ancestor_chain(cgroup, None)?;
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                node.memory.current = node.memory.current.saturating_sub(actual);
            }
        }
        if let Some(node) = self.nodes.get_mut(cgroup) {
            node.local_memory = node.local_memory.saturating_sub(actual);
        }
        if let Some(Some(slot)) = self.procs.get_mut(idx) {
            slot.rss_bytes = slot.rss_bytes.saturating_sub(actual);
        }
        Ok(())
    }

    /// Charges `delta_us` CPU time to `pid`'s cgroup and propagates usage/throttling stats
    /// up the ancestor chain. If any ancestor throttles, returns the tightest throttle outcome.
    pub fn charge_cpu(
        &mut self,
        pid: Pid,
        now_us: u64,
        delta_us: u64,
    ) -> Result<CpuChargeOutcome, Errno> {
        let idx = self.find_proc_index(pid).ok_or(Errno::Enoent)?;
        let cgroup = match self.procs.get(idx).and_then(|e| *e) {
            Some(e) => e.cgroup,
            None => return Err(Errno::Enoent),
        };

        let (chain, len) = self.ancestor_chain(cgroup, None)?;
        let mut outcome = CpuChargeOutcome::Allowed {
            remaining_us: Limit::Max,
        };
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                let res = node.cpu.charge(now_us, delta_us);
                match (outcome, res) {
                    (CpuChargeOutcome::Allowed { .. }, CpuChargeOutcome::Throttled { .. }) => {
                        outcome = res;
                    }
                    (
                        CpuChargeOutcome::Allowed {
                            remaining_us: Limit::Max,
                        },
                        CpuChargeOutcome::Allowed { remaining_us },
                    ) => {
                        outcome = CpuChargeOutcome::Allowed { remaining_us };
                    }
                    (
                        CpuChargeOutcome::Allowed {
                            remaining_us: Limit::Value(cur_rem),
                        },
                        CpuChargeOutcome::Allowed {
                            remaining_us: Limit::Value(new_rem),
                        },
                    ) => {
                        outcome = CpuChargeOutcome::Allowed {
                            remaining_us: Limit::Value(cur_rem.min(new_rem)),
                        };
                    }
                    (
                        CpuChargeOutcome::Throttled {
                            granted_us: g1,
                            throttled_us: t1,
                            next_period_us: n1,
                        },
                        CpuChargeOutcome::Throttled {
                            granted_us: g2,
                            throttled_us: t2,
                            next_period_us: n2,
                        },
                    ) => {
                        outcome = CpuChargeOutcome::Throttled {
                            granted_us: g1.min(g2),
                            throttled_us: t1.max(t2),
                            next_period_us: n1.max(n2),
                        };
                    }
                    _ => {}
                }
            }
        }
        Ok(outcome)
    }

    /// Charges a read I/O operation against `pid`'s cgroup chain.
    pub fn charge_io_read(
        &mut self,
        pid: Pid,
        now_us: u64,
        bytes: u64,
    ) -> Result<IoChargeOutcome, Errno> {
        let idx = self.find_proc_index(pid).ok_or(Errno::Enoent)?;
        let cgroup = match self.procs.get(idx).and_then(|e| *e) {
            Some(e) => e.cgroup,
            None => return Err(Errno::Enoent),
        };
        let (chain, len) = self.ancestor_chain(cgroup, None)?;
        let mut outcome = IoChargeOutcome::Allowed;
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                let res = node.io.charge_read(now_us, bytes);
                if matches!(res, IoChargeOutcome::Throttled { .. }) {
                    outcome = res;
                }
            }
        }
        Ok(outcome)
    }

    /// Charges a write I/O operation against `pid`'s cgroup chain.
    pub fn charge_io_write(
        &mut self,
        pid: Pid,
        now_us: u64,
        bytes: u64,
    ) -> Result<IoChargeOutcome, Errno> {
        let idx = self.find_proc_index(pid).ok_or(Errno::Enoent)?;
        let cgroup = match self.procs.get(idx).and_then(|e| *e) {
            Some(e) => e.cgroup,
            None => return Err(Errno::Enoent),
        };
        let (chain, len) = self.ancestor_chain(cgroup, None)?;
        let mut outcome = IoChargeOutcome::Allowed;
        for cid in chain.iter().take(len).flatten() {
            if let Some(node) = self.nodes.get_mut(*cid) {
                let res = node.io.charge_write(now_us, bytes);
                if matches!(res, IoChargeOutcome::Throttled { .. }) {
                    outcome = res;
                }
            }
        }
        Ok(outcome)
    }

    /// Evaluates deterministic OOM pressure for `id`.
    ///
    /// If `memory.current >= memory.max`, records an `oom` event and selects the victim
    /// process in `id`'s subtree with the largest `rss_bytes` (ties broken by lowest `Pid`).
    /// If below `memory.max` but strictly above `memory.high`, returns `HighPressure`.
    pub fn check_oom(&mut self, id: CgroupId) -> Result<OomDecision, Errno> {
        let (current, high, max) = match self.nodes.get(id) {
            Some(n) => (n.memory.current, n.memory.high, n.memory.max),
            None => return Err(Errno::Enoent),
        };

        if let Limit::Value(max_val) = max
            && max.is_at_or_above(current)
        {
            let victim = self.select_oom_victim(id);
            if let Some(node) = self.nodes.get_mut(id) {
                node.memory.oom_events = node.memory.oom_events.saturating_add(1);
                if victim.is_some() {
                    node.memory.oom_kill_events = node.memory.oom_kill_events.saturating_add(1);
                }
            }
            return Ok(OomDecision::OomTriggered {
                cgroup: id,
                current,
                max: max_val,
                victim,
            });
        }

        if let Limit::Value(high_val) = high
            && high.is_exceeded_by(current)
        {
            return Ok(OomDecision::HighPressure {
                cgroup: id,
                current,
                high: high_val,
            });
        }

        Ok(OomDecision::Clear)
    }

    /// Returns a `cgroup.stat` snapshot for `id`.
    pub fn cgroup_stat(&self, id: CgroupId) -> Result<CgroupStat, Errno> {
        let node = self.nodes.get(id).ok_or(Errno::Enoent)?;
        Ok(CgroupStat {
            nr_descendants: node.nr_descendants,
            nr_dying_descendants: 0,
            depth: node.depth,
            populated: node.pids.current > 0,
            pids_current: node.pids.current,
            pids_max: node.pids.max,
            pids_max_events: node.pids.max_events,
            memory_current: node.memory.current,
            memory_high: node.memory.high,
            memory_max: node.memory.max,
            memory_peak: node.memory.peak,
            memory_high_events: node.memory.high_events,
            memory_max_events: node.memory.max_events,
            memory_oom_events: node.memory.oom_events,
            memory_oom_kill_events: node.memory.oom_kill_events,
            cpu_quota: node.cpu.quota,
            cpu_period_us: node.cpu.period_us,
            cpu_usage_usec: node.cpu.usage_usec,
            cpu_nr_periods: node.cpu.nr_periods,
            cpu_nr_throttled: node.cpu.nr_throttled,
            cpu_throttled_usec: node.cpu.throttled_usec,
            io_rbytes: node.io.total_read_bytes,
            io_wbytes: node.io.total_write_bytes,
            io_rios: node.io.total_read_ios,
            io_wios: node.io.total_write_ios,
            io_throttled_rbytes: node.io.throttled_read_bytes,
            io_throttled_wbytes: node.io.throttled_write_bytes,
            io_throttled_ios: node.io.throttled_ios,
        })
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the entire cgroup hierarchy and
    /// process accounting state for deterministic simulation testing (DST).
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.root.index());
        h.write_u32(self.root.generation());

        for (id, node) in self.nodes.iter() {
            h.write_u32(id.index());
            h.write_u32(id.generation());
            h.write_u32(u32::from(node.name_len));
            h.write_bytes(node.name());
            match node.parent {
                Some(p) => {
                    h.write_u32(1);
                    h.write_u32(p.index());
                    h.write_u32(p.generation());
                }
                None => h.write_u32(0),
            }
            h.write_u32(u32::from(node.depth));
            h.write_u32(node.nr_children);
            h.write_u32(node.nr_descendants);
            h.write_u64(node.local_pids);
            h.write_u64(node.local_memory);

            Self::hash_limit(&mut h, node.pids.max);
            h.write_u64(node.pids.current);
            h.write_u64(node.pids.max_events);

            Self::hash_limit(&mut h, node.memory.max);
            Self::hash_limit(&mut h, node.memory.high);
            h.write_u64(node.memory.current);
            h.write_u64(node.memory.peak);
            h.write_u64(node.memory.high_events);
            h.write_u64(node.memory.max_events);
            h.write_u64(node.memory.oom_events);
            h.write_u64(node.memory.oom_kill_events);

            Self::hash_limit(&mut h, node.cpu.quota);
            h.write_u64(node.cpu.period_us);
            h.write_u64(node.cpu.window_start_us);
            h.write_u64(node.cpu.window_consumed_us);
            h.write_u32(u32::from(node.cpu.throttled_in_window));
            h.write_u64(node.cpu.usage_usec);
            h.write_u64(node.cpu.nr_periods);
            h.write_u64(node.cpu.nr_throttled);
            h.write_u64(node.cpu.throttled_usec);

            Self::hash_limit(&mut h, node.io.limits.rbps_max);
            Self::hash_limit(&mut h, node.io.limits.wbps_max);
            Self::hash_limit(&mut h, node.io.limits.riops_max);
            Self::hash_limit(&mut h, node.io.limits.wiops_max);
            h.write_u64(node.io.period_us);
            h.write_u64(node.io.window_start_us);
            h.write_u64(node.io.total_read_bytes);
            h.write_u64(node.io.total_write_bytes);
            h.write_u64(node.io.total_read_ios);
            h.write_u64(node.io.total_write_ios);
            h.write_u64(node.io.throttled_read_bytes);
            h.write_u64(node.io.throttled_write_bytes);
            h.write_u64(node.io.throttled_ios);
        }

        h.write_u64(u64::try_from(self.proc_count).unwrap_or(0));
        for entry in self.procs.iter().take(self.proc_count).flatten() {
            h.write_u32(entry.pid.0);
            h.write_u32(entry.cgroup.index());
            h.write_u32(entry.cgroup.generation());
            h.write_u64(entry.rss_bytes);
        }
        h.finish()
    }

    fn hash_limit(h: &mut DeterministicHasher, limit: Limit) {
        let (tag, val) = limit.hash_tag_and_value();
        h.write_u32(tag);
        h.write_u64(val);
    }

    fn is_descendant_or_self(&self, candidate: CgroupId, ancestor: CgroupId) -> bool {
        let mut cur = Some(candidate);
        let mut steps = 0usize;
        while let Some(cid) = cur {
            if cid == ancestor {
                return true;
            }
            if steps > MAX_DEPTH {
                return false;
            }
            steps = steps.saturating_add(1);
            cur = self.nodes.get(cid).and_then(|n| n.parent);
        }
        false
    }

    fn select_oom_victim(&self, scope: CgroupId) -> Option<Pid> {
        let mut best: Option<(Pid, u64)> = None;
        for entry in self.procs.iter().take(self.proc_count).flatten() {
            if !self.is_descendant_or_self(entry.cgroup, scope) {
                continue;
            }
            match best {
                None => best = Some((entry.pid, entry.rss_bytes)),
                Some((best_pid, best_rss)) => {
                    if entry.rss_bytes > best_rss
                        || (entry.rss_bytes == best_rss && entry.pid < best_pid)
                    {
                        best = Some((entry.pid, entry.rss_bytes));
                    }
                }
            }
        }
        best.map(|(pid, _)| pid)
    }

    fn ancestor_chain(
        &self,
        start: CgroupId,
        stop_before: Option<CgroupId>,
    ) -> Result<([Option<CgroupId>; MAX_DEPTH + 1], usize), Errno> {
        let mut chain = [None; MAX_DEPTH + 1];
        let mut len = 0usize;
        let mut cur = Some(start);
        while let Some(cid) = cur {
            if Some(cid) == stop_before {
                break;
            }
            let node = self.nodes.get(cid).ok_or(Errno::Enoent)?;
            let slot = chain.get_mut(len).ok_or(Errno::Erange)?;
            *slot = Some(cid);
            len = len.saturating_add(1);
            cur = node.parent;
        }
        Ok((chain, len))
    }

    fn lowest_common_ancestor(&self, mut a: CgroupId, mut b: CgroupId) -> Result<CgroupId, Errno> {
        let mut depth_a = self.nodes.get(a).ok_or(Errno::Enoent)?.depth;
        let mut depth_b = self.nodes.get(b).ok_or(Errno::Enoent)?.depth;

        let mut steps = 0usize;
        while depth_a > depth_b {
            if steps > MAX_DEPTH {
                return Err(Errno::Erange);
            }
            steps = steps.saturating_add(1);
            a = self
                .nodes
                .get(a)
                .and_then(|n| n.parent)
                .ok_or(Errno::Enoent)?;
            depth_a = depth_a.saturating_sub(1);
        }
        steps = 0;
        while depth_b > depth_a {
            if steps > MAX_DEPTH {
                return Err(Errno::Erange);
            }
            steps = steps.saturating_add(1);
            b = self
                .nodes
                .get(b)
                .and_then(|n| n.parent)
                .ok_or(Errno::Enoent)?;
            depth_b = depth_b.saturating_sub(1);
        }
        steps = 0;
        while a != b {
            if steps > MAX_DEPTH {
                return Err(Errno::Erange);
            }
            steps = steps.saturating_add(1);
            a = self
                .nodes
                .get(a)
                .and_then(|n| n.parent)
                .ok_or(Errno::Enoent)?;
            b = self
                .nodes
                .get(b)
                .and_then(|n| n.parent)
                .ok_or(Errno::Enoent)?;
        }
        Ok(a)
    }

    fn find_proc_index(&self, pid: Pid) -> Option<usize> {
        self.procs
            .iter()
            .take(self.proc_count)
            .position(|entry| entry.is_some_and(|e| e.pid == pid))
    }

    fn insert_proc_sorted(&mut self, entry: ProcEntry) -> Result<(), Errno> {
        if self.proc_count >= MAX_PIDS_PER_SYSTEM {
            return Err(Errno::Enospc);
        }
        let mut pos = self.proc_count;
        for (idx, existing) in self.procs.iter().take(self.proc_count).enumerate() {
            if let Some(e) = existing
                && entry.pid < e.pid
            {
                pos = idx;
                break;
            }
        }
        let mut shift = self.proc_count;
        while shift > pos {
            let prev = shift.saturating_sub(1);
            let val = self.procs.get(prev).copied().flatten();
            if let Some(dst) = self.procs.get_mut(shift) {
                *dst = val;
            }
            shift = prev;
        }
        if let Some(dst) = self.procs.get_mut(pos) {
            *dst = Some(entry);
        }
        self.proc_count = self.proc_count.saturating_add(1);
        Ok(())
    }

    fn remove_proc_at(&mut self, idx: usize) {
        if idx >= self.proc_count {
            return;
        }
        let last = self.proc_count.saturating_sub(1);
        let mut i = idx;
        while i < last {
            let next_val = self.procs.get(i.saturating_add(1)).copied().flatten();
            if let Some(dst) = self.procs.get_mut(i) {
                *dst = next_val;
            }
            i = i.saturating_add(1);
        }
        if let Some(dst) = self.procs.get_mut(last) {
            *dst = None;
        }
        self.proc_count = last;
    }
}
