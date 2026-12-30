// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity CPU affinity and NUMA topology subsystem
//! for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`CpuSet`]: fixed-width 256-CPU bitmask with `set`, `clear`, `test`,
//!   `count`, `and`, `or`, `is_subset`, and `first_set` operations.
//! - [`NodeId`]: canonical NUMA node identifier.
//! - [`Topology`]: `possible`/`present`/`online` CPU masks, per-CPU NUMA node
//!   assignments, `sched_setaffinity`/`sched_getaffinity`, `getcpu`, and CPU
//!   hotplug offline/online transitions.
//! - Deterministic `hash_state` and `verify_invariants` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Pid};

/// Maximum number of logical CPUs representable in a [`CpuSet`].
pub const MAX_CPUS: usize = 256;
/// Number of 64-bit words backing a [`CpuSet`].
pub const CPUSET_WORDS: usize = 4;
/// Maximum number of NUMA nodes supported by [`Topology`].
pub const MAX_NUMA_NODES: usize = 16;
/// Default maximum number of tasks tracked inside [`Topology`].
pub const MAX_TASKS: usize = 64;

const BITS_PER_WORD: usize = 64;

/// Canonical NUMA node identifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NodeId(pub u16);

/// Fixed-width bitmask representing up to 256 logical CPUs.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct CpuSet {
    words: [u64; CPUSET_WORDS],
}

impl CpuSet {
    /// Empty CPU mask (no CPUs selected).
    pub const EMPTY: Self = Self {
        words: [0u64; CPUSET_WORDS],
    };

    /// Full CPU mask (all 256 CPUs selected).
    pub const ALL: Self = Self {
        words: [u64::MAX; CPUSET_WORDS],
    };

    /// Creates an empty [`CpuSet`].
    #[must_use]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// Returns `true` if no CPU bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.words[0] == 0 && self.words[1] == 0 && self.words[2] == 0 && self.words[3] == 0
    }

    /// Sets the bit for `cpu`, returning [`Errno::Einval`] if `cpu >= MAX_CPUS`.
    pub fn set(&mut self, cpu: usize) -> Result<(), Errno> {
        let (word_idx, bit) = Self::word_and_bit(cpu)?;
        let word = self.words.get_mut(word_idx).ok_or(Errno::Einval)?;
        *word |= 1u64.wrapping_shl(bit);
        Ok(())
    }

    /// Clears the bit for `cpu`, returning [`Errno::Einval`] if `cpu >= MAX_CPUS`.
    pub fn clear(&mut self, cpu: usize) -> Result<(), Errno> {
        let (word_idx, bit) = Self::word_and_bit(cpu)?;
        let word = self.words.get_mut(word_idx).ok_or(Errno::Einval)?;
        *word &= !1u64.wrapping_shl(bit);
        Ok(())
    }

    /// Tests whether `cpu` is set. Returns `false` if `cpu >= MAX_CPUS`.
    #[must_use]
    pub fn test(self, cpu: usize) -> bool {
        let Ok((word_idx, bit)) = Self::word_and_bit(cpu) else {
            return false;
        };
        self.words
            .get(word_idx)
            .is_some_and(|w| (w & 1u64.wrapping_shl(bit)) != 0)
    }

    /// Returns the number of set CPU bits.
    #[must_use]
    pub fn count(self) -> usize {
        let mut total = 0usize;
        for &w in self.words.iter() {
            total = total.saturating_add(w.count_ones() as usize);
        }
        total
    }

    /// Bitwise intersection (`self & other`).
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self {
            words: [
                self.words[0] & other.words[0],
                self.words[1] & other.words[1],
                self.words[2] & other.words[2],
                self.words[3] & other.words[3],
            ],
        }
    }

    /// Bitwise union (`self | other`).
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        Self {
            words: [
                self.words[0] | other.words[0],
                self.words[1] | other.words[1],
                self.words[2] | other.words[2],
                self.words[3] | other.words[3],
            ],
        }
    }

    /// Returns `true` if every CPU set in `self` is also set in `other`.
    #[must_use]
    pub const fn is_subset(self, other: Self) -> bool {
        (self.words[0] & !other.words[0]) == 0
            && (self.words[1] & !other.words[1]) == 0
            && (self.words[2] & !other.words[2]) == 0
            && (self.words[3] & !other.words[3]) == 0
    }

    /// Returns the lowest-numbered CPU index set in the mask, or `None` if empty.
    #[must_use]
    pub fn first_set(self) -> Option<usize> {
        for (word_idx, &w) in self.words.iter().enumerate() {
            if w != 0 {
                let tz = w.trailing_zeros() as usize;
                let base = word_idx.checked_mul(BITS_PER_WORD)?;
                return base.checked_add(tz);
            }
        }
        None
    }

    fn word_and_bit(cpu: usize) -> Result<(usize, u32), Errno> {
        if cpu >= MAX_CPUS {
            return Err(Errno::Einval);
        }
        let word_idx = cpu.checked_div(BITS_PER_WORD).ok_or(Errno::Einval)?;
        let bit_usize = cpu.checked_rem(BITS_PER_WORD).ok_or(Errno::Einval)?;
        let bit = u32::try_from(bit_usize).map_err(|_| Errno::Einval)?;
        Ok((word_idx, bit))
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        for &w in self.words.iter() {
            hasher.write_u64(w);
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct TaskAffinity {
    pid: Pid,
    mask: CpuSet,
    current_cpu: usize,
}

/// Deterministic CPU affinity, NUMA node assignment, and hotplug state table.
#[derive(Debug)]
pub struct Topology<const MAX_T: usize = MAX_TASKS> {
    possible: CpuSet,
    present: CpuSet,
    online: CpuSet,
    cpu_node: [Option<NodeId>; MAX_CPUS],
    tasks: [Option<TaskAffinity>; MAX_T],
}

impl<const MAX_T: usize> Topology<MAX_T> {
    /// Constructs a validated topology enforcing `online ⊆ present ⊆ possible`
    /// and a non-empty `online` mask.
    pub const fn try_new(possible: CpuSet, present: CpuSet, online: CpuSet) -> Result<Self, Errno> {
        if online.is_empty() || !online.is_subset(present) || !present.is_subset(possible) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            possible,
            present,
            online,
            cpu_node: [None; MAX_CPUS],
            tasks: [None; MAX_T],
        })
    }

    /// Returns the mask of architecturally possible CPUs.
    #[must_use]
    pub const fn possible(&self) -> CpuSet {
        self.possible
    }

    /// Returns the mask of physically present CPUs.
    #[must_use]
    pub const fn present(&self) -> CpuSet {
        self.present
    }

    /// Returns the mask of currently online CPUs.
    #[must_use]
    pub const fn online(&self) -> CpuSet {
        self.online
    }

    /// Assigns a NUMA node to `cpu`. Requires `cpu` to be in `possible` and
    /// `node < MAX_NUMA_NODES`.
    pub fn set_cpu_node(&mut self, cpu: usize, node: NodeId) -> Result<(), Errno> {
        if !self.possible.test(cpu) || usize::from(node.0) >= MAX_NUMA_NODES {
            return Err(Errno::Einval);
        }
        let slot = self.cpu_node.get_mut(cpu).ok_or(Errno::Einval)?;
        *slot = Some(node);
        Ok(())
    }

    /// Returns the NUMA node assigned to `cpu`, if any.
    #[must_use]
    pub fn node_of_cpu(&self, cpu: usize) -> Option<NodeId> {
        self.cpu_node.get(cpu).copied().flatten()
    }

    /// Returns the mask of online CPUs belonging to `node`.
    #[must_use]
    pub fn cpus_in_node(&self, node: NodeId) -> CpuSet {
        let mut mask = CpuSet::EMPTY;
        for (cpu, entry) in self.cpu_node.iter().enumerate() {
            if *entry == Some(node) && self.online.test(cpu) {
                let _ = mask.set(cpu);
            }
        }
        mask
    }

    /// Registers a task with an initial affinity mask intersected with `online`.
    ///
    /// Returns the task's initial assigned CPU index, or [`Errno::Einval`] if
    /// the effective mask is empty, or [`Errno::Enomem`] if the task table is full.
    pub fn register_task(&mut self, pid: Pid, initial_mask: CpuSet) -> Result<usize, Errno> {
        if self.tasks.iter().flatten().any(|t| t.pid == pid) {
            return Err(Errno::Eexist);
        }
        let effective = initial_mask.and(self.online);
        let current_cpu = effective.first_set().ok_or(Errno::Einval)?;
        for slot in self.tasks.iter_mut() {
            if slot.is_none() {
                *slot = Some(TaskAffinity {
                    pid,
                    mask: effective,
                    current_cpu,
                });
                return Ok(current_cpu);
            }
        }
        Err(Errno::Enomem)
    }

    /// Sets a task's CPU affinity mask (`sched_setaffinity`).
    ///
    /// Intersects `requested` with the current `online` mask and returns
    /// [`Errno::Einval`] if the intersection is empty. If the task's current
    /// CPU is excluded from the new mask, migrates it deterministically to the
    /// lowest CPU in the effective mask.
    pub fn sched_setaffinity(&mut self, pid: Pid, requested: CpuSet) -> Result<CpuSet, Errno> {
        let effective = requested.and(self.online);
        let first_allowed = effective.first_set().ok_or(Errno::Einval)?;
        for task in self.tasks.iter_mut().flatten() {
            if task.pid == pid {
                task.mask = effective;
                if !effective.test(task.current_cpu) {
                    task.current_cpu = first_allowed;
                }
                return Ok(effective);
            }
        }
        Err(Errno::Esrch)
    }

    /// Returns a task's current CPU affinity mask (`sched_getaffinity`).
    pub fn sched_getaffinity(&self, pid: Pid) -> Result<CpuSet, Errno> {
        for task in self.tasks.iter().flatten() {
            if task.pid == pid {
                return Ok(task.mask);
            }
        }
        Err(Errno::Esrch)
    }

    /// Returns `(cpu, node)` for `pid` (`getcpu`).
    pub fn getcpu(&self, pid: Pid) -> Result<(usize, NodeId), Errno> {
        for task in self.tasks.iter().flatten() {
            if task.pid == pid {
                let node = self.node_of_cpu(task.current_cpu).unwrap_or(NodeId(0));
                return Ok((task.current_cpu, node));
            }
        }
        Err(Errno::Esrch)
    }

    /// Takes `cpu` offline (hotplug unplug).
    ///
    /// Fails with [`Errno::Einval`] if `cpu` is not currently online, or
    /// [`Errno::Ebusy`] if it is the last online CPU. Tasks pinned only to
    /// `cpu` fall back deterministically to the remaining `online` mask so
    /// every task remains runnable.
    pub fn offline_cpu(&mut self, cpu: usize) -> Result<(), Errno> {
        if !self.online.test(cpu) {
            return Err(Errno::Einval);
        }
        if self.online.count() <= 1 {
            return Err(Errno::Ebusy);
        }
        self.online.clear(cpu)?;
        let fallback_cpu = self.online.first_set().ok_or(Errno::Ebusy)?;
        for task in self.tasks.iter_mut().flatten() {
            let narrowed = task.mask.and(self.online);
            if narrowed.is_empty() {
                task.mask = self.online;
                task.current_cpu = fallback_cpu;
            } else {
                task.mask = narrowed;
                if task.current_cpu == cpu
                    && let Some(next_cpu) = narrowed.first_set()
                {
                    task.current_cpu = next_cpu;
                }
            }
        }
        Ok(())
    }

    /// Brings a present CPU back online (hotplug plug).
    pub fn online_cpu(&mut self, cpu: usize) -> Result<(), Errno> {
        if !self.present.test(cpu) {
            return Err(Errno::Einval);
        }
        self.online.set(cpu)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the full topology and affinity state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.possible.hash_into(&mut hasher);
        self.present.hash_into(&mut hasher);
        self.online.hash_into(&mut hasher);
        for (cpu, entry) in self.cpu_node.iter().enumerate() {
            if let Some(node) = entry {
                hasher.write_u64(u64::try_from(cpu).unwrap_or(0));
                hasher.write_u32(u32::from(node.0));
            }
        }
        for (idx, entry) in self.tasks.iter().enumerate() {
            if let Some(task) = entry {
                hasher.write_u64(u64::try_from(idx).unwrap_or(0));
                hasher.write_u32(task.pid.0);
                task.mask.hash_into(&mut hasher);
                hasher.write_u64(u64::try_from(task.current_cpu).unwrap_or(0));
            }
        }
        hasher.finish()
    }

    /// Verifies mask subset ordering, node assignments, and task affinity invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.online.is_empty()
            || !self.online.is_subset(self.present)
            || !self.present.is_subset(self.possible)
        {
            return false;
        }
        for (cpu, entry) in self.cpu_node.iter().enumerate() {
            if let Some(node) = entry
                && (!self.possible.test(cpu) || usize::from(node.0) >= MAX_NUMA_NODES)
            {
                return false;
            }
        }
        for (idx_a, entry_a) in self.tasks.iter().enumerate() {
            if let Some(t_a) = entry_a {
                if t_a.mask.is_empty()
                    || !t_a.mask.is_subset(self.online)
                    || !t_a.mask.test(t_a.current_cpu)
                {
                    return false;
                }
                for (idx_b, entry_b) in self.tasks.iter().enumerate() {
                    if idx_b > idx_a
                        && let Some(t_b) = entry_b
                        && t_a.pid == t_b.pid
                    {
                        return false;
                    }
                }
            }
        }
        true
    }
}
