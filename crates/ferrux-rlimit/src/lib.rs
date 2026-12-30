#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::{DeterministicHasher, Errno, Pid};

/// Sentinel representing an unlimited resource (`RLIM_INFINITY`).
pub const RLIM_INFINITY: u64 = u64::MAX;

/// Total number of supported Linux resource limits (`RLIM_NLIMITS`).
pub const RLIM_NLIMITS: usize = 16;

/// Default maximum number of tracked processes in `RlimitTable`.
pub const DEFAULT_MAX_PROCS: usize = 64;

/// Default soft limit for `RLIMIT_NOFILE`.
pub const DEFAULT_NOFILE_SOFT: u64 = 1024;
/// Default hard limit for `RLIMIT_NOFILE`.
pub const DEFAULT_NOFILE_HARD: u64 = 4096;
/// Default soft limit for `RLIMIT_STACK` (8 MiB).
pub const DEFAULT_STACK_SOFT: u64 = 8 * 1024 * 1024;
/// Default soft limit for `RLIMIT_MEMLOCK` (64 KiB).
pub const DEFAULT_MEMLOCK_LIMIT: u64 = 64 * 1024;
/// Default soft/hard limit for `RLIMIT_MSGQUEUE` (819200 bytes).
pub const DEFAULT_MSGQUEUE_LIMIT: u64 = 819_200;

/// Linux UAPI resource limit identifiers (`include/uapi/asm-generic/resource.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Resource {
    Cpu = 0,
    Fsize = 1,
    Data = 2,
    Stack = 3,
    Core = 4,
    Rss = 5,
    Nproc = 6,
    Nofile = 7,
    Memlock = 8,
    As = 9,
    Locks = 10,
    Sigpending = 11,
    Msgqueue = 12,
    Nice = 13,
    Rtprio = 14,
    Rttime = 15,
}

impl Resource {
    pub const RLIMIT_CPU: u32 = 0;
    pub const RLIMIT_FSIZE: u32 = 1;
    pub const RLIMIT_DATA: u32 = 2;
    pub const RLIMIT_STACK: u32 = 3;
    pub const RLIMIT_CORE: u32 = 4;
    pub const RLIMIT_RSS: u32 = 5;
    pub const RLIMIT_NPROC: u32 = 6;
    pub const RLIMIT_NOFILE: u32 = 7;
    pub const RLIMIT_MEMLOCK: u32 = 8;
    pub const RLIMIT_AS: u32 = 9;
    pub const RLIMIT_LOCKS: u32 = 10;
    pub const RLIMIT_SIGPENDING: u32 = 11;
    pub const RLIMIT_MSGQUEUE: u32 = 12;
    pub const RLIMIT_NICE: u32 = 13;
    pub const RLIMIT_RTPRIO: u32 = 14;
    pub const RLIMIT_RTTIME: u32 = 15;

    /// All 16 Linux resource kinds in canonical index order.
    pub const ALL: [Self; RLIM_NLIMITS] = [
        Self::Cpu,
        Self::Fsize,
        Self::Data,
        Self::Stack,
        Self::Core,
        Self::Rss,
        Self::Nproc,
        Self::Nofile,
        Self::Memlock,
        Self::As,
        Self::Locks,
        Self::Sigpending,
        Self::Msgqueue,
        Self::Nice,
        Self::Rtprio,
        Self::Rttime,
    ];

    /// Converts a raw Linux `RLIMIT_*` integer to `Resource`, returning `EINVAL` if invalid.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Cpu),
            1 => Ok(Self::Fsize),
            2 => Ok(Self::Data),
            3 => Ok(Self::Stack),
            4 => Ok(Self::Core),
            5 => Ok(Self::Rss),
            6 => Ok(Self::Nproc),
            7 => Ok(Self::Nofile),
            8 => Ok(Self::Memlock),
            9 => Ok(Self::As),
            10 => Ok(Self::Locks),
            11 => Ok(Self::Sigpending),
            12 => Ok(Self::Msgqueue),
            13 => Ok(Self::Nice),
            14 => Ok(Self::Rtprio),
            15 => Ok(Self::Rttime),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw numeric `RLIMIT_*` identifier.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        self as u32
    }

    /// Returns the array index (`0..RLIM_NLIMITS`) for this resource.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Returns the canonical default soft/hard limits for this resource.
    #[must_use]
    pub const fn default_limit(self) -> Rlimit {
        match self {
            Self::Stack => Rlimit {
                cur: DEFAULT_STACK_SOFT,
                max: RLIM_INFINITY,
            },
            Self::Core => Rlimit {
                cur: 0,
                max: RLIM_INFINITY,
            },
            Self::Nofile => Rlimit {
                cur: DEFAULT_NOFILE_SOFT,
                max: DEFAULT_NOFILE_HARD,
            },
            Self::Memlock => Rlimit {
                cur: DEFAULT_MEMLOCK_LIMIT,
                max: DEFAULT_MEMLOCK_LIMIT,
            },
            Self::Msgqueue => Rlimit {
                cur: DEFAULT_MSGQUEUE_LIMIT,
                max: DEFAULT_MSGQUEUE_LIMIT,
            },
            Self::Nice | Self::Rtprio => Rlimit { cur: 0, max: 0 },
            Self::Cpu
            | Self::Fsize
            | Self::Data
            | Self::Rss
            | Self::Nproc
            | Self::As
            | Self::Locks
            | Self::Sigpending
            | Self::Rttime => Rlimit {
                cur: RLIM_INFINITY,
                max: RLIM_INFINITY,
            },
        }
    }
}

/// Linux ABI `struct rlimit` pair with invariant `cur <= max`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Rlimit {
    pub cur: u64,
    pub max: u64,
}

impl Rlimit {
    /// Creates an unlimited (`RLIM_INFINITY`, `RLIM_INFINITY`) resource limit pair.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            cur: RLIM_INFINITY,
            max: RLIM_INFINITY,
        }
    }

    /// Constructs a validated `Rlimit`, rejecting `cur > max` with `Errno::Einval`.
    pub const fn new(cur: u64, max: u64) -> Result<Self, Errno> {
        if cur > max {
            return Err(Errno::Einval);
        }
        Ok(Self { cur, max })
    }

    /// Returns `true` when the soft/hard invariant (`cur <= max`) holds.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.cur <= self.max
    }

    /// Validates replacing `self` with `new_limit`.
    ///
    /// Rules (matching Linux `do_prlimit`):
    /// - `new_limit.cur > new_limit.max` returns `Errno::Einval`.
    /// - Raising `max` above `self.max` without `CAP_SYS_RESOURCE` returns `Errno::Eperm`.
    pub const fn validate_update(
        self,
        new_limit: Self,
        has_cap_sys_resource: bool,
    ) -> Result<Self, Errno> {
        if new_limit.cur > new_limit.max {
            return Err(Errno::Einval);
        }
        if new_limit.max > self.max && !has_cap_sys_resource {
            return Err(Errno::Eperm);
        }
        Ok(new_limit)
    }

    /// Hashes this limit pair deterministically.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.cur);
        hasher.write_u64(self.max);
    }
}

/// Fixed-size array of all 16 Linux resource limits for a single process.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ProcessRlimits {
    limits: [Rlimit; RLIM_NLIMITS],
}

impl Default for ProcessRlimits {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessRlimits {
    /// Initializes a process limit set with canonical Linux-style defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            limits: [
                Resource::Cpu.default_limit(),
                Resource::Fsize.default_limit(),
                Resource::Data.default_limit(),
                Resource::Stack.default_limit(),
                Resource::Core.default_limit(),
                Resource::Rss.default_limit(),
                Resource::Nproc.default_limit(),
                Resource::Nofile.default_limit(),
                Resource::Memlock.default_limit(),
                Resource::As.default_limit(),
                Resource::Locks.default_limit(),
                Resource::Sigpending.default_limit(),
                Resource::Msgqueue.default_limit(),
                Resource::Nice.default_limit(),
                Resource::Rtprio.default_limit(),
                Resource::Rttime.default_limit(),
            ],
        }
    }

    /// Reads the current soft/hard limits for `resource`.
    #[must_use]
    pub fn get(&self, resource: Resource) -> Rlimit {
        self.limits
            .get(resource.index())
            .copied()
            .unwrap_or_else(|| resource.default_limit())
    }

    /// Updates the soft/hard limits for `resource`, enforcing `cur <= max` and `CAP_SYS_RESOURCE`.
    pub fn set(
        &mut self,
        resource: Resource,
        new_limit: Rlimit,
        has_cap_sys_resource: bool,
    ) -> Result<(), Errno> {
        let slot = self
            .limits
            .get_mut(resource.index())
            .ok_or(Errno::Einval)?;
        let validated = slot.validate_update(new_limit, has_cap_sys_resource)?;
        *slot = validated;
        Ok(())
    }

    /// Atomically reads the previous limit and optionally updates it (`prlimit64`).
    ///
    /// If validation fails, no state is modified.
    pub fn prlimit64(
        &mut self,
        resource: Resource,
        new_limit: Option<Rlimit>,
        has_cap_sys_resource: bool,
    ) -> Result<Rlimit, Errno> {
        let slot = self
            .limits
            .get_mut(resource.index())
            .ok_or(Errno::Einval)?;
        let old = *slot;
        if let Some(requested) = new_limit {
            let validated = old.validate_update(requested, has_cap_sys_resource)?;
            *slot = validated;
        }
        Ok(old)
    }

    /// Deterministically hashes all 16 resource limit entries in canonical order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        for (idx, lim) in self.limits.iter().enumerate() {
            hasher.write_u32(idx as u32);
            lim.hash_state(hasher);
        }
    }
}

#[derive(Debug, Copy, Clone)]
struct ProcessEntry {
    pid: Pid,
    limits: ProcessRlimits,
}

/// Deterministic, fixed-capacity per-process resource limit table.
#[derive(Debug)]
pub struct RlimitTable<const MAX_PROCS: usize = DEFAULT_MAX_PROCS> {
    entries: [Option<ProcessEntry>; MAX_PROCS],
    len: usize,
}

impl<const MAX_PROCS: usize> Default for RlimitTable<MAX_PROCS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROCS: usize> RlimitTable<MAX_PROCS> {
    /// Creates an empty per-process resource limit table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_PROCS],
            len: 0,
        }
    }

    /// Returns the number of registered processes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no processes are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn find_slot(&self, pid: Pid) -> Option<usize> {
        for (idx, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot
                && entry.pid == pid
            {
                return Some(idx);
            }
        }
        None
    }

    fn find_free_slot(&self) -> Option<usize> {
        for (idx, slot) in self.entries.iter().enumerate() {
            if slot.is_none() {
                return Some(idx);
            }
        }
        None
    }

    /// Registers a new process with default resource limits.
    pub fn insert_process(&mut self, pid: Pid, limits: ProcessRlimits) -> Result<(), Errno> {
        if self.find_slot(pid).is_some() {
            return Err(Errno::Eexist);
        }
        let free_idx = self.find_free_slot().ok_or(Errno::Enospc)?;
        if let Some(slot) = self.entries.get_mut(free_idx) {
            *slot = Some(ProcessEntry { pid, limits });
            self.len = self.len.saturating_add(1);
            return Ok(());
        }
        Err(Errno::Enospc)
    }

    /// Creates `child_pid` inheriting an exact snapshot of `parent_pid`'s limits (fork semantics).
    pub fn fork_inherit(&mut self, parent_pid: Pid, child_pid: Pid) -> Result<(), Errno> {
        let parent_idx = self.find_slot(parent_pid).ok_or(Errno::Esrch)?;
        let parent_limits = self
            .entries
            .get(parent_idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Esrch)?
            .limits;
        self.insert_process(child_pid, parent_limits)
    }

    /// Removes a process's resource limit record on exit.
    pub fn remove_process(&mut self, pid: Pid) -> Result<(), Errno> {
        let idx = self.find_slot(pid).ok_or(Errno::Esrch)?;
        if let Some(slot) = self.entries.get_mut(idx) {
            *slot = None;
            self.len = self.len.saturating_sub(1);
            return Ok(());
        }
        Err(Errno::Esrch)
    }

    /// Linux `getrlimit` for `pid`.
    pub fn getrlimit(&self, pid: Pid, resource: Resource) -> Result<Rlimit, Errno> {
        let idx = self.find_slot(pid).ok_or(Errno::Esrch)?;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Esrch)?;
        Ok(entry.limits.get(resource))
    }

    /// Linux `setrlimit` for `pid`.
    pub fn setrlimit(
        &mut self,
        pid: Pid,
        resource: Resource,
        new_limit: Rlimit,
        has_cap_sys_resource: bool,
    ) -> Result<(), Errno> {
        let idx = self.find_slot(pid).ok_or(Errno::Esrch)?;
        let entry = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Esrch)?;
        entry
            .limits
            .set(resource, new_limit, has_cap_sys_resource)
    }

    /// Linux `prlimit64` atomic get+set for `target_pid`.
    pub fn prlimit64(
        &mut self,
        target_pid: Pid,
        resource: Resource,
        new_limit: Option<Rlimit>,
        has_cap_sys_resource: bool,
    ) -> Result<Rlimit, Errno> {
        let idx = self.find_slot(target_pid).ok_or(Errno::Esrch)?;
        let entry = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Esrch)?;
        entry
            .limits
            .prlimit64(resource, new_limit, has_cap_sys_resource)
    }

    /// Deterministically hashes table state in canonical ascending `Pid` order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);

        let mut last_pid: Option<Pid> = None;
        loop {
            let mut next_best: Option<&ProcessEntry> = None;
            for entry in self.entries.iter().flatten() {
                let after_last = match last_pid {
                    None => true,
                    Some(prev) => entry.pid.cmp(&prev) == Ordering::Greater,
                };
                if !after_last {
                    continue;
                }
                let is_better = match next_best {
                    None => true,
                    Some(best) => entry.pid.cmp(&best.pid) == Ordering::Less,
                };
                if is_better {
                    next_best = Some(entry);
                }
            }

            let Some(entry) = next_best else {
                break;
            };
            hasher.write_u32(entry.pid.0);
            entry.limits.hash_state(hasher);
            last_pid = Some(entry.pid);
        }
    }
}
