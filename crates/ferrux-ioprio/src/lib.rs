//! Deterministic Linux I/O priority (`ioprio_set`/`ioprio_get`) and dispatch queue model.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of:
//! - [`IoprioClass`] (`None`, `Rt`, `Be`, `Idle`) and [`Ioprio`] with Linux
//!   `IOPRIO_PRIO_VALUE(class, data)` encode/decode.
//! - [`IoprioScheduler`]: fixed-capacity per-PID priority table and pending request
//!   queue dispatching strictly `Rt` > `Be` (`None` maps to default `Be` level 4) > `Idle`,
//!   lowest priority level first, with FIFO tie-breaking by monotonic sequence number.
//! - Canonical [`DeterministicHasher`] state hashing via [`IoprioScheduler::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Pid};

/// Bit shift separating the priority class from the priority level in `ioprio`.
pub const IOPRIO_CLASS_SHIFT: u32 = 13;

/// Mask extracting the lower 13-bit priority data field.
pub const IOPRIO_PRIO_MASK: u16 = (1u16 << IOPRIO_CLASS_SHIFT) - 1;

/// Linux `IOPRIO_CLASS_NONE`.
pub const IOPRIO_CLASS_NONE: u16 = 0;
/// Linux `IOPRIO_CLASS_RT` (real-time).
pub const IOPRIO_CLASS_RT: u16 = 1;
/// Linux `IOPRIO_CLASS_BE` (best-effort).
pub const IOPRIO_CLASS_BE: u16 = 2;
/// Linux `IOPRIO_CLASS_IDLE`.
pub const IOPRIO_CLASS_IDLE: u16 = 3;

/// Maximum valid priority level (`0..=7`).
pub const IOPRIO_MAX_LEVEL: u16 = 7;

/// Default best-effort level assigned when scheduling `IoprioClass::None`.
pub const IOPRIO_DEFAULT_BE_LEVEL: u16 = 4;

/// Default maximum tracked PIDs in [`IoprioScheduler`].
pub const DEFAULT_MAX_TASKS: usize = 32;

/// Default bounded pending I/O request queue capacity in [`IoprioScheduler`].
pub const DEFAULT_QUEUE_CAP: usize = 32;

/// Linux I/O scheduling class.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum IoprioClass {
    None = IOPRIO_CLASS_NONE,
    Rt = IOPRIO_CLASS_RT,
    Be = IOPRIO_CLASS_BE,
    Idle = IOPRIO_CLASS_IDLE,
}

impl IoprioClass {
    /// Decodes a raw Linux `IOPRIO_CLASS_*` value, rejecting unknown classes with [`Errno::Einval`].
    pub const fn from_raw(raw: u16) -> Result<Self, Errno> {
        match raw {
            IOPRIO_CLASS_NONE => Ok(Self::None),
            IOPRIO_CLASS_RT => Ok(Self::Rt),
            IOPRIO_CLASS_BE => Ok(Self::Be),
            IOPRIO_CLASS_IDLE => Ok(Self::Idle),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw numeric `IOPRIO_CLASS_*` identifier.
    #[must_use]
    pub const fn as_raw(self) -> u16 {
        self as u16
    }

    /// Returns the strict dispatch class rank (lower dispatches first).
    #[must_use]
    pub const fn dispatch_rank(self) -> u8 {
        match self {
            Self::Rt => 0,
            Self::Be | Self::None => 1,
            Self::Idle => 2,
        }
    }
}

/// Validated Linux I/O priority value `(class, level)` with `level` in `0..=7`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Ioprio {
    class: IoprioClass,
    level: u16,
}

impl Default for Ioprio {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Ioprio {
    /// Default priority (`IoprioClass::None`, level `0`).
    pub const DEFAULT: Self = Self {
        class: IoprioClass::None,
        level: 0,
    };

    /// Constructs a validated [`Ioprio`], rejecting `level > 7` with [`Errno::Einval`].
    pub const fn new(class: IoprioClass, level: u16) -> Result<Self, Errno> {
        if level > IOPRIO_MAX_LEVEL {
            return Err(Errno::Einval);
        }
        Ok(Self { class, level })
    }

    #[must_use]
    pub const fn class(self) -> IoprioClass {
        self.class
    }

    #[must_use]
    pub const fn level(self) -> u16 {
        self.level
    }

    /// Encodes `(class, level)` as Linux `IOPRIO_PRIO_VALUE(class, data)`.
    #[must_use]
    pub const fn encode(self) -> u16 {
        (self.class.as_raw() << IOPRIO_CLASS_SHIFT) | self.level
    }

    /// Decodes a raw Linux `IOPRIO_PRIO_VALUE`, rejecting unknown classes or levels `> 7`.
    pub const fn decode(raw: u16) -> Result<Self, Errno> {
        let class_raw = raw >> IOPRIO_CLASS_SHIFT;
        let data = raw & IOPRIO_PRIO_MASK;
        let class = match IoprioClass::from_raw(class_raw) {
            Ok(c) => c,
            Err(e) => return Err(e),
        };
        Self::new(class, data)
    }

    /// Returns the total dispatch ordering key `(class_rank, effective_level)`.
    ///
    /// Lower keys dispatch first (`Rt` < `Be`/`None` < `Idle`, then lowest level).
    /// `IoprioClass::None` maps to `Be` default level `4`.
    #[must_use]
    pub const fn dispatch_key(self) -> (u8, u16) {
        let eff_level = match self.class {
            IoprioClass::None => IOPRIO_DEFAULT_BE_LEVEL,
            IoprioClass::Rt | IoprioClass::Be | IoprioClass::Idle => self.level,
        };
        (self.class.dispatch_rank(), eff_level)
    }

    /// Feeds this priority's canonical representation into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.encode()));
    }
}

/// Queued I/O request tagged with its effective [`Ioprio`] and monotonic FIFO sequence.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct IoRequest {
    pub req_id: u64,
    pub pid: Pid,
    pub sector: u64,
    pub len_bytes: u32,
    pub prio: Ioprio,
    pub seq: u64,
}

impl IoRequest {
    /// Feeds this request's canonical representation into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.req_id);
        hasher.write_u32(self.pid.0);
        hasher.write_u64(self.sector);
        hasher.write_u32(self.len_bytes);
        self.prio.hash_state(hasher);
        hasher.write_u64(self.seq);
    }
}

/// Deterministic I/O priority table and fixed-capacity dispatch queue.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct IoprioScheduler<
    const MAX_TASKS: usize = DEFAULT_MAX_TASKS,
    const MAX_QUEUE: usize = DEFAULT_QUEUE_CAP,
> {
    tasks: [Option<(Pid, Ioprio)>; MAX_TASKS],
    queue: [Option<IoRequest>; MAX_QUEUE],
    next_seq: u64,
}

impl<const MAX_TASKS: usize, const MAX_QUEUE: usize> Default
    for IoprioScheduler<MAX_TASKS, MAX_QUEUE>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_TASKS: usize, const MAX_QUEUE: usize> IoprioScheduler<MAX_TASKS, MAX_QUEUE> {
    /// Creates an empty scheduler with no assigned priorities and an empty dispatch queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tasks: [None; MAX_TASKS],
            queue: [None; MAX_QUEUE],
            next_seq: 1,
        }
    }

    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the number of PIDs with explicitly configured priorities.
    #[must_use]
    pub fn task_count(&self) -> usize {
        self.tasks.iter().flatten().count()
    }

    /// Returns the number of pending requests in the dispatch queue.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.queue.iter().flatten().count()
    }

    /// Returns `true` if no requests are pending.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }

    /// Sets the validated [`Ioprio`] for `pid`.
    ///
    /// Rejects invalid levels (`> 7`) with [`Errno::Einval`] and returns [`Errno::Enospc`]
    /// if the task table is full.
    pub fn set_ioprio(&mut self, pid: Pid, prio: Ioprio) -> Result<(), Errno> {
        if prio.level > IOPRIO_MAX_LEVEL {
            return Err(Errno::Einval);
        }
        let mut first_free: Option<usize> = None;
        for (idx, slot) in self.tasks.iter_mut().enumerate() {
            match slot {
                Some((existing_pid, existing_prio)) if existing_pid.0 == pid.0 => {
                    *existing_prio = prio;
                    return Ok(());
                }
                None if first_free.is_none() => {
                    first_free = Some(idx);
                }
                _ => {}
            }
        }
        let free_idx = first_free.ok_or(Errno::Enospc)?;
        let slot = self.tasks.get_mut(free_idx).ok_or(Errno::Enospc)?;
        *slot = Some((pid, prio));
        Ok(())
    }

    /// Decodes a raw Linux `IOPRIO_PRIO_VALUE` and sets it for `pid`.
    pub fn set_ioprio_raw(&mut self, pid: Pid, raw: u16) -> Result<(), Errno> {
        let prio = Ioprio::decode(raw)?;
        self.set_ioprio(pid, prio)
    }

    /// Returns the configured [`Ioprio`] for `pid`, or [`Ioprio::DEFAULT`] if unset.
    #[must_use]
    pub fn get_ioprio(&self, pid: Pid) -> Ioprio {
        for entry in self.tasks.iter().flatten() {
            if entry.0.0 == pid.0 {
                return entry.1;
            }
        }
        Ioprio::DEFAULT
    }

    /// Enqueues an I/O request using `pid`'s current [`Ioprio`].
    ///
    /// Returns the assigned monotonic FIFO sequence number, or [`Errno::Enospc`] if full.
    pub fn enqueue_req(
        &mut self,
        req_id: u64,
        pid: Pid,
        sector: u64,
        len_bytes: u32,
    ) -> Result<u64, Errno> {
        let prio = self.get_ioprio(pid);
        let free_idx = self
            .queue
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enospc)?;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let slot = self.queue.get_mut(free_idx).ok_or(Errno::Enospc)?;
        *slot = Some(IoRequest {
            req_id,
            pid,
            sector,
            len_bytes,
            prio,
            seq,
        });
        Ok(seq)
    }

    /// Removes and returns the highest-priority pending request.
    ///
    /// Ordering is strict `Rt` > `Be` (`None` treated as `Be` level 4) > `Idle`,
    /// lowest priority level first, then FIFO by monotonic `seq`.
    pub fn next_dispatch(&mut self) -> Option<IoRequest> {
        let mut best_idx: Option<usize> = None;
        let mut best_key: Option<((u8, u16), u64)> = None;

        for (idx, slot) in self.queue.iter().enumerate() {
            if let Some(req) = slot {
                let key = (req.prio.dispatch_key(), req.seq);
                let is_better = match best_key {
                    None => true,
                    Some(cur) => key < cur,
                };
                if is_better {
                    best_key = Some(key);
                    best_idx = Some(idx);
                }
            }
        }

        let idx = best_idx?;
        let slot = self.queue.get_mut(idx)?;
        slot.take()
    }

    /// Checks all internal invariants of this scheduler.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.next_seq == 0 {
            return Err(Errno::Einval);
        }
        for (_, prio) in self.tasks.iter().flatten() {
            if prio.level > IOPRIO_MAX_LEVEL {
                return Err(Errno::Einval);
            }
        }
        for req in self.queue.iter().flatten() {
            if req.prio.level > IOPRIO_MAX_LEVEL || req.seq == 0 {
                return Err(Errno::Einval);
            }
        }
        Ok(())
    }

    /// Feeds the complete canonical state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.task_count() as u64);
        for (pid, prio) in self.tasks.iter().flatten() {
            hasher.write_u32(pid.0);
            prio.hash_state(hasher);
        }
        hasher.write_u64(self.pending_len() as u64);
        for req in self.queue.iter().flatten() {
            req.hash_state(hasher);
        }
    }

    /// Returns a deterministic 64-bit digest of the complete canonical state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
