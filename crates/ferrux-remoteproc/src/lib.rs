#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default fixed capacity of an [`RprocTable`].
pub const DEFAULT_RPROC_CAPACITY: usize = 16;

/// Linux `remoteproc` lifecycle states.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RprocState {
    Offline = 0,
    Suspended = 1,
    Running = 2,
    Crashed = 3,
    Deleted = 4,
    Attached = 5,
    Detached = 6,
    Invalid = 7,
}

/// Tracked state for a single registered remote processor instance.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct RprocEntry {
    pub id: u32,
    pub state: RprocState,
    pub power_count: u32,
    pub crash_count: u32,
    pub recovery_enabled: bool,
}

impl RprocEntry {
    /// Deterministically hashes all fields of this entry.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.id);
        hasher.write_bytes(&[self.state as u8, u8::from(self.recovery_enabled)]);
        hasher.write_u32(self.power_count);
        hasher.write_u32(self.crash_count);
    }
}

/// Deterministic, fixed-capacity table of remote processors and their lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RprocTable<const N: usize = DEFAULT_RPROC_CAPACITY> {
    entries: [Option<RprocEntry>; N],
    len: usize,
}

impl<const N: usize> Default for RprocTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RprocTable<N> {
    /// Creates an empty remoteproc table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            len: 0,
        }
    }

    /// Returns the number of registered remote processors.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no remote processors are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    fn find_mut(&mut self, id: u32) -> Result<&mut RprocEntry, Errno> {
        self.entries
            .iter_mut()
            .take(self.len)
            .flatten()
            .find(|entry| entry.id == id)
            .ok_or(Errno::Enoent)
    }

    /// Looks up a registered remote processor by ID.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<RprocEntry> {
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(entry)) = self.entries.get(idx)
                && entry.id == id
            {
                return Some(*entry);
            }
            idx = idx.saturating_add(1);
        }
        None
    }

    /// Registers a new remote processor in `Offline` or `Detached` state.
    pub fn register(
        &mut self,
        id: u32,
        initial_state: RprocState,
        recovery_enabled: bool,
    ) -> Result<(), Errno> {
        if !matches!(initial_state, RprocState::Offline | RprocState::Detached) {
            return Err(Errno::Einval);
        }
        if self.get(id).is_some() {
            return Err(Errno::Eexist);
        }
        if self.len >= N {
            return Err(Errno::Enospc);
        }
        let slot_idx = self.len;
        if let Some(slot) = self.entries.get_mut(slot_idx) {
            *slot = Some(RprocEntry {
                id,
                state: initial_state,
                power_count: 0,
                crash_count: 0,
                recovery_enabled,
            });
        }
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Boots a remote processor (`Offline` or `Detached` -> `Running`).
    pub fn boot(&mut self, id: u32) -> Result<(), Errno> {
        let entry = self.find_mut(id)?;
        match entry.state {
            RprocState::Offline | RprocState::Detached => {
                entry.state = RprocState::Running;
                entry.power_count = entry.power_count.saturating_add(1);
                Ok(())
            }
            RprocState::Running | RprocState::Attached => Err(Errno::Ebusy),
            _ => Err(Errno::Einval),
        }
    }

    /// Shuts down a running remote processor (`Running` -> `Offline`).
    pub fn shutdown(&mut self, id: u32) -> Result<(), Errno> {
        let entry = self.find_mut(id)?;
        if entry.state != RprocState::Running {
            return Err(Errno::Einval);
        }
        entry.state = RprocState::Offline;
        entry.power_count = entry.power_count.saturating_sub(1);
        Ok(())
    }

    /// Attaches to an already-running detached remote processor (`Detached` -> `Attached`).
    pub fn attach(&mut self, id: u32) -> Result<(), Errno> {
        let entry = self.find_mut(id)?;
        match entry.state {
            RprocState::Detached => {
                entry.state = RprocState::Attached;
                entry.power_count = entry.power_count.saturating_add(1);
                Ok(())
            }
            RprocState::Attached | RprocState::Running => Err(Errno::Ebusy),
            _ => Err(Errno::Einval),
        }
    }

    /// Detaches from an attached remote processor (`Attached` -> `Detached`).
    pub fn detach(&mut self, id: u32) -> Result<(), Errno> {
        let entry = self.find_mut(id)?;
        if entry.state != RprocState::Attached {
            return Err(Errno::Einval);
        }
        entry.state = RprocState::Detached;
        entry.power_count = entry.power_count.saturating_sub(1);
        Ok(())
    }

    /// Reports a crash (`Running` or `Attached` -> `Crashed`), incrementing `crash_count`.
    pub fn report_crash(&mut self, id: u32) -> Result<(), Errno> {
        let entry = self.find_mut(id)?;
        if !matches!(entry.state, RprocState::Running | RprocState::Attached) {
            return Err(Errno::Einval);
        }
        entry.state = RprocState::Crashed;
        entry.crash_count = entry.crash_count.saturating_add(1);
        Ok(())
    }

    /// Recovers a crashed remote processor (`Crashed` -> `Running`) when `recovery_enabled`.
    pub fn recover(&mut self, id: u32) -> Result<(), Errno> {
        let entry = self.find_mut(id)?;
        if entry.state != RprocState::Crashed || !entry.recovery_enabled {
            return Err(Errno::Einval);
        }
        entry.state = RprocState::Running;
        Ok(())
    }

    /// Deterministically hashes the table length and all registered entries.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(entry)) = self.entries.get(idx) {
                entry.hash_state(hasher);
            }
            idx = idx.saturating_add(1);
        }
    }
}
