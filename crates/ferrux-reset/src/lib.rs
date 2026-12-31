//! Deterministic, zero-allocation Linux reset controller state machine and
//! refcount tracker for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, fixed-capacity model of:
//! - Reset lines keyed by `id: u32` with [`ResetMode::Exclusive`] and [`ResetMode::Shared`]
//! - Acquire/release ownership tracking with conflict detection (`Errno::Ebusy`)
//! - Refcounted `deassert_count` tracking so shared lines only assert when the count drops to 0
//! - `reset_pulse` tracking and deterministic [`ResetController::hash_state`] helper

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Ownership mode for a reset line.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum ResetMode {
    Exclusive,
    Shared,
}

impl ResetMode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Exclusive => 1,
            Self::Shared => 2,
        }
    }
}

/// Snapshot of a reset line's state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ResetStatus {
    pub id: u32,
    pub mode: ResetMode,
    pub owners: u32,
    pub deassert_count: u32,
    pub asserted: bool,
    pub pulse_count: u64,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct ResetLine {
    id: u32,
    mode: ResetMode,
    owners: u32,
    deassert_count: u32,
    asserted: bool,
    pulse_count: u64,
}

impl ResetLine {
    const fn status(&self) -> ResetStatus {
        ResetStatus {
            id: self.id,
            mode: self.mode,
            owners: self.owners,
            deassert_count: self.deassert_count,
            asserted: self.asserted,
            pulse_count: self.pulse_count,
        }
    }
}

/// Fixed-capacity deterministic Linux reset controller state machine.
#[derive(Debug, Clone)]
pub struct ResetController<const MAX_LINES: usize> {
    lines: [Option<ResetLine>; MAX_LINES],
}

impl<const MAX_LINES: usize> Default for ResetController<MAX_LINES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_LINES: usize> ResetController<MAX_LINES> {
    /// Creates an empty reset controller.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lines: [None; MAX_LINES],
        }
    }

    fn find_index(&self, id: u32) -> Option<usize> {
        self.lines
            .iter()
            .position(|slot| matches!(slot, Some(line) if line.id == id))
    }

    fn get_mut(&mut self, id: u32) -> Result<&mut ResetLine, Errno> {
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        self.lines
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)
    }

    /// Registers a new reset line with `id` and initial assertion state.
    /// Returns `Errno::Eexist` for duplicates and `Errno::Enospc` when full.
    pub fn register(&mut self, id: u32, initially_asserted: bool) -> Result<(), Errno> {
        if self.find_index(id).is_some() {
            return Err(Errno::Eexist);
        }
        let slot = self
            .lines
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(ResetLine {
            id,
            mode: ResetMode::Shared,
            owners: 0,
            deassert_count: u32::from(!initially_asserted),
            asserted: initially_asserted,
            pulse_count: 0,
        });
        Ok(())
    }

    /// Acquires a reset line in `mode` (`Exclusive` or `Shared`).
    /// Rejects exclusive conflicts with `Errno::Ebusy` and missing lines with `Errno::Enoent`.
    pub fn acquire(&mut self, id: u32, mode: ResetMode) -> Result<(), Errno> {
        let line = self.get_mut(id)?;
        if line.owners == 0 {
            line.mode = mode;
            line.owners = 1;
            return Ok(());
        }
        if mode == ResetMode::Exclusive || line.mode == ResetMode::Exclusive {
            return Err(Errno::Ebusy);
        }
        line.owners = line.owners.checked_add(1).ok_or(Errno::Einval)?;
        Ok(())
    }

    /// Releases one acquisition reference on `id`.
    /// Returns `Errno::Einval` on refcount underflow.
    pub fn release(&mut self, id: u32) -> Result<(), Errno> {
        let line = self.get_mut(id)?;
        line.owners = line.owners.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(())
    }

    /// Deasserts reset line `id`, incrementing `deassert_count`.
    /// Returns `Errno::Einval` on refcount overflow.
    pub fn deassert(&mut self, id: u32) -> Result<(), Errno> {
        let line = self.get_mut(id)?;
        line.deassert_count = line.deassert_count.checked_add(1).ok_or(Errno::Einval)?;
        line.asserted = false;
        Ok(())
    }

    /// Asserts reset line `id`, decrementing `deassert_count`.
    /// For shared lines, `asserted` only becomes `true` when `deassert_count` drops to 0.
    /// Returns `Errno::Einval` on refcount underflow.
    pub fn assert(&mut self, id: u32) -> Result<(), Errno> {
        let line = self.get_mut(id)?;
        let next = line.deassert_count.checked_sub(1).ok_or(Errno::Einval)?;
        line.deassert_count = next;
        match line.mode {
            ResetMode::Exclusive => {
                line.asserted = true;
            }
            ResetMode::Shared => {
                if next == 0 {
                    line.asserted = true;
                }
            }
        }
        Ok(())
    }

    /// Triggers a momentary reset pulse on `id`.
    /// Records the pulse while preserving assertion semantics (`pulse_count` increments).
    pub fn reset_pulse(&mut self, id: u32) -> Result<(), Errno> {
        let line = self.get_mut(id)?;
        line.pulse_count = line.pulse_count.saturating_add(1);
        Ok(())
    }

    /// Returns a snapshot of the state of reset line `id`.
    pub fn status(&self, id: u32) -> Result<ResetStatus, Errno> {
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        self.lines
            .get(idx)
            .and_then(Option::as_ref)
            .map(ResetLine::status)
            .ok_or(Errno::Enoent)
    }

    /// Computes a deterministic 64-bit hash over all reset controller slots.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(MAX_LINES as u64);
        for slot in &self.lines {
            match slot {
                None => h.write_bytes(&[0]),
                Some(line) => {
                    h.write_bytes(&[1, line.mode.as_u8(), u8::from(line.asserted)]);
                    h.write_u32(line.id);
                    h.write_u32(line.owners);
                    h.write_u32(line.deassert_count);
                    h.write_u64(line.pulse_count);
                }
            }
        }
        h.finish()
    }
}
