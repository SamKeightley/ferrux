//! Linux `ptrace(2)` options (`PTRACE_O_*`), `PTRACE_INTERRUPT`, `PTRACE_LISTEN`, and invariant checks.

use ferrux_types::{Errno, Pid};

use crate::{PtraceTable, StopReason, TraceeState};

/// Linux `PTRACE_SETOPTIONS` request number.
pub const PTRACE_SETOPTIONS: u32 = 0x4200;
/// Linux `PTRACE_INTERRUPT` request number.
pub const PTRACE_INTERRUPT: u32 = 0x4207;
/// Linux `PTRACE_LISTEN` request number.
pub const PTRACE_LISTEN: u32 = 0x4208;

/// Linux `PTRACE_O_TRACESYSGOOD` option flag.
pub const PTRACE_O_TRACESYSGOOD: u32 = 1 << 0;
/// Linux `PTRACE_O_TRACEFORK` option flag.
pub const PTRACE_O_TRACEFORK: u32 = 1 << 1;
/// Linux `PTRACE_O_TRACEVFORK` option flag.
pub const PTRACE_O_TRACEVFORK: u32 = 1 << 2;
/// Linux `PTRACE_O_TRACECLONE` option flag.
pub const PTRACE_O_TRACECLONE: u32 = 1 << 3;
/// Linux `PTRACE_O_TRACEEXEC` option flag.
pub const PTRACE_O_TRACEEXEC: u32 = 1 << 4;
/// Linux `PTRACE_O_TRACEVFORKDONE` option flag.
pub const PTRACE_O_TRACEVFORKDONE: u32 = 1 << 5;
/// Linux `PTRACE_O_TRACEEXIT` option flag.
pub const PTRACE_O_TRACEEXIT: u32 = 1 << 6;
/// Linux `PTRACE_O_TRACESECCOMP` option flag.
pub const PTRACE_O_TRACESECCOMP: u32 = 1 << 7;
/// Linux `PTRACE_O_EXITKILL` option flag.
pub const PTRACE_O_EXITKILL: u32 = 1 << 20;

/// Bitmask of all recognized `PTRACE_O_*` option flags.
pub const PTRACE_O_MASK: u32 = PTRACE_O_TRACESYSGOOD
    | PTRACE_O_TRACEFORK
    | PTRACE_O_TRACEVFORK
    | PTRACE_O_TRACECLONE
    | PTRACE_O_TRACEEXEC
    | PTRACE_O_TRACEVFORKDONE
    | PTRACE_O_TRACEEXIT
    | PTRACE_O_TRACESECCOMP
    | PTRACE_O_EXITKILL;

/// Validated `PTRACE_O_*` option bitset.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PtraceOptions(u32);

impl PtraceOptions {
    pub const EMPTY: Self = Self(0);

    /// Validates raw `PTRACE_O_*` bits, rejecting unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !PTRACE_O_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn contains(self, flag: u32) -> bool {
        (self.0 & flag) != 0
    }
}

impl<const MAX_PROCS: usize, const MEM_BYTES: usize> PtraceTable<MAX_PROCS, MEM_BYTES> {
    /// Returns `true` if `pid` was attached via `PTRACE_SEIZE`.
    pub fn is_seized(&self, pid: Pid) -> Result<bool, Errno> {
        let idx = self.find_slot_index(pid).ok_or(Errno::Esrch)?;
        let slot = self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Esrch)?;
        Ok(slot.seized)
    }

    /// Implements `PTRACE_INTERRUPT`: stops a `PTRACE_SEIZE`-attached tracee with
    /// [`StopReason::SeizeStop`]. Returns [`Errno::Eio`] if the tracee was not seized.
    pub fn interrupt(&mut self, tracer: Pid, target: Pid) -> Result<(), Errno> {
        let _ = self.find_slot_index(tracer).ok_or(Errno::Esrch)?;
        let idx = self.find_slot_index(target).ok_or(Errno::Esrch)?;
        let slot = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Esrch)?;
        if slot.tracer != Some(tracer) {
            return Err(Errno::Eperm);
        }
        if matches!(slot.state, TraceeState::Exited { .. }) {
            return Err(Errno::Esrch);
        }
        if !slot.seized {
            return Err(Errno::Eio);
        }
        slot.state = TraceeState::Stopped {
            stop: StopReason::SeizeStop,
        };
        Ok(())
    }

    /// Atomically reads and clears the pending injected signal for `pid`.
    pub fn take_pending_signal(&mut self, pid: Pid) -> Result<u32, Errno> {
        let idx = self.find_slot_index(pid).ok_or(Errno::Esrch)?;
        let slot = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Esrch)?;
        let sig = slot.pending_signal;
        slot.pending_signal = 0;
        Ok(sig)
    }

    /// Verifies structural invariants across all slots in this ptrace table.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut occupied = 0usize;
        for (i, slot_opt) in self.slots.iter().enumerate() {
            let Some(slot) = slot_opt else {
                continue;
            };
            occupied = occupied.saturating_add(1);
            if slot.tracer == Some(slot.pid) {
                return Err(Errno::Einval);
            }
            if slot.tracer.is_none() && (slot.seized || slot.syscall_trace || slot.single_step) {
                return Err(Errno::Einval);
            }
            for other in self.slots.iter().skip(i.saturating_add(1)).flatten() {
                if other.pid == slot.pid {
                    return Err(Errno::Eexist);
                }
            }
        }
        if occupied != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}
