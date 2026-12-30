#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Pid};

/// `pidfd_open` non-blocking flag (`PIDFD_NONBLOCK` / `O_NONBLOCK`).
pub const PIDFD_NONBLOCK: u32 = 0x0000_0800;
/// `poll(2)` readiness bit reported when the referenced process has exited.
pub const POLLIN: u16 = 0x0001;
/// Highest valid Linux real-time signal number (`SIGRTMAX`).
pub const MAX_SIGNAL_NUM: u32 = 64;

/// Default maximum number of generation-tagged process slots.
pub const DEFAULT_MAX_PROCS: usize = 64;
/// Default maximum number of open `pidfd` descriptors.
pub const DEFAULT_MAX_PIDFDS: usize = 64;

/// Opaque handle identifying an open `pidfd` entry inside a `PidfdTable`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pidfd(pub u32);

/// Snapshot of a live or exited process slot for inspection and testing.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ProcStatus {
    pub pid: Pid,
    pub generation: u64,
    pub alive: bool,
    pub exit_code: Option<i32>,
    pub last_signal: Option<u32>,
    pub signals_received: u64,
}

#[derive(Debug, Copy, Clone)]
struct ProcSlot {
    generation: u64,
    pid: Pid,
    occupied: bool,
    alive: bool,
    exit_code: Option<i32>,
    last_signal: Option<u32>,
    signals_received: u64,
}

impl ProcSlot {
    const fn empty() -> Self {
        Self {
            generation: 1,
            pid: Pid(0),
            occupied: false,
            alive: false,
            exit_code: None,
            last_signal: None,
            signals_received: 0,
        }
    }

    const fn bump_generation(current: u64) -> u64 {
        let next = current.wrapping_add(1);
        if next == 0 { 1 } else { next }
    }
}

#[derive(Debug, Copy, Clone)]
struct PidfdEntry {
    slot_idx: usize,
    pid: Pid,
    generation: u64,
    nonblock: bool,
}

/// Deterministic, fixed-capacity Linux `pidfd` lifecycle table.
///
/// Each process slot carries a monotonic non-zero `generation` counter so an
/// existing `pidfd` never misdelivers signals or leaks FDs to a newer process
/// that reuses the same `Pid` or slot index.
#[derive(Debug)]
pub struct PidfdTable<
    const MAX_PROCS: usize = DEFAULT_MAX_PROCS,
    const MAX_PIDFDS: usize = DEFAULT_MAX_PIDFDS,
> {
    procs: [ProcSlot; MAX_PROCS],
    live_procs: usize,
    pidfds: [Option<PidfdEntry>; MAX_PIDFDS],
    open_pidfds: usize,
}

impl<const MAX_PROCS: usize, const MAX_PIDFDS: usize> Default
    for PidfdTable<MAX_PROCS, MAX_PIDFDS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROCS: usize, const MAX_PIDFDS: usize> PidfdTable<MAX_PROCS, MAX_PIDFDS> {
    /// Creates an empty `pidfd` lifecycle table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            procs: [const { ProcSlot::empty() }; MAX_PROCS],
            live_procs: 0,
            pidfds: [const { None }; MAX_PIDFDS],
            open_pidfds: 0,
        }
    }

    /// Returns the number of currently alive processes.
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_procs
    }

    /// Returns the number of currently open `pidfd` handles.
    #[must_use]
    pub const fn open_pidfd_count(&self) -> usize {
        self.open_pidfds
    }

    fn find_live_proc(&self, pid: Pid) -> Option<usize> {
        for (idx, slot) in self.procs.iter().enumerate() {
            if slot.occupied && slot.alive && slot.pid == pid {
                return Some(idx);
            }
        }
        None
    }

    fn find_reusable_slot(&self, pid: Pid) -> Option<usize> {
        // Prefer reusing an exited slot with the same PID so generation bumps cleanly.
        for (idx, slot) in self.procs.iter().enumerate() {
            if slot.occupied && !slot.alive && slot.pid == pid {
                return Some(idx);
            }
        }
        for (idx, slot) in self.procs.iter().enumerate() {
            if !slot.occupied {
                return Some(idx);
            }
        }
        for (idx, slot) in self.procs.iter().enumerate() {
            if !slot.alive {
                return Some(idx);
            }
        }
        None
    }

    fn find_free_pidfd_slot(&self) -> Option<usize> {
        for (idx, slot) in self.pidfds.iter().enumerate() {
            if slot.is_none() {
                return Some(idx);
            }
        }
        None
    }

    fn lookup_pidfd(&self, fd: Pidfd) -> Result<&PidfdEntry, Errno> {
        let idx = fd.0 as usize;
        self.pidfds
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Ebadf)
    }

    /// Spawns a new live process with `pid`, bumping the slot generation on reuse.
    ///
    /// Returns the assigned slot generation counter.
    pub fn spawn(&mut self, pid: Pid) -> Result<u64, Errno> {
        if self.find_live_proc(pid).is_some() {
            return Err(Errno::Eexist);
        }
        let slot_idx = self.find_reusable_slot(pid).ok_or(Errno::Enospc)?;
        let slot = self.procs.get_mut(slot_idx).ok_or(Errno::Enospc)?;
        let next_gen = if slot.occupied || slot.signals_received > 0 || slot.exit_code.is_some() {
            ProcSlot::bump_generation(slot.generation)
        } else {
            slot.generation
        };
        *slot = ProcSlot {
            generation: next_gen,
            pid,
            occupied: true,
            alive: true,
            exit_code: None,
            last_signal: None,
            signals_received: 0,
        };
        self.live_procs = self.live_procs.saturating_add(1);
        Ok(next_gen)
    }

    /// Transitions a live process to exited status without invalidating existing `pidfd`s
    /// (allowing `poll_exit` to observe `POLLIN`).
    pub fn exit(&mut self, pid: Pid, exit_code: i32) -> Result<(), Errno> {
        let slot_idx = self.find_live_proc(pid).ok_or(Errno::Esrch)?;
        let slot = self.procs.get_mut(slot_idx).ok_or(Errno::Esrch)?;
        slot.alive = false;
        slot.exit_code = Some(exit_code);
        self.live_procs = self.live_procs.saturating_sub(1);
        Ok(())
    }

    /// Returns the current status snapshot for `pid` if present (live or exited).
    #[must_use]
    pub fn status(&self, pid: Pid) -> Option<ProcStatus> {
        for slot in &self.procs {
            if slot.occupied && slot.pid == pid {
                return Some(ProcStatus {
                    pid: slot.pid,
                    generation: slot.generation,
                    alive: slot.alive,
                    exit_code: slot.exit_code,
                    last_signal: slot.last_signal,
                    signals_received: slot.signals_received,
                });
            }
        }
        None
    }

    /// Linux `pidfd_open(pid, flags)`: opens a generation-pinned descriptor for a live `pid`.
    pub fn pidfd_open(&mut self, pid: Pid, flags: u32) -> Result<Pidfd, Errno> {
        if (flags & !PIDFD_NONBLOCK) != 0 {
            return Err(Errno::Einval);
        }
        let slot_idx = self.find_live_proc(pid).ok_or(Errno::Esrch)?;
        let generation = self.procs.get(slot_idx).ok_or(Errno::Esrch)?.generation;
        let fd_idx = self.find_free_pidfd_slot().ok_or(Errno::Emfile)?;
        if let Some(slot) = self.pidfds.get_mut(fd_idx) {
            *slot = Some(PidfdEntry {
                slot_idx,
                pid,
                generation,
                nonblock: (flags & PIDFD_NONBLOCK) != 0,
            });
            self.open_pidfds = self.open_pidfds.saturating_add(1);
            return Ok(Pidfd(fd_idx as u32));
        }
        Err(Errno::Emfile)
    }

    /// Linux `pidfd_send_signal(pidfd, sig, NULL, flags)`.
    ///
    /// Returns `Errno::Esrch` if the referenced process has exited, even if its PID or
    /// slot index was subsequently reused by a newly spawned process.
    pub fn pidfd_send_signal(&mut self, fd: Pidfd, sig: u32, flags: u32) -> Result<(), Errno> {
        if flags != 0 || sig > MAX_SIGNAL_NUM {
            return Err(Errno::Einval);
        }
        let entry = *self.lookup_pidfd(fd)?;
        let slot = self.procs.get_mut(entry.slot_idx).ok_or(Errno::Esrch)?;
        if !slot.occupied || slot.generation != entry.generation || !slot.alive {
            return Err(Errno::Esrch);
        }
        if sig > 0 {
            slot.last_signal = Some(sig);
            slot.signals_received = slot.signals_received.saturating_add(1);
        }
        Ok(())
    }

    /// Linux `pidfd_getfd(pidfd, targetfd, flags)` capability-checked FD reference lookup.
    ///
    /// Fails with `Errno::Esrch` when the original process has exited or been replaced.
    pub fn pidfd_getfd(&self, fd: Pidfd, target_fd: u32, flags: u32) -> Result<u32, Errno> {
        if flags != 0 {
            return Err(Errno::Einval);
        }
        let entry = self.lookup_pidfd(fd)?;
        let slot = self.procs.get(entry.slot_idx).ok_or(Errno::Esrch)?;
        if !slot.occupied || slot.generation != entry.generation || !slot.alive {
            return Err(Errno::Esrch);
        }
        Ok(target_fd)
    }

    /// Polls `fd` for process exit readiness (`POLLIN` when exited or slot generation changed).
    pub fn poll_exit(&self, fd: Pidfd) -> Result<u16, Errno> {
        let entry = self.lookup_pidfd(fd)?;
        let Some(slot) = self.procs.get(entry.slot_idx) else {
            return Ok(POLLIN);
        };
        if !slot.occupied || slot.generation != entry.generation || !slot.alive {
            Ok(POLLIN)
        } else {
            Ok(0)
        }
    }

    /// Closes an open `pidfd` handle.
    pub fn close(&mut self, fd: Pidfd) -> Result<(), Errno> {
        let idx = fd.0 as usize;
        let slot = self.pidfds.get_mut(idx).ok_or(Errno::Ebadf)?;
        if slot.is_none() {
            return Err(Errno::Ebadf);
        }
        *slot = None;
        self.open_pidfds = self.open_pidfds.saturating_sub(1);
        Ok(())
    }

    /// Deterministically hashes process slot and open `pidfd` table state.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.live_procs as u64);
        for (idx, slot) in self.procs.iter().enumerate() {
            hasher.write_u32(idx as u32);
            hasher.write_u64(slot.generation);
            hasher.write_u32(slot.pid.0);
            hasher.write_u32(u32::from(slot.occupied));
            hasher.write_u32(u32::from(slot.alive));
            hasher.write_u32(slot.exit_code.unwrap_or(0) as u32);
            hasher.write_u32(slot.last_signal.unwrap_or(0));
            hasher.write_u64(slot.signals_received);
        }

        hasher.write_u64(self.open_pidfds as u64);
        for (idx, entry) in self.pidfds.iter().enumerate() {
            if let Some(p) = entry {
                hasher.write_u32(idx as u32);
                hasher.write_u32(p.slot_idx as u32);
                hasher.write_u32(p.pid.0);
                hasher.write_u64(p.generation);
                hasher.write_u32(u32::from(p.nonblock));
            }
        }
    }
}
