#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, fixed-capacity `ptrace(2)` tracing state machine.
//!
//! Enforces strict tracer/tracee ownership, stop-state gating, bounded
//! simulated memory inspection, signal injection, event message retrieval,
//! tracee/tracer exit cleanup, and reproducible FNV-1a state hashing.

use ferrux_types::{DeterministicHasher, Errno, Pid, VirtAddr};

pub mod options;
pub use options::*;

// Linux UAPI `ptrace(2)` request numbers (`include/uapi/linux/ptrace.h`).
pub const PTRACE_PEEKDATA: u32 = 2;
pub const PTRACE_POKEDATA: u32 = 5;
pub const PTRACE_CONT: u32 = 7;
pub const PTRACE_SINGLESTEP: u32 = 9;
pub const PTRACE_GETREGS: u32 = 12;
pub const PTRACE_SETREGS: u32 = 13;
pub const PTRACE_ATTACH: u32 = 16;
pub const PTRACE_DETACH: u32 = 17;
pub const PTRACE_SYSCALL: u32 = 24;
pub const PTRACE_GETEVENTMSG: u32 = 0x4201;
pub const PTRACE_SEIZE: u32 = 0x4206;

// Linux UAPI `PTRACE_EVENT_*` stop event codes.
pub const PTRACE_EVENT_NONE: u32 = 0;
pub const PTRACE_EVENT_FORK: u32 = 1;
pub const PTRACE_EVENT_VFORK: u32 = 2;
pub const PTRACE_EVENT_CLONE: u32 = 3;
pub const PTRACE_EVENT_EXEC: u32 = 4;
pub const PTRACE_EVENT_VFORK_DONE: u32 = 5;
pub const PTRACE_EVENT_EXIT: u32 = 6;
pub const PTRACE_EVENT_SECCOMP: u32 = 7;
pub const PTRACE_EVENT_STOP: u32 = 128;

/// Standard signal numbers referenced by ptrace stop transitions.
pub const SIGTRAP: u32 = 5;
pub const SIGKILL: u32 = 9;
pub const SIGSTOP: u32 = 19;
pub const MAX_SIGNAL: u32 = 64;

/// Architecture-neutral 64-bit register file snapshot exposed via
/// `PTRACE_GETREGS` / `PTRACE_SETREGS`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct RegSet {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub rip: u64,
    pub rflags: u64,
    pub orig_rax: u64,
}

impl RegSet {
    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u64(self.rax);
        h.write_u64(self.rbx);
        h.write_u64(self.rcx);
        h.write_u64(self.rdx);
        h.write_u64(self.rsi);
        h.write_u64(self.rdi);
        h.write_u64(self.rbp);
        h.write_u64(self.rsp);
        h.write_u64(self.rip);
        h.write_u64(self.rflags);
        h.write_u64(self.orig_rax);
    }
}

/// Reason a traced process entered `TraceeState::Stopped`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum StopReason {
    Signal(u32),
    SingleStep,
    SyscallEnter { nr: u64 },
    SyscallExit { nr: u64, ret: i64 },
    Event { kind: u32, msg: u64 },
    SeizeStop,
}

impl StopReason {
    fn write_hash(&self, h: &mut DeterministicHasher) {
        match *self {
            Self::Signal(sig) => {
                h.write_u32(1);
                h.write_u32(sig);
            }
            Self::SingleStep => {
                h.write_u32(2);
            }
            Self::SyscallEnter { nr } => {
                h.write_u32(3);
                h.write_u64(nr);
            }
            Self::SyscallExit { nr, ret } => {
                h.write_u32(4);
                h.write_u64(nr);
                h.write_u64(ret.cast_unsigned());
            }
            Self::Event { kind, msg } => {
                h.write_u32(5);
                h.write_u32(kind);
                h.write_u64(msg);
            }
            Self::SeizeStop => {
                h.write_u32(6);
            }
        }
    }
}

/// Execution lifecycle state of a registered process.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum TraceeState {
    Running,
    Stopped { stop: StopReason },
    Exited { code: i32 },
}

impl TraceeState {
    fn write_hash(&self, h: &mut DeterministicHasher) {
        match *self {
            Self::Running => {
                h.write_u32(0);
            }
            Self::Stopped { stop } => {
                h.write_u32(1);
                stop.write_hash(h);
            }
            Self::Exited { code } => {
                h.write_u32(2);
                h.write_u32(code.cast_unsigned());
            }
        }
    }
}

/// Supported `ptrace(2)` operations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum PtraceRequest {
    Attach,
    Seize,
    Detach { signal: u32 },
    Cont { signal: u32 },
    SingleStep { signal: u32 },
    Syscall { signal: u32 },
    PeekData { addr: VirtAddr },
    PokeData { addr: VirtAddr, value: u64 },
    GetRegs,
    SetRegs(RegSet),
    GetEventMsg,
}

impl PtraceRequest {
    /// Returns the Linux UAPI request number corresponding to this request.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Attach => PTRACE_ATTACH,
            Self::Seize => PTRACE_SEIZE,
            Self::Detach { .. } => PTRACE_DETACH,
            Self::Cont { .. } => PTRACE_CONT,
            Self::SingleStep { .. } => PTRACE_SINGLESTEP,
            Self::Syscall { .. } => PTRACE_SYSCALL,
            Self::PeekData { .. } => PTRACE_PEEKDATA,
            Self::PokeData { .. } => PTRACE_POKEDATA,
            Self::GetRegs => PTRACE_GETREGS,
            Self::SetRegs(_) => PTRACE_SETREGS,
            Self::GetEventMsg => PTRACE_GETEVENTMSG,
        }
    }
}

/// Result payload returned by `PtraceTable::ptrace`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum PtraceResponse {
    Ok,
    Word(u64),
    Regs(RegSet),
    EventMsg(u64),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct TraceeSlot<const MEM_BYTES: usize> {
    pid: Pid,
    tracer: Option<Pid>,
    seized: bool,
    state: TraceeState,
    pending_signal: u32,
    event_msg: u64,
    syscall_trace: bool,
    single_step: bool,
    regs: RegSet,
    mem_base: VirtAddr,
    mem: [u8; MEM_BYTES],
}

impl<const MEM_BYTES: usize> TraceeSlot<MEM_BYTES> {
    const fn new(pid: Pid, mem_base: VirtAddr, regs: RegSet) -> Self {
        Self {
            pid,
            tracer: None,
            seized: false,
            state: TraceeState::Running,
            pending_signal: 0,
            event_msg: 0,
            syscall_trace: false,
            single_step: false,
            regs,
            mem_base,
            mem: [0u8; MEM_BYTES],
        }
    }

    fn detach(&mut self) {
        self.tracer = None;
        self.seized = false;
        self.syscall_trace = false;
        self.single_step = false;
        if matches!(self.state, TraceeState::Stopped { .. }) {
            self.state = TraceeState::Running;
        }
    }

    fn mem_offset(&self, addr: VirtAddr, len: usize) -> Result<usize, Errno> {
        let raw_off = addr.0.checked_sub(self.mem_base.0).ok_or(Errno::Eio)?;
        let off = usize::try_from(raw_off).map_err(|_| Errno::Eio)?;
        let end = off.checked_add(len).ok_or(Errno::Eio)?;
        if end > MEM_BYTES {
            return Err(Errno::Eio);
        }
        Ok(off)
    }

    fn peek_u64(&self, addr: VirtAddr) -> Result<u64, Errno> {
        let off = self.mem_offset(addr, 8)?;
        let end = off.checked_add(8).ok_or(Errno::Eio)?;
        let slice = self.mem.get(off..end).ok_or(Errno::Eio)?;
        let bytes: [u8; 8] = slice.try_into().map_err(|_| Errno::Eio)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn poke_u64(&mut self, addr: VirtAddr, value: u64) -> Result<(), Errno> {
        let off = self.mem_offset(addr, 8)?;
        let end = off.checked_add(8).ok_or(Errno::Eio)?;
        let slice = self.mem.get_mut(off..end).ok_or(Errno::Eio)?;
        slice.copy_from_slice(&value.to_le_bytes());
        Ok(())
    }

    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u32(self.pid.0);
        match self.tracer {
            None => h.write_u32(0),
            Some(t) => {
                h.write_u32(1);
                h.write_u32(t.0);
            }
        }
        h.write_u32(u32::from(self.seized));
        self.state.write_hash(h);
        h.write_u32(self.pending_signal);
        h.write_u64(self.event_msg);
        h.write_u32(u32::from(self.syscall_trace));
        h.write_u32(u32::from(self.single_step));
        self.regs.write_hash(h);
        h.write_u64(self.mem_base.0);
        h.write_bytes(&self.mem);
    }
}

const fn validate_signal(signal: u32) -> Result<(), Errno> {
    if signal > MAX_SIGNAL {
        return Err(Errno::Eio);
    }
    Ok(())
}

/// Deterministic, fixed-capacity table tracking ptrace relationships, stop states,
/// register files, and bounded simulated tracee memory.
#[derive(Debug)]
pub struct PtraceTable<const MAX_PROCS: usize, const MEM_BYTES: usize> {
    slots: [Option<TraceeSlot<MEM_BYTES>>; MAX_PROCS],
    len: usize,
}

impl<const MAX_PROCS: usize, const MEM_BYTES: usize> Default for PtraceTable<MAX_PROCS, MEM_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROCS: usize, const MEM_BYTES: usize> PtraceTable<MAX_PROCS, MEM_BYTES> {
    /// Creates an empty fixed-capacity ptrace table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_PROCS],
            len: 0,
        }
    }

    /// Returns the number of registered processes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no processes are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum number of process slots.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_PROCS
    }

    fn find_slot_index(&self, pid: Pid) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(s) if s.pid == pid))
    }

    /// Registers a new running process with zeroed simulated memory.
    pub fn register_process(
        &mut self,
        pid: Pid,
        mem_base: VirtAddr,
        regs: RegSet,
    ) -> Result<(), Errno> {
        self.register_process_with_mem(pid, mem_base, &[], regs)
    }

    /// Registers a new running process and copies `initial_mem` into the start of
    /// its simulated memory window.
    pub fn register_process_with_mem(
        &mut self,
        pid: Pid,
        mem_base: VirtAddr,
        initial_mem: &[u8],
        regs: RegSet,
    ) -> Result<(), Errno> {
        if initial_mem.len() > MEM_BYTES {
            return Err(Errno::Eio);
        }
        if self.find_slot_index(pid).is_some() {
            return Err(Errno::Eexist);
        }
        for slot in &mut self.slots {
            if slot.is_none() {
                let mut entry = TraceeSlot::new(pid, mem_base, regs);
                if let Some(dst) = entry.mem.get_mut(..initial_mem.len()) {
                    dst.copy_from_slice(initial_mem);
                }
                *slot = Some(entry);
                self.len = self.len.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Enomem)
    }

    /// Queries the current lifecycle state of `pid`.
    pub fn state_of(&self, pid: Pid) -> Result<TraceeState, Errno> {
        let idx = self.find_slot_index(pid).ok_or(Errno::Esrch)?;
        let slot = self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Esrch)?;
        Ok(slot.state)
    }

    /// Queries the tracer currently attached to `pid`, if any.
    pub fn tracer_of(&self, pid: Pid) -> Result<Option<Pid>, Errno> {
        let idx = self.find_slot_index(pid).ok_or(Errno::Esrch)?;
        let slot = self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Esrch)?;
        Ok(slot.tracer)
    }

    /// Queries the pending injected signal queued for `pid` (0 if none).
    pub fn pending_signal_of(&self, pid: Pid) -> Result<u32, Errno> {
        let idx = self.find_slot_index(pid).ok_or(Errno::Esrch)?;
        let slot = self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Esrch)?;
        Ok(slot.pending_signal)
    }

    /// Transitions a traced process into `TraceeState::Stopped`.
    pub fn stop_tracee(&mut self, pid: Pid, reason: StopReason) -> Result<(), Errno> {
        let idx = self.find_slot_index(pid).ok_or(Errno::Esrch)?;
        let slot = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Esrch)?;
        if slot.tracer.is_none() {
            return Err(Errno::Eperm);
        }
        if matches!(slot.state, TraceeState::Exited { .. }) {
            return Err(Errno::Esrch);
        }
        if let StopReason::Event { msg, .. } = reason {
            slot.event_msg = msg;
        }
        if matches!(reason, StopReason::SingleStep) {
            slot.single_step = false;
        }
        slot.state = TraceeState::Stopped { stop: reason };
        Ok(())
    }

    /// Records process exit for `pid` and automatically detaches any tracees that
    /// were attached to `pid` as their tracer. Returns the number of detached tracees.
    pub fn deliver_exit(&mut self, pid: Pid, exit_code: i32) -> Result<usize, Errno> {
        let idx = self.find_slot_index(pid).ok_or(Errno::Esrch)?;
        {
            let target = self
                .slots
                .get_mut(idx)
                .and_then(Option::as_mut)
                .ok_or(Errno::Esrch)?;
            if target.tracer.is_some() {
                target.event_msg = u64::from(exit_code.cast_unsigned());
            }
            target.tracer = None;
            target.seized = false;
            target.syscall_trace = false;
            target.single_step = false;
            target.state = TraceeState::Exited { code: exit_code };
        }
        Ok(self.detach_tracees_of(pid))
    }

    /// Removes `pid` from the table after detaching any tracees it was tracing.
    /// Returns the number of detached tracees.
    pub fn remove_process(&mut self, pid: Pid) -> Result<usize, Errno> {
        let idx = self.find_slot_index(pid).ok_or(Errno::Esrch)?;
        if let Some(slot) = self.slots.get_mut(idx) {
            *slot = None;
            self.len = self.len.saturating_sub(1);
        }
        Ok(self.detach_tracees_of(pid))
    }

    fn detach_tracees_of(&mut self, tracer: Pid) -> usize {
        let mut detached = 0usize;
        for entry in self.slots.iter_mut().flatten() {
            if entry.tracer == Some(tracer) {
                entry.detach();
                detached = detached.saturating_add(1);
            }
        }
        detached
    }

    /// Executes a `ptrace(2)` request issued by `tracer` against `target`.
    pub fn ptrace(
        &mut self,
        tracer: Pid,
        target: Pid,
        req: PtraceRequest,
    ) -> Result<PtraceResponse, Errno> {
        let tracer_idx = self.find_slot_index(tracer).ok_or(Errno::Esrch)?;
        let tracer_state = self
            .slots
            .get(tracer_idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Esrch)?
            .state;
        if matches!(tracer_state, TraceeState::Exited { .. }) {
            return Err(Errno::Esrch);
        }

        let target_idx = self.find_slot_index(target).ok_or(Errno::Esrch)?;
        match req {
            PtraceRequest::Attach | PtraceRequest::Seize => {
                if tracer == target {
                    return Err(Errno::Eperm);
                }
                let slot = self
                    .slots
                    .get_mut(target_idx)
                    .and_then(Option::as_mut)
                    .ok_or(Errno::Esrch)?;
                if matches!(slot.state, TraceeState::Exited { .. }) {
                    return Err(Errno::Esrch);
                }
                if slot.tracer.is_some() {
                    return Err(Errno::Ebusy);
                }
                slot.tracer = Some(tracer);
                slot.event_msg = 0;
                if matches!(req, PtraceRequest::Attach) {
                    slot.seized = false;
                    slot.state = TraceeState::Stopped {
                        stop: StopReason::Signal(SIGSTOP),
                    };
                } else {
                    slot.seized = true;
                }
                Ok(PtraceResponse::Ok)
            }
            _ => {
                let slot = self
                    .slots
                    .get_mut(target_idx)
                    .and_then(Option::as_mut)
                    .ok_or(Errno::Esrch)?;
                if slot.tracer != Some(tracer) {
                    return Err(Errno::Eperm);
                }
                if !matches!(slot.state, TraceeState::Stopped { .. }) {
                    return Err(Errno::Eperm);
                }
                apply_stopped_request(slot, req)
            }
        }
    }

    /// Computes a deterministic, insertion-order-independent FNV-1a 64-bit hash
    /// of the entire ptrace table state (ordered strictly by ascending `Pid`).
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(u64::try_from(self.len).unwrap_or(u64::MAX));

        let mut last_pid: Option<u32> = None;
        loop {
            let mut next_slot: Option<&TraceeSlot<MEM_BYTES>> = None;
            for slot in self.slots.iter().flatten() {
                let after_last = match last_pid {
                    None => true,
                    Some(prev) => slot.pid.0 > prev,
                };
                if after_last {
                    let take = match next_slot {
                        None => true,
                        Some(best) => slot.pid.0 < best.pid.0,
                    };
                    if take {
                        next_slot = Some(slot);
                    }
                }
            }
            let Some(slot) = next_slot else {
                break;
            };
            slot.write_hash(&mut h);
            last_pid = Some(slot.pid.0);
        }

        h.finish()
    }
}

fn apply_stopped_request<const MEM_BYTES: usize>(
    slot: &mut TraceeSlot<MEM_BYTES>,
    req: PtraceRequest,
) -> Result<PtraceResponse, Errno> {
    match req {
        PtraceRequest::Attach | PtraceRequest::Seize => Err(Errno::Ebusy),
        PtraceRequest::Detach { signal } => {
            validate_signal(signal)?;
            slot.pending_signal = signal;
            slot.detach();
            Ok(PtraceResponse::Ok)
        }
        PtraceRequest::Cont { signal } => {
            validate_signal(signal)?;
            slot.pending_signal = signal;
            slot.syscall_trace = false;
            slot.single_step = false;
            slot.state = TraceeState::Running;
            Ok(PtraceResponse::Ok)
        }
        PtraceRequest::SingleStep { signal } => {
            validate_signal(signal)?;
            slot.pending_signal = signal;
            slot.syscall_trace = false;
            slot.single_step = true;
            slot.state = TraceeState::Running;
            Ok(PtraceResponse::Ok)
        }
        PtraceRequest::Syscall { signal } => {
            validate_signal(signal)?;
            slot.pending_signal = signal;
            slot.syscall_trace = true;
            slot.single_step = false;
            slot.state = TraceeState::Running;
            Ok(PtraceResponse::Ok)
        }
        PtraceRequest::PeekData { addr } => Ok(PtraceResponse::Word(slot.peek_u64(addr)?)),
        PtraceRequest::PokeData { addr, value } => {
            slot.poke_u64(addr, value)?;
            Ok(PtraceResponse::Ok)
        }
        PtraceRequest::GetRegs => Ok(PtraceResponse::Regs(slot.regs)),
        PtraceRequest::SetRegs(regs) => {
            slot.regs = regs;
            Ok(PtraceResponse::Ok)
        }
        PtraceRequest::GetEventMsg => Ok(PtraceResponse::EventMsg(slot.event_msg)),
    }
}
