#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, Pid, VirtAddr};

/// Number of slots in the standard POSIX signal table (signals `1..=31`).
pub const NUM_SIGNALS: usize = 32;

/// Fixed capacity of each process's pending signal queue.
pub const MAX_PENDING_SIGNALS: usize = 32;

/// Maximum number of processes tracked by a [`SignalTable`].
pub const MAX_PROCESSES: usize = 16;

/// `sa_flags`: restart interrupted syscalls where supported.
pub const SA_RESTART: u64 = 0x1000_0000;

/// `sa_flags`: do not block the signal itself while its handler runs.
pub const SA_NODEFER: u64 = 0x4000_0000;

/// `sa_flags`: reset disposition to `SIG_DFL` upon entry to the handler.
pub const SA_RESETHAND: u64 = 0x8000_0000;

/// `sa_flags`: invoke the handler on an alternate signal stack.
pub const SA_ONSTACK: u64 = 0x0800_0000;

/// Bitmask covering valid standard POSIX signals `1..=31` (bits `0..=30`).
const STANDARD_SIGNAL_MASK: u64 = 0x7FFF_FFFF;

/// Default kernel action for a signal when its disposition is [`SigDisposition::Default`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum DefaultAction {
    /// Terminate the process.
    Terminate,
    /// Terminate the process and request a core dump.
    CoreDump,
    /// Ignore and discard the signal.
    Ignore,
    /// Stop (suspend) the process.
    Stop,
    /// Continue the process if currently stopped.
    Continue,
}

/// Standard Linux/POSIX signal numbers (`1..=31`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Signal {
    Sighup = 1,
    Sigint = 2,
    Sigquit = 3,
    Sigill = 4,
    Sigtrap = 5,
    Sigabrt = 6,
    Sigbus = 7,
    Sigfpe = 8,
    Sigkill = 9,
    Sigusr1 = 10,
    Sigsegv = 11,
    Sigusr2 = 12,
    Sigpipe = 13,
    Sigalrm = 14,
    Sigterm = 15,
    Sigstkflt = 16,
    Sigchld = 17,
    Sigcont = 18,
    Sigstop = 19,
    Sigtstp = 20,
    Sigttin = 21,
    Sigttou = 22,
    Sigurg = 23,
    Sigxcpu = 24,
    Sigxfsz = 25,
    Sigvtalrm = 26,
    Sigprof = 27,
    Sigwinch = 28,
    Sigio = 29,
    Sigpwr = 30,
    Sigsys = 31,
}

impl Signal {
    /// Converts a raw Linux signal number (`1..=31`) into a typed [`Signal`].
    pub const fn from_num(num: u32) -> Result<Self, Errno> {
        match num {
            1 => Ok(Self::Sighup),
            2 => Ok(Self::Sigint),
            3 => Ok(Self::Sigquit),
            4 => Ok(Self::Sigill),
            5 => Ok(Self::Sigtrap),
            6 => Ok(Self::Sigabrt),
            7 => Ok(Self::Sigbus),
            8 => Ok(Self::Sigfpe),
            9 => Ok(Self::Sigkill),
            10 => Ok(Self::Sigusr1),
            11 => Ok(Self::Sigsegv),
            12 => Ok(Self::Sigusr2),
            13 => Ok(Self::Sigpipe),
            14 => Ok(Self::Sigalrm),
            15 => Ok(Self::Sigterm),
            16 => Ok(Self::Sigstkflt),
            17 => Ok(Self::Sigchld),
            18 => Ok(Self::Sigcont),
            19 => Ok(Self::Sigstop),
            20 => Ok(Self::Sigtstp),
            21 => Ok(Self::Sigttin),
            22 => Ok(Self::Sigttou),
            23 => Ok(Self::Sigurg),
            24 => Ok(Self::Sigxcpu),
            25 => Ok(Self::Sigxfsz),
            26 => Ok(Self::Sigvtalrm),
            27 => Ok(Self::Sigprof),
            28 => Ok(Self::Sigwinch),
            29 => Ok(Self::Sigio),
            30 => Ok(Self::Sigpwr),
            31 => Ok(Self::Sigsys),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the numeric POSIX/Linux signal number (`1..=31`).
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Returns the zero-based table index (`0..=30`).
    #[must_use]
    pub const fn as_index(self) -> usize {
        (self as usize).saturating_sub(1)
    }

    /// Returns the single-bit representation of this signal inside a [`SigSet`].
    #[must_use]
    pub const fn bit(self) -> u64 {
        let shift = self.as_u32().saturating_sub(1);
        match 1u64.checked_shl(shift) {
            Some(mask) => mask,
            None => 0,
        }
    }

    /// Returns `true` for signals that can never be caught, blocked, or ignored (`SIGKILL`, `SIGSTOP`).
    #[must_use]
    pub const fn is_uncatchable(self) -> bool {
        matches!(self, Self::Sigkill | Self::Sigstop)
    }

    /// Returns the POSIX/Linux default action for this signal.
    #[must_use]
    pub const fn default_action(self) -> DefaultAction {
        match self {
            Self::Sigchld | Self::Sigurg | Self::Sigwinch => DefaultAction::Ignore,
            Self::Sigcont => DefaultAction::Continue,
            Self::Sigstop | Self::Sigtstp | Self::Sigttin | Self::Sigttou => DefaultAction::Stop,
            Self::Sigquit
            | Self::Sigill
            | Self::Sigtrap
            | Self::Sigabrt
            | Self::Sigbus
            | Self::Sigfpe
            | Self::Sigsegv
            | Self::Sigxcpu
            | Self::Sigxfsz
            | Self::Sigsys => DefaultAction::CoreDump,
            Self::Sighup
            | Self::Sigint
            | Self::Sigkill
            | Self::Sigusr1
            | Self::Sigusr2
            | Self::Sigpipe
            | Self::Sigalrm
            | Self::Sigterm
            | Self::Sigstkflt
            | Self::Sigvtalrm
            | Self::Sigprof
            | Self::Sigio
            | Self::Sigpwr => DefaultAction::Terminate,
        }
    }
}

/// Deterministic `sigset_t` bitmask covering standard signals `1..=31`.
/// Bit `n - 1` corresponds to signal number `n`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct SigSet(u64);

impl SigSet {
    pub const EMPTY: Self = Self(0);
    pub const ALL_STANDARD: Self = Self(STANDARD_SIGNAL_MASK);
    pub const UNCATCHABLE: Self = Self(Signal::Sigkill.bit() | Signal::Sigstop.bit());

    #[must_use]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// Constructs a `SigSet` from raw bits, masking out reserved/unsupported bits.
    #[must_use]
    pub const fn from_raw(bits: u64) -> Self {
        Self(bits & STANDARD_SIGNAL_MASK)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }

    #[must_use]
    pub const fn contains(self, sig: Signal) -> bool {
        (self.0 & sig.bit()) != 0
    }

    pub fn insert(&mut self, sig: Signal) {
        self.0 |= sig.bit();
    }

    pub fn remove(&mut self, sig: Signal) {
        self.0 &= !sig.bit();
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & STANDARD_SIGNAL_MASK)
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Removes uncatchable signals (`SIGKILL`, `SIGSTOP`) from this mask.
    pub fn strip_uncatchable(&mut self) {
        self.0 &= !Self::UNCATCHABLE.0;
    }

    /// Returns the lowest-numbered signal present in the set (canonical delivery order).
    #[must_use]
    pub fn lowest(self) -> Option<Signal> {
        let masked = self.0 & STANDARD_SIGNAL_MASK;
        if masked == 0 {
            return None;
        }
        let sig_num = masked.trailing_zeros().checked_add(1)?;
        Signal::from_num(sig_num).ok()
    }
}

/// `sigprocmask` operation selector matching Linux UAPI constants.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum SigHow {
    Block = 0,
    Unblock = 1,
    SetMask = 2,
}

impl SigHow {
    pub const fn from_raw(raw: i32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Block),
            1 => Ok(Self::Unblock),
            2 => Ok(Self::SetMask),
            _ => Err(Errno::Einval),
        }
    }
}

/// Signal disposition matching `SIG_DFL`, `SIG_IGN`, or a user handler address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub enum SigDisposition {
    #[default]
    Default,
    Ignore,
    Handler(VirtAddr),
}

/// Per-signal configuration (`struct sigaction`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SigAction {
    pub disposition: SigDisposition,
    pub mask: SigSet,
    pub flags: u64,
}

impl Default for SigAction {
    fn default() -> Self {
        Self::new_default()
    }
}

impl SigAction {
    #[must_use]
    pub const fn new_default() -> Self {
        Self {
            disposition: SigDisposition::Default,
            mask: SigSet::EMPTY,
            flags: 0,
        }
    }

    /// Constructs a validated [`SigAction`], rejecting null handler addresses and stripping uncatchable bits.
    pub fn new(disposition: SigDisposition, mut mask: SigSet, flags: u64) -> Result<Self, Errno> {
        if matches!(disposition, SigDisposition::Handler(VirtAddr(0))) {
            return Err(Errno::Einval);
        }
        mask.strip_uncatchable();
        Ok(Self {
            disposition,
            mask,
            flags,
        })
    }
}

/// Per-process table of signal dispositions indexed by [`Signal::as_index`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigActionTable {
    entries: [SigAction; NUM_SIGNALS],
}

impl Default for SigActionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SigActionTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { SigAction::new_default() }; NUM_SIGNALS],
        }
    }

    #[must_use]
    pub fn get(&self, sig: Signal) -> SigAction {
        self.entries
            .get(sig.as_index())
            .copied()
            .unwrap_or_else(SigAction::new_default)
    }

    /// Updates the disposition for `sig`, enforcing uncatchable `SIGKILL`/`SIGSTOP` invariants.
    /// Returns the previous [`SigAction`].
    pub fn set(&mut self, sig: Signal, mut action: SigAction) -> Result<SigAction, Errno> {
        if sig.is_uncatchable() {
            return Err(Errno::Einval);
        }
        if matches!(action.disposition, SigDisposition::Handler(VirtAddr(0))) {
            return Err(Errno::Einval);
        }
        action.mask.strip_uncatchable();
        let slot = self.entries.get_mut(sig.as_index()).ok_or(Errno::Einval)?;
        let prev = *slot;
        *slot = action;
        Ok(prev)
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for sig_num in 1..=31u32 {
            let sig = Signal::from_num(sig_num)?;
            let action = self.get(sig);
            if sig.is_uncatchable() && action.disposition != SigDisposition::Default {
                return Err(Errno::Einval);
            }
            if matches!(action.disposition, SigDisposition::Handler(VirtAddr(0))) {
                return Err(Errno::Einval);
            }
            if action.mask.contains(Signal::Sigkill) || action.mask.contains(Signal::Sigstop) {
                return Err(Errno::Einval);
            }
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        for sig_num in 1..=31u32 {
            if let Ok(sig) = Signal::from_num(sig_num) {
                let act = self.get(sig);
                match act.disposition {
                    SigDisposition::Default => {
                        hasher.write_u32(0);
                        hasher.write_u64(0);
                    }
                    SigDisposition::Ignore => {
                        hasher.write_u32(1);
                        hasher.write_u64(0);
                    }
                    SigDisposition::Handler(addr) => {
                        hasher.write_u32(2);
                        hasher.write_u64(addr.0);
                    }
                }
                hasher.write_u64(act.mask.raw());
                hasher.write_u64(act.flags);
            }
        }
    }
}

/// A queued pending signal entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PendingSignal {
    pub signal: Signal,
    pub sender: Pid,
    pub seq: u64,
}

/// Fixed-capacity per-process pending signal queue.
/// Standard POSIX signals coalesce: at most one entry per signal number is queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingQueue {
    entries: [Option<PendingSignal>; MAX_PENDING_SIGNALS],
    len: usize,
    mask: SigSet,
}

impl Default for PendingQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingQueue {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_PENDING_SIGNALS],
            len: 0,
            mask: SigSet::EMPTY,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_PENDING_SIGNALS
    }

    #[must_use]
    pub const fn mask(&self) -> SigSet {
        self.mask
    }

    #[must_use]
    pub const fn contains(&self, sig: Signal) -> bool {
        self.mask.contains(sig)
    }

    /// Enqueues `sig`. Returns `Ok(false)` if already pending (standard signal coalescing),
    /// `Ok(true)` if newly queued, or `Err(Errno::Eagain)` if the queue is full.
    pub fn enqueue(&mut self, sig: Signal, sender: Pid, seq: u64) -> Result<bool, Errno> {
        if self.mask.contains(sig) {
            return Ok(false);
        }
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(PendingSignal {
                    signal: sig,
                    sender,
                    seq,
                });
                self.mask.insert(sig);
                self.len = self.len.saturating_add(1);
                return Ok(true);
            }
        }
        Err(Errno::Eagain)
    }

    /// Removes and returns the lowest-numbered unblocked pending signal (canonical delivery order).
    pub fn dequeue_lowest(&mut self, blocked: SigSet) -> Option<PendingSignal> {
        let mut effective_blocked = blocked;
        effective_blocked.strip_uncatchable();
        let deliverable = self.mask.difference(effective_blocked);
        let sig = deliverable.lowest()?;
        self.remove(sig)
    }

    /// Removes a specific pending signal from the queue, if present.
    pub fn remove(&mut self, sig: Signal) -> Option<PendingSignal> {
        if !self.mask.contains(sig) {
            return None;
        }
        for slot in &mut self.entries {
            if slot.as_ref().is_some_and(|item| item.signal == sig) {
                self.mask.remove(sig);
                self.len = self.len.saturating_sub(1);
                return slot.take();
            }
        }
        None
    }

    pub fn clear(&mut self) {
        self.entries.fill(None);
        self.len = 0;
        self.mask = SigSet::EMPTY;
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut count: usize = 0;
        let mut recomputed = SigSet::EMPTY;
        for entry in self.entries.iter().flatten() {
            if recomputed.contains(entry.signal) {
                return Err(Errno::Einval);
            }
            recomputed.insert(entry.signal);
            count = count.saturating_add(1);
        }
        if count != self.len || recomputed != self.mask {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));
        hasher.write_u64(self.mask.raw());
        // Canonical signal-number order ensures state hash is independent of internal slot layout.
        for sig_num in 1..=31u32 {
            let Ok(sig) = Signal::from_num(sig_num) else {
                continue;
            };
            if self.mask.contains(sig) {
                for entry in self.entries.iter().flatten() {
                    if entry.signal == sig {
                        hasher.write_u32(entry.signal.as_u32());
                        hasher.write_u32(entry.sender.0);
                        hasher.write_u64(entry.seq);
                    }
                }
            }
        }
    }
}

/// Outcome of delivering the next pending unblocked signal to a process.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum DeliveryOutcome {
    None,
    Ignored {
        signal: Signal,
        sender: Pid,
    },
    Default {
        signal: Signal,
        action: DefaultAction,
        sender: Pid,
    },
    InvokeHandler {
        signal: Signal,
        handler: VirtAddr,
        sender: Pid,
        saved_mask: SigSet,
    },
}

/// Per-process POSIX signal state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSignals {
    pub pid: Pid,
    pub blocked: SigSet,
    pub actions: SigActionTable,
    pub pending: PendingQueue,
    pub stopped: bool,
    pub terminated_by: Option<Signal>,
}

impl ProcessSignals {
    #[must_use]
    pub const fn new(pid: Pid) -> Self {
        Self {
            pid,
            blocked: SigSet::EMPTY,
            actions: SigActionTable::new(),
            pending: PendingQueue::new(),
            stopped: false,
            terminated_by: None,
        }
    }

    /// Reads and optionally replaces the disposition for `sig`, enforcing uncatchable invariants.
    pub fn sigaction(&mut self, sig: Signal, new_act: Option<SigAction>) -> Result<SigAction, Errno> {
        match new_act {
            Some(act) => self.actions.set(sig, act),
            None => Ok(self.actions.get(sig)),
        }
    }

    /// Reads and optionally updates the blocked signal mask, returning the previous mask.
    /// `SIGKILL` and `SIGSTOP` are always stripped from the resulting mask.
    pub fn sigprocmask(&mut self, how: SigHow, set: Option<SigSet>) -> Result<SigSet, Errno> {
        let prev = self.blocked;
        if let Some(mut delta) = set {
            delta.strip_uncatchable();
            self.blocked = match how {
                SigHow::Block => self.blocked.union(delta),
                SigHow::Unblock => self.blocked.difference(delta),
                SigHow::SetMask => delta,
            };
            self.blocked.strip_uncatchable();
        }
        Ok(prev)
    }

    /// Enqueues a signal for this process.
    /// Ignored signals (other than `SIGCONT` and uncatchable signals) are discarded immediately.
    pub fn enqueue(&mut self, sig: Signal, sender: Pid, seq: u64) -> Result<bool, Errno> {
        if sig.is_uncatchable() {
            return self.pending.enqueue(sig, sender, seq);
        }

        if sig == Signal::Sigcont {
            self.stopped = false;
            let _ = self.pending.remove(Signal::Sigstop);
            let _ = self.pending.remove(Signal::Sigtstp);
            let _ = self.pending.remove(Signal::Sigttin);
            let _ = self.pending.remove(Signal::Sigttou);
        }

        let act = self.actions.get(sig);
        let is_ignored = matches!(act.disposition, SigDisposition::Ignore)
            || (matches!(act.disposition, SigDisposition::Default)
                && sig.default_action() == DefaultAction::Ignore);
        if is_ignored && !self.blocked.contains(sig) {
            return Ok(false);
        }

        self.pending.enqueue(sig, sender, seq)
    }

    /// Delivers the lowest-numbered unblocked pending signal and updates process state.
    pub fn deliver_next(&mut self) -> DeliveryOutcome {
        let Some(item) = self.pending.dequeue_lowest(self.blocked) else {
            return DeliveryOutcome::None;
        };

        let sig = item.signal;
        if sig.is_uncatchable() {
            let action = sig.default_action();
            match action {
                DefaultAction::Terminate | DefaultAction::CoreDump => {
                    self.terminated_by = Some(sig);
                }
                DefaultAction::Stop => {
                    self.stopped = true;
                }
                DefaultAction::Ignore | DefaultAction::Continue => {}
            }
            return DeliveryOutcome::Default {
                signal: sig,
                action,
                sender: item.sender,
            };
        }

        let act = self.actions.get(sig);
        match act.disposition {
            SigDisposition::Ignore => DeliveryOutcome::Ignored {
                signal: sig,
                sender: item.sender,
            },
            SigDisposition::Default => {
                let action = sig.default_action();
                match action {
                    DefaultAction::Terminate | DefaultAction::CoreDump => {
                        self.terminated_by = Some(sig);
                    }
                    DefaultAction::Stop => {
                        self.stopped = true;
                    }
                    DefaultAction::Continue => {
                        self.stopped = false;
                    }
                    DefaultAction::Ignore => {}
                }
                DeliveryOutcome::Default {
                    signal: sig,
                    action,
                    sender: item.sender,
                }
            }
            SigDisposition::Handler(handler) => {
                let saved_mask = self.blocked;
                let mut next_mask = self.blocked.union(act.mask);
                if (act.flags & SA_NODEFER) == 0 {
                    next_mask.insert(sig);
                }
                next_mask.strip_uncatchable();
                self.blocked = next_mask;

                if (act.flags & SA_RESETHAND) != 0 {
                    let _ = self.actions.set(sig, SigAction::new_default());
                }

                DeliveryOutcome::InvokeHandler {
                    signal: sig,
                    handler,
                    sender: item.sender,
                    saved_mask,
                }
            }
        }
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.blocked.contains(Signal::Sigkill) || self.blocked.contains(Signal::Sigstop) {
            return Err(Errno::Einval);
        }
        self.actions.verify_invariants()?;
        self.pending.verify_invariants()?;
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.pid.0);
        hasher.write_u64(self.blocked.raw());
        hasher.write_u32(u32::from(self.stopped));
        match self.terminated_by {
            Some(sig) => {
                hasher.write_u32(1);
                hasher.write_u32(sig.as_u32());
            }
            None => {
                hasher.write_u32(0);
                hasher.write_u32(0);
            }
        }
        self.actions.hash_state(hasher);
        self.pending.hash_state(hasher);
    }
}

/// Deterministic kernel-wide signal subsystem managing up to [`MAX_PROCESSES`] processes.
#[derive(Debug)]
pub struct SignalTable {
    processes: Arena<ProcessSignals, MAX_PROCESSES>,
    next_seq: u64,
}

impl Default for SignalTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            processes: Arena::new(),
            next_seq: 1,
        }
    }

    pub fn register_process(&mut self, pid: Pid) -> Result<GenId<ProcessSignals>, Errno> {
        if self.find_id(pid).is_some() {
            return Err(Errno::Eexist);
        }
        self.processes.insert(ProcessSignals::new(pid))
    }

    pub fn unregister_process(&mut self, pid: Pid) -> Result<(), Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let _ = self.processes.remove(id);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, pid: Pid) -> Option<&ProcessSignals> {
        let id = self.find_id(pid)?;
        self.processes.get(id)
    }

    fn find_id(&self, pid: Pid) -> Option<GenId<ProcessSignals>> {
        self.processes
            .iter()
            .find(|(_, proc_sig)| proc_sig.pid == pid)
            .map(|(id, _)| id)
    }

    /// Sends `sig` from `sender` to `target` (POSIX `kill`).
    pub fn kill(&mut self, target: Pid, sig: Signal, sender: Pid) -> Result<bool, Errno> {
        let id = self.find_id(target).ok_or(Errno::Esrch)?;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        proc_sig.enqueue(sig, sender, seq)
    }

    /// Sends raw signal number `sig_num` from `sender` to `target`.
    pub fn kill_by_num(&mut self, target: Pid, sig_num: u32, sender: Pid) -> Result<bool, Errno> {
        let sig = Signal::from_num(sig_num)?;
        self.kill(target, sig, sender)
    }

    /// Reads and optionally sets `sigaction` for `pid`.
    pub fn sigaction(
        &mut self,
        pid: Pid,
        sig: Signal,
        new_act: Option<SigAction>,
    ) -> Result<SigAction, Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        proc_sig.sigaction(sig, new_act)
    }

    /// Reads and optionally updates `sigprocmask` for `pid`, returning the previous mask.
    pub fn sigprocmask(
        &mut self,
        pid: Pid,
        how: SigHow,
        set: Option<SigSet>,
    ) -> Result<SigSet, Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        proc_sig.sigprocmask(how, set)
    }

    /// Delivers the lowest-numbered unblocked pending signal for `pid`.
    pub fn deliver_next(&mut self, pid: Pid) -> Result<DeliveryOutcome, Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        Ok(proc_sig.deliver_next())
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (idx, (id, proc_sig)) in self.processes.iter().enumerate() {
            proc_sig.verify_invariants()?;
            for (other_idx, (other_id, other_proc)) in self.processes.iter().enumerate() {
                if idx != other_idx && (id == other_id || proc_sig.pid == other_proc.pid) {
                    return Err(Errno::Einval);
                }
            }
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.next_seq);
        hasher.write_u32(u32::try_from(self.processes.len()).unwrap_or(0));
        for (_id, proc_sig) in self.processes.iter() {
            proc_sig.hash_state(hasher);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncatchable_signals_cannot_be_caught_ignored_or_blocked() {
        let mut table = SignalTable::new();
        let pid = Pid(1);
        assert!(table.register_process(pid).is_ok());

        let handler = SigAction::new(
            SigDisposition::Handler(VirtAddr(0x401000)),
            SigSet::EMPTY,
            0,
        );
        assert!(handler.is_ok());
        if let Ok(act) = handler {
            assert_eq!(table.sigaction(pid, Signal::Sigkill, Some(act)), Err(Errno::Einval));
            assert_eq!(table.sigaction(pid, Signal::Sigstop, Some(act)), Err(Errno::Einval));
        }

        let ignore = SigAction::new(SigDisposition::Ignore, SigSet::EMPTY, 0);
        assert!(ignore.is_ok());
        if let Ok(act) = ignore {
            assert_eq!(table.sigaction(pid, Signal::Sigkill, Some(act)), Err(Errno::Einval));
            assert_eq!(table.sigaction(pid, Signal::Sigstop, Some(act)), Err(Errno::Einval));
        }

        let prev = table.sigprocmask(pid, SigHow::SetMask, Some(SigSet::ALL_STANDARD));
        assert_eq!(prev, Ok(SigSet::EMPTY));
        if let Some(proc_sig) = table.get(pid) {
            assert!(!proc_sig.blocked.contains(Signal::Sigkill));
            assert!(!proc_sig.blocked.contains(Signal::Sigstop));
            assert!(proc_sig.blocked.contains(Signal::Sigterm));
        } else {
            panic!("expected process signal state for pid");
        }

        assert_eq!(table.kill(pid, Signal::Sigkill, Pid(2)), Ok(true));
        assert_eq!(
            table.deliver_next(pid),
            Ok(DeliveryOutcome::Default {
                signal: Signal::Sigkill,
                action: DefaultAction::Terminate,
                sender: Pid(2),
            })
        );
        assert_eq!(table.verify_invariants(), Ok(()));
    }

    #[test]
    fn canonical_lowest_signal_number_delivery_order() {
        let mut table = SignalTable::new();
        let pid = Pid(10);
        assert!(table.register_process(pid).is_ok());

        // Enqueue out of order: SIGTERM (15), SIGINT (2), SIGUSR1 (10).
        assert_eq!(table.kill(pid, Signal::Sigterm, Pid(1)), Ok(true));
        assert_eq!(table.kill(pid, Signal::Sigint, Pid(1)), Ok(true));
        assert_eq!(table.kill(pid, Signal::Sigusr1, Pid(1)), Ok(true));
        // Duplicate standard signal coalesces.
        assert_eq!(table.kill(pid, Signal::Sigint, Pid(9)), Ok(false));

        assert_eq!(
            table.deliver_next(pid),
            Ok(DeliveryOutcome::Default {
                signal: Signal::Sigint,
                action: DefaultAction::Terminate,
                sender: Pid(1),
            })
        );
        assert_eq!(
            table.deliver_next(pid),
            Ok(DeliveryOutcome::Default {
                signal: Signal::Sigusr1,
                action: DefaultAction::Terminate,
                sender: Pid(1),
            })
        );
        assert_eq!(
            table.deliver_next(pid),
            Ok(DeliveryOutcome::Default {
                signal: Signal::Sigterm,
                action: DefaultAction::Terminate,
                sender: Pid(1),
            })
        );
        assert_eq!(table.deliver_next(pid), Ok(DeliveryOutcome::None));
        assert_eq!(table.verify_invariants(), Ok(()));
    }

    #[test]
    fn handler_mask_and_resethand_semantics() {
        let mut table = SignalTable::new();
        let pid = Pid(3);
        assert!(table.register_process(pid).is_ok());

        let mut handler_mask = SigSet::EMPTY;
        handler_mask.insert(Signal::Sigusr2);
        handler_mask.insert(Signal::Sigkill); // must be stripped
        let act_res = SigAction::new(
            SigDisposition::Handler(VirtAddr(0x5000)),
            handler_mask,
            SA_RESETHAND,
        );
        assert!(act_res.is_ok());
        if let Ok(act) = act_res {
            assert!(!act.mask.contains(Signal::Sigkill));
            assert!(table.sigaction(pid, Signal::Sigusr1, Some(act)).is_ok());
        }

        assert_eq!(table.kill(pid, Signal::Sigusr1, Pid(7)), Ok(true));
        assert_eq!(
            table.deliver_next(pid),
            Ok(DeliveryOutcome::InvokeHandler {
                signal: Signal::Sigusr1,
                handler: VirtAddr(0x5000),
                sender: Pid(7),
                saved_mask: SigSet::EMPTY,
            })
        );

        if let Some(proc_sig) = table.get(pid) {
            assert!(proc_sig.blocked.contains(Signal::Sigusr1));
            assert!(proc_sig.blocked.contains(Signal::Sigusr2));
            assert!(!proc_sig.blocked.contains(Signal::Sigkill));
            assert_eq!(
                proc_sig.actions.get(Signal::Sigusr1).disposition,
                SigDisposition::Default
            );
        } else {
            panic!("expected process signal state for pid");
        }
        assert_eq!(table.verify_invariants(), Ok(()));
    }

    #[test]
    fn deterministic_state_hash_matches_identical_runs() {
        let mut a = SignalTable::new();
        let mut b = SignalTable::new();
        let pid = Pid(5);

        assert!(a.register_process(pid).is_ok());
        assert!(b.register_process(pid).is_ok());
        assert_eq!(a.kill(pid, Signal::Sigusr2, Pid(1)), Ok(true));
        assert_eq!(a.kill(pid, Signal::Sigusr1, Pid(2)), Ok(true));
        assert_eq!(b.kill(pid, Signal::Sigusr2, Pid(1)), Ok(true));
        assert_eq!(b.kill(pid, Signal::Sigusr1, Pid(2)), Ok(true));

        let mut ha = DeterministicHasher::new();
        let mut hb = DeterministicHasher::new();
        a.hash_state(&mut ha);
        b.hash_state(&mut hb);
        assert_eq!(ha.finish(), hb.finish());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_signal_from_num_and_bit_invariants() {
        let num: u32 = kani::any();
        match Signal::from_num(num) {
            Ok(sig) => {
                kani::assert(num >= 1 && num <= 31, "valid signal number must be in 1..=31");
                kani::assert(sig.as_u32() == num, "Signal round-trip must preserve number");
                kani::assert(
                    sig.as_index() == (num - 1) as usize && sig.as_index() < NUM_SIGNALS,
                    "Signal index must be in 0..NUM_SIGNALS",
                );
                let expected_bit = 1u64 << (num - 1);
                kani::assert(sig.bit() == expected_bit, "Signal bit must equal 1 << (num - 1)");
                kani::assert(
                    (sig.bit() & STANDARD_SIGNAL_MASK) == sig.bit(),
                    "Signal bit must lie within STANDARD_SIGNAL_MASK",
                );
                kani::assert(
                    sig.is_uncatchable() == (num == 9 || num == 19),
                    "only SIGKILL (9) and SIGSTOP (19) may be uncatchable",
                );
                kani::assert(
                    !SigSet::EMPTY.contains(sig),
                    "EMPTY sigset must not contain any signal",
                );
                kani::assert(
                    SigSet::ALL_STANDARD.contains(sig),
                    "ALL_STANDARD sigset must contain every valid signal",
                );
            }
            Err(err) => {
                kani::assert(err == Errno::Einval, "invalid signal number must return Einval");
                kani::assert(
                    num == 0 || num > 31,
                    "from_num must only reject numbers outside 1..=31",
                );
            }
        }
    }

    #[kani::proof]
    fn proof_sigset_bitset_algebra_and_lowest() {
        let raw_a: u64 = kani::any();
        let raw_b: u64 = kani::any();
        let sig_num: u32 = kani::any();
        kani::assume(sig_num >= 1 && sig_num <= 31);
        let Ok(sig) = Signal::from_num(sig_num) else {
            return;
        };

        let mut a = SigSet::from_raw(raw_a);
        let b = SigSet::from_raw(raw_b);
        kani::assert(
            (a.raw() & !STANDARD_SIGNAL_MASK) == 0,
            "SigSet::from_raw must mask reserved bits",
        );
        kani::assert(a.is_empty() == (a.len() == 0), "is_empty must agree with len == 0");

        let u = a.union(b);
        let inter = a.intersection(b);
        let diff = a.difference(b);
        kani::assert(u.raw() == ((a.raw() | b.raw()) & STANDARD_SIGNAL_MASK), "union mismatch");
        kani::assert(inter.raw() == (a.raw() & b.raw()), "intersection mismatch");
        kani::assert(diff.raw() == (a.raw() & !b.raw()), "difference mismatch");

        if let Some(lo) = a.lowest() {
            kani::assert(a.contains(lo), "lowest signal must be present in set");
            kani::assert(
                (a.raw() & (lo.bit() - 1)) == 0,
                "no signal smaller than lowest may be set",
            );
        } else {
            kani::assert(a.is_empty(), "lowest() == None iff set is empty");
        }

        let was_present = a.contains(sig);
        let len_before = a.len();
        a.insert(sig);
        kani::assert(a.contains(sig), "insert must set signal bit");
        kani::assert(
            a.len() == if was_present { len_before } else { len_before + 1 },
            "insert len transition mismatch",
        );

        a.remove(sig);
        kani::assert(!a.contains(sig), "remove must clear signal bit");
        kani::assert(
            a.len() == if was_present { len_before - 1 } else { len_before },
            "remove len transition mismatch",
        );

        a.strip_uncatchable();
        kani::assert(
            !a.contains(Signal::Sigkill) && !a.contains(Signal::Sigstop),
            "strip_uncatchable must clear SIGKILL and SIGSTOP",
        );
    }

    #[kani::proof]
    #[kani::unwind(33)]
    fn proof_sigprocmask_and_uncatchable_invariant() {
        let how_raw: i32 = kani::any();
        match SigHow::from_raw(how_raw) {
            Ok(how) => {
                let mut proc_sig = ProcessSignals::new(Pid(1));
                let init_set = SigSet::from_raw(kani::any());
                let delta_set = SigSet::from_raw(kani::any());

                let prev0 = proc_sig.sigprocmask(SigHow::SetMask, Some(init_set));
                kani::assert(prev0 == Ok(SigSet::EMPTY), "initial mask must be empty");

                let after_init = proc_sig.blocked;
                kani::assert(
                    !after_init.contains(Signal::Sigkill) && !after_init.contains(Signal::Sigstop),
                    "initial blocked mask must strip uncatchables",
                );

                let prev1 = proc_sig.sigprocmask(how, Some(delta_set));
                kani::assert(prev1 == Ok(after_init), "sigprocmask must return previous mask");
                kani::assert(
                    !proc_sig.blocked.contains(Signal::Sigkill)
                        && !proc_sig.blocked.contains(Signal::Sigstop),
                    "updated blocked mask must strip uncatchables",
                );
                kani::assert(
                    proc_sig.verify_invariants().is_ok(),
                    "process signal invariants must hold after sigprocmask",
                );
            }
            Err(err) => {
                kani::assert(err == Errno::Einval, "invalid SigHow must return Einval");
                kani::assert(
                    how_raw < 0 || how_raw > 2,
                    "SigHow::from_raw must only reject values outside 0..=2",
                );
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(33)]
    fn proof_sigaction_validation_and_uncatchable_rejection() {
        let sig_num: u32 = kani::any();
        kani::assume(sig_num >= 1 && sig_num <= 31);
        let Ok(sig) = Signal::from_num(sig_num) else {
            return;
        };

        let mask = SigSet::from_raw(kani::any());
        let flags: u64 = kani::any();
        let addr: u64 = kani::any();
        let disp = match kani::any::<u8>() % 3 {
            0 => SigDisposition::Default,
            1 => SigDisposition::Ignore,
            _ => SigDisposition::Handler(VirtAddr(addr)),
        };

        let mut table = SigActionTable::new();
        match SigAction::new(disp, mask, flags) {
            Ok(act) => {
                kani::assert(
                    !matches!(disp, SigDisposition::Handler(VirtAddr(0))),
                    "null handler address must be rejected",
                );
                kani::assert(
                    !act.mask.contains(Signal::Sigkill) && !act.mask.contains(Signal::Sigstop),
                    "SigAction mask must strip uncatchables",
                );
                let set_res = table.set(sig, act);
                if sig.is_uncatchable() {
                    kani::assert(
                        set_res == Err(Errno::Einval),
                        "SIGKILL/SIGSTOP disposition must not be changeable",
                    );
                } else {
                    kani::assert(set_res.is_ok(), "valid catchable sigaction must succeed");
                }
            }
            Err(err) => {
                kani::assert(err == Errno::Einval, "invalid SigAction must return Einval");
                kani::assert(
                    matches!(disp, SigDisposition::Handler(VirtAddr(0))),
                    "only null handler should fail SigAction::new",
                );
            }
        }

        kani::assert(
            table.verify_invariants().is_ok(),
            "SigActionTable invariants must hold",
        );
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_pending_queue_coalesce_order_and_invariants() {
        let s1_num: u32 = kani::any();
        let s2_num: u32 = kani::any();
        kani::assume(s1_num >= 1 && s1_num <= 31);
        kani::assume(s2_num >= 1 && s2_num <= 31);
        let (Ok(s1), Ok(s2)) = (Signal::from_num(s1_num), Signal::from_num(s2_num)) else {
            return;
        };

        let blocked = SigSet::from_raw(kani::any());
        let mut q = PendingQueue::new();

        kani::assert(q.enqueue(s1, Pid(1), 1) == Ok(true), "first enqueue must succeed");
        kani::assert(q.len() == 1 && q.contains(s1), "queue must contain s1");

        // Standard POSIX signals coalesce.
        kani::assert(q.enqueue(s1, Pid(2), 2) == Ok(false), "duplicate signal must coalesce");
        kani::assert(q.len() == 1, "coalescing must not increase queue length");

        let enq2 = q.enqueue(s2, Pid(3), 3);
        if s1 == s2 {
            kani::assert(enq2 == Ok(false) && q.len() == 1, "same signal must coalesce");
        } else {
            kani::assert(enq2 == Ok(true) && q.len() == 2, "distinct signal must enqueue");
        }
        kani::assert(q.verify_invariants().is_ok(), "queue invariants must hold before dequeue");

        let mut eff_blocked = blocked;
        eff_blocked.strip_uncatchable();
        let expected_sig = q.mask().difference(eff_blocked).lowest();

        let delivered = q.dequeue_lowest(blocked);
        kani::assert(
            delivered.map(|p| p.signal) == expected_sig,
            "dequeue_lowest must return lowest unblocked pending signal",
        );
        if let Some(item) = delivered {
            kani::assert(
                !eff_blocked.contains(item.signal),
                "delivered signal must not be effectively blocked",
            );
            kani::assert(
                !q.contains(item.signal),
                "delivered signal must be removed from pending mask",
            );
        }
        kani::assert(q.verify_invariants().is_ok(), "queue invariants must hold after dequeue");
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_process_signals_deliver_handler_mask_and_resethand() {
        let sig_num: u32 = kani::any();
        kani::assume(sig_num >= 1 && sig_num <= 31);
        let Ok(sig) = Signal::from_num(sig_num) else {
            return;
        };
        kani::assume(!sig.is_uncatchable());

        let handler_addr: u64 = kani::any();
        kani::assume(handler_addr != 0);
        let handler = VirtAddr(handler_addr);

        let act_mask = SigSet::from_raw(kani::any());
        let flags: u64 = kani::any();
        let mut init_blocked = SigSet::from_raw(kani::any());
        init_blocked.remove(sig);
        init_blocked.strip_uncatchable();
        let sender = Pid(kani::any());

        let mut proc_sig = ProcessSignals::new(Pid(10));
        let Ok(act) = SigAction::new(SigDisposition::Handler(handler), act_mask, flags) else {
            return;
        };
        kani::assert(proc_sig.sigaction(sig, Some(act)).is_ok(), "set handler must succeed");
        kani::assert(
            proc_sig.sigprocmask(SigHow::SetMask, Some(init_blocked)).is_ok(),
            "set initial mask must succeed",
        );
        kani::assert(
            proc_sig.enqueue(sig, sender, 1) == Ok(true),
            "enqueue catchable signal with handler must succeed",
        );

        let outcome = proc_sig.deliver_next();
        kani::assert(
            outcome
                == DeliveryOutcome::InvokeHandler {
                    signal: sig,
                    handler,
                    sender,
                    saved_mask: init_blocked,
                },
            "deliver_next must invoke handler with saved mask",
        );

        kani::assert(
            !proc_sig.blocked.contains(Signal::Sigkill)
                && !proc_sig.blocked.contains(Signal::Sigstop),
            "handler mask must never block SIGKILL or SIGSTOP",
        );

        let expect_self_blocked = (flags & SA_NODEFER) == 0 || act.mask.contains(sig);
        kani::assert(
            proc_sig.blocked.contains(sig) == expect_self_blocked,
            "SA_NODEFER must govern self-blocking during handler execution",
        );

        if (flags & SA_RESETHAND) != 0 {
            kani::assert(
                proc_sig.actions.get(sig).disposition == SigDisposition::Default,
                "SA_RESETHAND must reset disposition to Default",
            );
        } else {
            kani::assert(
                proc_sig.actions.get(sig).disposition == SigDisposition::Handler(handler),
                "without SA_RESETHAND disposition must remain Handler",
            );
        }

        kani::assert(
            proc_sig.verify_invariants().is_ok(),
            "process signal invariants must hold after delivery",
        );
    }
}
