//! Extended RT signal, `sigaltstack`, and `SignalProvider` dispatch methods.

use ferrux_types::{Errno, Pid, VirtAddr};

use crate::altstack::SigAltStack;
use crate::rt::{DeliveryPlan, RtDeliveryOutcome, SigInfo, SigVal, SignalNum};
use crate::traits::{SignalDeliveryHook, SignalProvider};
use crate::{
    DefaultAction, ProcessSignals, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART, SigAction,
    SigDisposition, SigHow, SigSet, SignalTable,
};

impl ProcessSignals {
    /// Reads and optionally replaces the disposition for any Linux signal (`1..=64`).
    pub fn rt_sigaction(
        &mut self,
        sig: SignalNum,
        new_act: Option<SigAction>,
    ) -> Result<SigAction, Errno> {
        if let Some(std_sig) = sig.as_standard() {
            return self.sigaction(std_sig, new_act);
        }
        let idx = sig.rt_index().ok_or(Errno::Einval)?;
        match new_act {
            Some(mut act) => {
                if matches!(act.disposition, SigDisposition::Handler(VirtAddr(0))) {
                    return Err(Errno::Einval);
                }
                act.mask.strip_uncatchable();
                let slot = self.rt_actions.get_mut(idx).ok_or(Errno::Einval)?;
                let prev = *slot;
                *slot = act;
                Ok(prev)
            }
            None => self.rt_actions.get(idx).copied().ok_or(Errno::Einval),
        }
    }

    /// Reads the current [`SigAction`] for any standard or real-time signal (`1..=64`).
    #[must_use]
    pub fn action_for(&self, sig: SignalNum) -> SigAction {
        if let Some(std_sig) = sig.as_standard() {
            return self.actions.get(std_sig);
        }
        sig.rt_index()
            .and_then(|idx| self.rt_actions.get(idx))
            .copied()
            .unwrap_or_else(SigAction::new_default)
    }

    /// Reads and optionally updates the full 64-bit blocked mask (`rt_sigprocmask`).
    /// `SIGKILL` and `SIGSTOP` are always stripped from the resulting mask.
    pub fn rt_sigprocmask(&mut self, how: SigHow, set: Option<SigSet>) -> Result<SigSet, Errno> {
        let prev = self.blocked;
        if let Some(mut delta) = set {
            delta.strip_uncatchable();
            self.blocked = match how {
                SigHow::Block => self.blocked.union_full(delta),
                SigHow::Unblock => self.blocked.difference_full(delta),
                SigHow::SetMask => delta,
            };
            self.blocked.strip_uncatchable();
        }
        Ok(prev)
    }

    /// Temporarily replaces the blocked mask with `temp_mask` (stripping uncatchables)
    /// and returns the previous mask for restoration after wakeup.
    pub fn sigsuspend(&mut self, temp_mask: SigSet) -> SigSet {
        let prev = self.blocked;
        let mut sanitized = temp_mask;
        sanitized.strip_uncatchable();
        self.blocked = sanitized;
        prev
    }

    /// Configures or queries the alternate signal stack (`sigaltstack`).
    ///
    /// Returns the previous stack snapshot using effective flags for `current_sp`.
    /// Rejects modifying the stack while currently executing on it with `Errno::Eperm`.
    pub fn sigaltstack(
        &mut self,
        new_ss: Option<SigAltStack>,
        current_sp: VirtAddr,
    ) -> Result<SigAltStack, Errno> {
        let prev = self.altstack.snapshot(current_sp);
        if let Some(next_ss) = new_ss {
            if self.altstack.active || self.altstack.contains_sp(current_sp) {
                return Err(Errno::Eperm);
            }
            next_ss.verify_invariants()?;
            self.altstack = next_ss;
        }
        Ok(prev)
    }

    /// Restores the blocked mask and clears active alternate-stack state (`rt_sigreturn`).
    pub fn sigreturn(&mut self, mut saved_mask: SigSet) -> SigSet {
        saved_mask.strip_uncatchable();
        self.blocked = saved_mask;
        self.altstack.active = false;
        self.blocked
    }

    /// Returns the 64-bit union mask of all pending standard and real-time signals.
    #[must_use]
    pub const fn pending_mask_full(&self) -> SigSet {
        self.pending.mask().union_full(self.rt_pending.mask())
    }

    /// Returns the 64-bit mask of all currently deliverable (pending & unblocked) signals.
    #[must_use]
    pub fn deliverable_mask_full(&self) -> SigSet {
        let mut eff_blocked = self.blocked;
        eff_blocked.strip_uncatchable();
        self.pending_mask_full().difference_full(eff_blocked)
    }

    /// Returns `true` if any standard or real-time signal is pending and unblocked.
    #[must_use]
    pub fn has_deliverable_signal(&self) -> bool {
        !self.deliverable_mask_full().is_empty()
    }

    /// Peeks the lowest-numbered unblocked pending signal (`1..=64`) without dequeueing it.
    #[must_use]
    pub fn next_pending_signal(&self) -> Option<SignalNum> {
        self.deliverable_mask_full().lowest_num()
    }

    /// Enqueues any standard (`1..=31`, coalescing) or real-time (`32..=64`, FIFO) signal with `info`.
    pub fn enqueue_signal(&mut self, sig: SignalNum, info: SigInfo) -> Result<bool, Errno> {
        if info.signal != sig {
            return Err(Errno::Einval);
        }
        if let Some(std_sig) = sig.as_standard() {
            return self.enqueue(std_sig, info.sender_pid, info.seq);
        }
        let act = self.action_for(sig);
        let is_ignored = matches!(act.disposition, SigDisposition::Ignore);
        if is_ignored && !self.blocked.contains_num(sig) {
            return Ok(false);
        }
        self.rt_pending.enqueue(info)?;
        Ok(true)
    }

    /// Dequeues and delivers the lowest-numbered unblocked pending signal across both
    /// standard (`1..=31`, lowest-number first) and real-time (`32..=64`, lowest-number
    /// then FIFO `seq` order). Applies `SA_ONSTACK`, `SA_NODEFER`, and `SA_RESETHAND`.
    pub fn deliver_next_with_rt(&mut self) -> RtDeliveryOutcome {
        let Some(sig) = self.next_pending_signal() else {
            return RtDeliveryOutcome::None;
        };

        let info = if let Some(std_sig) = sig.as_standard() {
            let Some(item) = self.pending.remove(std_sig) else {
                return RtDeliveryOutcome::None;
            };
            SigInfo::user(sig, item.sender, item.seq)
        } else {
            let Some(item) = self.rt_pending.dequeue_signal_fifo(sig) else {
                return RtDeliveryOutcome::None;
            };
            item
        };

        if sig.is_uncatchable() {
            let action = sig.default_action();
            match action {
                DefaultAction::Terminate | DefaultAction::CoreDump => {
                    self.terminated_by = sig.as_standard();
                }
                DefaultAction::Stop => {
                    self.stopped = true;
                }
                DefaultAction::Ignore | DefaultAction::Continue => {}
            }
            return RtDeliveryOutcome::Default {
                signal: sig,
                action,
                info,
            };
        }

        let act = self.action_for(sig);
        match act.disposition {
            SigDisposition::Ignore => RtDeliveryOutcome::Ignored { signal: sig, info },
            SigDisposition::Default => {
                let action = sig.default_action();
                match action {
                    DefaultAction::Terminate | DefaultAction::CoreDump => {
                        if let Some(std_sig) = sig.as_standard() {
                            self.terminated_by = Some(std_sig);
                        }
                    }
                    DefaultAction::Stop => {
                        self.stopped = true;
                    }
                    DefaultAction::Continue => {
                        self.stopped = false;
                    }
                    DefaultAction::Ignore => {}
                }
                RtDeliveryOutcome::Default {
                    signal: sig,
                    action,
                    info,
                }
            }
            SigDisposition::Handler(handler) => {
                let saved_mask = self.blocked;
                let mut next_mask = self.blocked.union_full(act.mask);
                if (act.flags & SA_NODEFER) == 0 {
                    next_mask.insert_num(sig);
                }
                next_mask.strip_uncatchable();
                self.blocked = next_mask;

                let (on_altstack, altstack_top) =
                    if (act.flags & SA_ONSTACK) != 0 && self.altstack.is_enabled() {
                        self.altstack.active = true;
                        (true, self.altstack.top())
                    } else {
                        (false, None)
                    };

                if (act.flags & SA_RESETHAND) != 0 {
                    let _ = self.rt_sigaction(sig, Some(SigAction::new_default()));
                }

                RtDeliveryOutcome::InvokeHandler(DeliveryPlan {
                    signal: sig,
                    info,
                    handler: Some(handler),
                    default_action: None,
                    saved_mask,
                    on_altstack,
                    altstack_top,
                    restart_syscall: (act.flags & SA_RESTART) != 0,
                })
            }
        }
    }
}

impl SignalTable {
    /// Reads and optionally sets `rt_sigaction` for any signal `1..=64`.
    pub fn rt_sigaction(
        &mut self,
        pid: Pid,
        sig: SignalNum,
        new_act: Option<SigAction>,
    ) -> Result<SigAction, Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        proc_sig.rt_sigaction(sig, new_act)
    }

    /// Reads and optionally updates the 64-bit blocked mask (`rt_sigprocmask`).
    pub fn rt_sigprocmask(
        &mut self,
        pid: Pid,
        how: SigHow,
        set: Option<SigSet>,
    ) -> Result<SigSet, Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        proc_sig.rt_sigprocmask(how, set)
    }

    /// Reads and optionally replaces the alternate signal stack for `pid`.
    pub fn sigaltstack(
        &mut self,
        pid: Pid,
        new_ss: Option<SigAltStack>,
        current_sp: VirtAddr,
    ) -> Result<SigAltStack, Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        proc_sig.sigaltstack(new_ss, current_sp)
    }

    /// Restores `saved_mask` and leaves alternate stack mode for `pid`.
    pub fn sigreturn(&mut self, pid: Pid, saved_mask: SigSet) -> Result<SigSet, Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        Ok(proc_sig.sigreturn(saved_mask))
    }

    /// Queues a real-time or standard signal with `SigVal` payload (`rt_sigqueueinfo`).
    pub fn sigqueue(
        &mut self,
        target: Pid,
        sig: SignalNum,
        sender_pid: Pid,
        sender_uid: u32,
        value: SigVal,
    ) -> Result<bool, Errno> {
        let id = self.find_id(target).ok_or(Errno::Esrch)?;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let info = SigInfo::queued(sig, sender_pid, sender_uid, value, seq);
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        proc_sig.enqueue_signal(sig, info)
    }

    /// Delivers the next unblocked standard or real-time signal for `pid`.
    pub fn deliver_next_with_rt(&mut self, pid: Pid) -> Result<RtDeliveryOutcome, Errno> {
        let id = self.find_id(pid).ok_or(Errno::Esrch)?;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        Ok(proc_sig.deliver_next_with_rt())
    }

    /// Delivers the next unblocked signal for `pid` and notifies `hook`.
    pub fn dispatch_with_hook<H: SignalDeliveryHook>(
        &mut self,
        pid: Pid,
        hook: &mut H,
    ) -> Result<RtDeliveryOutcome, Errno> {
        let outcome = self.deliver_next_with_rt(pid)?;
        match &outcome {
            RtDeliveryOutcome::None | RtDeliveryOutcome::Ignored { .. } => {}
            RtDeliveryOutcome::Default { signal, action, .. } => match action {
                DefaultAction::Terminate => hook.on_terminate(pid, *signal, false),
                DefaultAction::CoreDump => hook.on_terminate(pid, *signal, true),
                DefaultAction::Stop => hook.on_stop(pid, *signal),
                DefaultAction::Continue => hook.on_continue(pid),
                DefaultAction::Ignore => {}
            },
            RtDeliveryOutcome::InvokeHandler(plan) => {
                hook.on_handler_frame(pid, plan)?;
            }
        }
        Ok(outcome)
    }
}

impl SignalProvider for SignalTable {
    fn send_signal(
        &mut self,
        target: Pid,
        sig: SignalNum,
        mut info: SigInfo,
    ) -> Result<bool, Errno> {
        let id = self.find_id(target).ok_or(Errno::Esrch)?;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        info.seq = seq;
        let proc_sig = self.processes.get_mut(id).ok_or(Errno::Esrch)?;
        proc_sig.enqueue_signal(sig, info)
    }

    fn pending_signals(&self, pid: Pid) -> Result<SigSet, Errno> {
        Ok(self.get(pid).ok_or(Errno::Esrch)?.pending_mask_full())
    }

    fn blocked_signals(&self, pid: Pid) -> Result<SigSet, Errno> {
        Ok(self.get(pid).ok_or(Errno::Esrch)?.blocked)
    }

    fn has_pending_deliverable(&self, pid: Pid) -> Result<bool, Errno> {
        Ok(self.get(pid).ok_or(Errno::Esrch)?.has_deliverable_signal())
    }

    fn set_blocked_mask(
        &mut self,
        pid: Pid,
        how: SigHow,
        set: Option<SigSet>,
    ) -> Result<SigSet, Errno> {
        self.rt_sigprocmask(pid, how, set)
    }

    fn configure_altstack(
        &mut self,
        pid: Pid,
        new_ss: Option<SigAltStack>,
        current_sp: VirtAddr,
    ) -> Result<SigAltStack, Errno> {
        self.sigaltstack(pid, new_ss, current_sp)
    }

    fn deliver_next_signal(&mut self, pid: Pid) -> Result<RtDeliveryOutcome, Errno> {
        self.deliver_next_with_rt(pid)
    }

    fn sigreturn(&mut self, pid: Pid, saved_mask: SigSet) -> Result<SigSet, Errno> {
        SignalTable::sigreturn(self, pid, saved_mask)
    }
}
