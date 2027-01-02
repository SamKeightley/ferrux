//! Kernel-facing trait contracts for signal subsystem integration (`kernel/signal.c`).

use ferrux_types::{Errno, Pid, VirtAddr};

use crate::altstack::SigAltStack;
use crate::rt::{DeliveryPlan, RtDeliveryOutcome, SigInfo, SignalNum};
use crate::{SigHow, SigSet};

/// Abstract signal subsystem interface consumed by kernel syscall and scheduler paths.
pub trait SignalProvider {
    /// Queues `sig` with `info` for `target`.
    /// Returns `Ok(true)` if newly queued, `Ok(false)` if coalesced or ignored.
    fn send_signal(&mut self, target: Pid, sig: SignalNum, info: SigInfo) -> Result<bool, Errno>;

    /// Returns the 64-bit union mask of all pending standard and real-time signals for `pid`.
    fn pending_signals(&self, pid: Pid) -> Result<SigSet, Errno>;

    /// Returns the 64-bit blocked signal mask for `pid`.
    fn blocked_signals(&self, pid: Pid) -> Result<SigSet, Errno>;

    /// Returns `true` if `pid` has at least one unblocked pending standard or RT signal.
    fn has_pending_deliverable(&self, pid: Pid) -> Result<bool, Errno>;

    /// Reads and optionally updates the 64-bit blocked signal mask (`rt_sigprocmask`).
    fn set_blocked_mask(
        &mut self,
        pid: Pid,
        how: SigHow,
        set: Option<SigSet>,
    ) -> Result<SigSet, Errno>;

    /// Reads and optionally replaces the alternate signal stack (`sigaltstack`).
    fn configure_altstack(
        &mut self,
        pid: Pid,
        new_ss: Option<SigAltStack>,
        current_sp: VirtAddr,
    ) -> Result<SigAltStack, Errno>;

    /// Dequeues and delivers the lowest-numbered unblocked standard or RT signal.
    fn deliver_next_signal(&mut self, pid: Pid) -> Result<RtDeliveryOutcome, Errno>;

    /// Restores blocked mask and exits alternate signal stack (`rt_sigreturn`).
    fn sigreturn(&mut self, pid: Pid, saved_mask: SigSet) -> Result<SigSet, Errno>;
}

/// Callback hook invoked by [`crate::SignalTable::dispatch_with_hook`] when applying
/// a signal delivery outcome to scheduler/process/HAL state.
pub trait SignalDeliveryHook {
    /// Invoked when default action terminates the process.
    fn on_terminate(&mut self, pid: Pid, signal: SignalNum, core_dump: bool);

    /// Invoked when default action stops the process.
    fn on_stop(&mut self, pid: Pid, signal: SignalNum);

    /// Invoked when `SIGCONT` continues a stopped process.
    fn on_continue(&mut self, pid: Pid);

    /// Invoked to construct a user signal frame for a caught signal handler.
    fn on_handler_frame(&mut self, pid: Pid, plan: &DeliveryPlan) -> Result<(), Errno>;
}
