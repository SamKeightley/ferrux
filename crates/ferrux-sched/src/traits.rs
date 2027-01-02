use ferrux_types::{Errno, Pid};

use crate::fair::{FairPolicy, PreemptReason, WakeupPreemptReason};

/// Monotonic time source injected by `ferrux-kernel` or deterministic simulation harnesses.
pub trait ClockSource {
    fn now_ns(&self) -> u64;
}

/// Lifecycle observer hooks for tracing, cgroup accounting, or `ferrux-kernel` wiring.
pub trait TaskLifecycleObserver {
    fn on_enqueue(&mut self, _pid: Pid, _vruntime_ns: u64) {}
    fn on_dequeue(&mut self, _pid: Pid) {}
    fn on_switch(&mut self, _prev: Option<Pid>, _next: Option<Pid>, _reason: PreemptReason) {}
    fn on_wakeup_preempt(
        &mut self,
        _woken: Pid,
        _preempted: Pid,
        _reason: WakeupPreemptReason,
    ) {
    }
}

/// Zero-overhead no-op observer for callers that do not need scheduling trace hooks.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct NoopObserver;

impl TaskLifecycleObserver for NoopObserver {}

/// Read-only view of runqueue state for `ferrux-kernel`, `/proc/schedstat`, or diagnostics.
pub trait RunqueueView {
    fn current_pid(&self) -> Option<Pid>;
    fn runnable_count(&self) -> usize;
    fn sleeping_count(&self) -> usize;
    fn task_count(&self) -> usize;
    fn min_vruntime_ns(&self) -> u64;
    fn weighted_avg_vruntime_ns(&self) -> u64;
    fn total_runnable_weight(&self) -> u64;
    fn switch_count(&self) -> u64;
    fn preempt_count(&self) -> u64;
    fn verify_runqueue_invariants(&self) -> Result<(), Errno>;
}

/// Kernel-facing contract for CFS/EEVDF fair scheduling operations.
pub trait FairSchedulerOps: RunqueueView {
    fn policy(&self) -> FairPolicy;
    fn set_policy(&mut self, policy: FairPolicy) -> Result<(), Errno>;
    fn set_task_nice(&mut self, pid: Pid, nice: i8) -> Result<(), Errno>;
    fn task_nice(&self, pid: Pid) -> Result<i8, Errno>;
    fn task_weight(&self, pid: Pid) -> Result<u64, Errno>;
    fn wake_task_with_preempt(
        &mut self,
        pid: Pid,
        now_ns: u64,
    ) -> Result<Option<(Pid, WakeupPreemptReason)>, Errno>;
    fn pick_next_eevdf(&self) -> Option<Pid>;
    fn schedule_eevdf(&mut self) -> Option<Pid>;
    fn account_weighted_and_reschedule(&mut self, delta_exec_ns: u64) -> Option<Pid>;
}
