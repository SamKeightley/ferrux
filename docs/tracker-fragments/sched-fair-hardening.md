# Tracker Fragment: Scheduler (`ferrux-sched`)

Branch: `feat/sched-fair-hardening` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`).

| Linux File | Ferrux Crate | Status | Notes |
|---|---|---|---|
| `kernel/sched/core.c` | `crates/ferrux-sched` | Partial (hardened; trait wiring ready) | Added `nice`, `weight`, `slice_ns`, `deadline_ns`, `sum_exec_runtime_ns` fields on `Task`; tracked `total_runnable_weight`, `switch_count`, and `preempt_count` on `Scheduler`; hardened `verify_invariants()` and added `verify_eevdf_invariants()`. Added `traits` module (`ClockSource`, `TaskLifecycleObserver`, `NoopObserver`, `RunqueueView`, `FairSchedulerOps`) and implemented `RunqueueView` + `FairSchedulerOps` on `Scheduler`. |
| `kernel/sched/fair.c` | `crates/ferrux-sched` | Partial (hardened; EEVDF/CFS core complete) | Added `fair` module with canonical 40-entry `SCHED_PRIO_TO_WEIGHT` and `SCHED_PRIO_TO_WMULT` tables, `NICE_0_LOAD`, `clamp_nice`, `validate_nice`, `calc_delta_fair` (`u128` saturating scaling), `eevdf_deadline`, `calc_weighted_avg_vruntime`, `is_eligible`, `FairPolicy`, `WakeupPreemptReason`, `check_wakeup_preempt`, `Scheduler::{spawn_task_with_nice, set_nice, account_weighted_and_reschedule, wake_task_with_preempt, wake_task_with_preempt_observed, pick_next_eevdf, schedule_eevdf}`. |
