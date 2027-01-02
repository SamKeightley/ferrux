# `ferrux-sched`

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]` Rust replacement for Linux `kernel/sched/core.c` and `kernel/sched/fair.c`.

## Modules

- `src/lib.rs`: Core `Scheduler` runqueue, `Task` control block, PID allocation, sleep/wake deadline handling, zombie reaping (`wait4` semantics), formal invariant checkers (`verify_invariants`, `verify_eevdf_invariants`), and deterministic state hashing.
- `src/fair.rs`: Canonical Linux CFS/EEVDF tables (`SCHED_PRIO_TO_WEIGHT`, `SCHED_PRIO_TO_WMULT`), `NICE_0_LOAD = 1024`, `calc_delta_fair()` (`u128` saturating fixed-point scaling), `eevdf_deadline()`, `calc_weighted_avg_vruntime()`, eligibility checks (`is_eligible()`), `FairPolicy`, and `check_wakeup_preempt()` with granularity damping.
- `src/traits.rs`: Kernel-facing traits for `ferrux-kernel` wiring:
  - `ClockSource`
  - `TaskLifecycleObserver` (+ `NoopObserver`)
  - `RunqueueView`
  - `FairSchedulerOps`

## Invariants

1. `next_pid_num > 0` and strictly greater than every live or exited task's `pid.0`.
2. Every task's `nice` lies in `-20..=19` and `weight == nice_to_weight(nice)`.
3. `total_runnable_weight` equals the exact sum of weights of all `Runnable | Running` tasks.
4. At most one task is `Running`, and `current` matches it.
5. If `current` is `None`, zero `Runnable | Running` tasks exist.
6. Under strict CFS dispatch (`verify_invariants`), `current` minimizes `(vruntime_ns, pid.0)` among all `Runnable | Running` tasks.
7. Under EEVDF dispatch (`verify_eevdf_invariants`), eligibility and earliest virtual deadline `(deadline_ns, vruntime_ns, pid.0)` are evaluated deterministically without rejecting a valid earlier-deadline task.

## Verification

```sh
cargo test -p ferrux-sched
cargo clippy -p ferrux-sched --all-targets -- -D warnings
```
