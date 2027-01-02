# Tracker Fragment: Timers & Clocks (`ferrux-timer`, `ferrux-timerfd`)

Branch: `feat/kernel-time-hrtimers` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`).

| Linux File | Ferrux Crate | Status | Notes |
|---|---|---|---|
| `kernel/time/hrtimer.c`, `kernel/time/itimer.c` | `crates/ferrux-timer` | Partial (hardened; kernel wiring active) | Added `ClockDriftReport`, `compute_hrtimer_forward` (`u128` phase-preserving rollover returning `None` on `u64::MAX` overflow), `FiredTimer.overruns`, `TimerWheel::{realtime_offset_ns, check_clock_drift, set_clock_checked, advance_clock, peek_next}`, updated `verify_invariants`/`hash_state`, added deterministic tests and `README.md`. |
| `fs/timerfd.c` (`timerfd`) | `crates/ferrux-timerfd` | Partial (hardened; unwired in `ferrux-kernel`) | Upgraded `compute_periodic_overrun` to `u128` arithmetic with clean disarm on `u64::MAX` overflow (eliminating `u64::MAX <= now` re-fire stall); added `EPOLLIN`/`EPOLLERR`/`EPOLLHUP`, `TimerfdEntry::{is_readable, readiness_bits}`, `TimerfdTable::{clock_offset_ns, check_clock_drift, set_clock_checked, is_readable, poll_readiness, poll_ready_fds}`, added deterministic tests and `README.md`. |
