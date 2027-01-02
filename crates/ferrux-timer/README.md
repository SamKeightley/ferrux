# `ferrux-timer`

Deterministic, fixed-capacity (`no_std`, `#![forbid(unsafe_code)]`, zero-heap) timer wheel and POSIX interval timer subsystem modeled after Linux `kernel/time/hrtimer.c` and `kernel/time/itimer.c`.

## Capabilities

- **Clock domains (`ClockId`)**: `CLOCK_REALTIME`, `CLOCK_MONOTONIC`, `CLOCK_PROCESS_CPUTIME_ID`, `CLOCK_THREAD_CPUTIME_ID`, `CLOCK_MONOTONIC_RAW`, and `CLOCK_BOOTTIME`.
- **Monotonic vs. realtime bounds & drift checks**:
  - `TimerWheel::check_clock_drift` rejects backward monotonic steps (`Errno::Einval`) and jumps exceeding `max_drift_ns` (`Errno::Erange`).
  - `TimerWheel::set_clock_checked` and `TimerWheel::advance_clock` update clock ticks with checked arithmetic and maintain signed `realtime_offset_ns` (`CLOCK_REALTIME - CLOCK_MONOTONIC`).
  - `CLOCK_REALTIME` may step forwards or backwards while all monotonic clocks strictly reject regression.
- **Deterministic `hrtimer` expiry ordering**:
  - Canonical ascending `(deadline, seq, id)` order for both `peek_next` and `fire_due`.
  - `FiredTimer.overruns` reports exact missed/fired intervals per expiration.
- **Overflow-free periodic rollover**:
  - `compute_hrtimer_forward` uses `u128` intermediate math to preserve periodic phase alignment across multi-interval jumps and retires timers cleanly when the next phase-aligned deadline exceeds `u64::MAX`.
- **POSIX interval timers (`ItimerWhich`)**: `ITIMER_REAL`, `ITIMER_VIRTUAL`, and `ITIMER_PROF` with atomic replace-or-disarm semantics.
- **DST support**: `verify_invariants` and FNV-1a `hash_state` (including `realtime_offset_ns`).

## Testing

```sh
cargo test -p ferrux-timer
cargo clippy -p ferrux-timer --all-targets -- -D warnings
```
