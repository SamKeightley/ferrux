# `ferrux-timerfd`

Deterministic, fixed-capacity (`no_std`, `#![forbid(unsafe_code)]`, zero-heap) implementation of the Linux `timerfd` ABI (`fs/timerfd.c`).

## Capabilities

- **Syscall ABI**: `timerfd_create`, `timerfd_settime` (relative and `TFD_TIMER_ABSTIME`, one-shot and periodic), `timerfd_gettime`, `read`, and `close` with generational `TimerfdId` handles.
- **Monotonic vs. realtime bounds & drift checks**:
  - `TimerfdTable::clock_offset_ns` tracks signed `CLOCK_REALTIME - CLOCK_MONOTONIC`.
  - `TimerfdTable::check_clock_drift` rejects monotonic regression (`Errno::Einval`) and jumps exceeding `max_drift_ns` (`Errno::Erange`).
  - `TimerfdTable::set_clock_checked` rejects backward `CLOCK_MONOTONIC` steps while allowing `CLOCK_REALTIME` forward/backward steps without underflow or spurious expiration.
- **Overflow-free periodic rollover**:
  - `compute_periodic_overrun` uses `u128` intermediate arithmetic to count multi-period overruns and preserve phase alignment.
  - When the next phase-aligned expiration exceeds `u64::MAX`, the timer is disarmed cleanly instead of stalling at `u64::MAX <= now` and re-firing on subsequent ticks.
- **`epoll`-compatible readiness**:
  - Exports Linux UAPI bit constants (`EPOLLIN`, `EPOLLERR`, `EPOLLHUP`).
  - `TimerfdEntry::{is_readable, readiness_bits}` and `TimerfdTable::{is_readable, poll_readiness, poll_ready_fds}` report `EPOLLIN` when pending expirations are non-zero and clear readiness when `read` drains the counter.
- **DST support**: FNV-1a `hash_state` for deterministic replay checks.

## Testing

```sh
cargo test -p ferrux-timerfd
cargo clippy -p ferrux-timerfd --all-targets -- -D warnings
```
