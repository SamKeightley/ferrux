# `ferrux-perf`

Deterministic, `no_std`, `#![forbid(unsafe_code)]`, zero-allocation `perf_event` counter model (`kernel/events/`).

## Features

- **Counters & Grouping (`lib.rs`)**: `EventKind` (`Cycles`, `Instructions`, `CacheMisses`, `BranchMisses`, `PageFaults`, `ContextSwitches`, `TaskClock`), leader/member groups, `open`, `close`, `enable`, `disable`, `reset`, `record`, `read`, `read_group`, and bounded FIFO sample ring with `lost_samples`.
- **Ioctl, Scaling & Invariants (`ioctl.rs`)**: `PerfIoctl` (`Enable`, `Disable`, `Reset`, `Period`, `PauseOutput`), `PerfRead::scaled_value()` (overflow-safe `u128` multiplexing scaling), `drain_samples`, `detach_and_close_group`, and `verify_invariants`.

## Verification

```sh
cargo test -p ferrux-perf
cargo clippy -p ferrux-perf --all-targets -- -D warnings
```
