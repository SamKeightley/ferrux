# `ferrux-futex`

Deterministic, `no_std`, `#![forbid(unsafe_code)]`, zero-allocation implementation of Linux futex semantics (`kernel/futex/`).

## Features

- **Core Wait/Wake/Requeue (`lib.rs`)**: `FutexKey` (`Private` and `Shared`, 4-byte aligned), `FutexTable` (`MAX_WAITERS = 64`, strict FIFO sequence order, `cancel_waiter`, `verify_invariants`, canonical `hash_state`).
- **Robust Futex Lists (`robust.rs`)**: `RobustListHead`, `RobustFutexEntry`, `RobustRecovery`, `RobustListTable` (`set_robust_list`, `get_robust_list`, `exit_robust_list` setting `FUTEX_OWNER_DIED` and waking waiting tasks up to `ROBUST_LIST_LIMIT = 2048`).
- **Priority-Inheritance Futexes (`pi.rs`)**: `PiWaiter`, `PiFutex`, `PiFutexTable` (`trylock_pi`, `lock_pi`, `unlock_pi` with priority boosting, `Ebusy` self-deadlock rejection, `Eperm` non-owner unlock rejection, and highest-priority FIFO handoff).
- **Multi-Futex Wait (`waitv.rs`)**: `FutexWaitvEntry`, `FUTEX_WAITV_MAX = 128`, atomic all-entry validation in `futex_waitv` (zero partial state on `Eagain`/`Einval`), and `cancel_waitv`.

## Verification

```sh
cargo test -p ferrux-futex
cargo clippy -p ferrux-futex --all-targets -- -D warnings
```
