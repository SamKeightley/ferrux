# `ferrux-futex`

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]` Rust replacement for Linux `kernel/futex/` (`core.c`, `pi.c`, `syscalls.c`).

## Modules

- `src/lib.rs`: Core `FutexTable` (`FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_REQUEUE`, `cancel_waiter`), `FutexKey` (private/shared, 4-byte alignment checks), FIFO sequence ordering, invariants, deterministic hashing, and Kani proofs.
- `src/robust.rs`: `RobustListHead`, `RobustListEntry`, `RobustExitReport`, and `RobustListRegistry` (`set_robust_list`, `get_robust_list`, `exit_robust_list` with `FUTEX_OWNER_DIED`, `FUTEX_WAITERS`, `FUTEX_TID_MASK`, and `ROBUST_LIST_LIMIT`).
- `src/pi.rs`: `PiFutexTable` (`lock_pi`, `unlock_pi`) with recursive deadlock detection (`Ebusy`), owner authorization (`Eperm`), priority inheritance boosting, and `(prio, seq)` handoff.
- `src/waitv.rs`: `WaitvTable` (`waitv`, `wake_key`, `cancel`) supporting atomic multi-futex waiting up to `FUTEX_WAITV_MAX` and single-wakeup teardown of sibling subscriptions.

## Verification

```sh
cargo test -p ferrux-futex
cargo clippy -p ferrux-futex --all-targets -- -D warnings
```
