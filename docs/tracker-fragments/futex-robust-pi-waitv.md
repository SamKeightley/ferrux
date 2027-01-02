# Tracker Fragment: Futex (`ferrux-futex`)

Branch: `feat/futex-robust-pi-waitv` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`).

| Linux File | Ferrux Crate | Status | Notes |
|---|---|---|---|
| `kernel/futex/core.c` | `crates/ferrux-futex` | Partial (hardened; robust/PI/waitv complete) | Added `robust` module (`RobustListHead`, `RobustListEntry`, `RobustExitReport`, `RobustListRegistry` with `FUTEX_OWNER_DIED`, `FUTEX_WAITERS`, `FUTEX_TID_MASK`, `ROBUST_LIST_LIMIT`), `pi` module (`PiFutexTable`, `lock_pi`, `unlock_pi` with priority inheritance, `Ebusy`, `Eperm`, `(prio, seq)` handoff), and `waitv` module (`WaitvTable`, `FutexWaitvEntry`, atomic multi-futex wait and sibling teardown). Kernel syscall wiring for the new modules remains pending. |
