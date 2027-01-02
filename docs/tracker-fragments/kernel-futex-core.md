# Tracker Fragment: `kernel/futex/core.c`

Branch: `feat/kernel-futex-core` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-futex/`, `docs/tracker-fragments/kernel-futex-core.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `kernel/futex/core.c` | `crates/ferrux-futex/src/lib.rs`, `crates/ferrux-futex/src/robust.rs`, `crates/ferrux-futex/src/pi.rs`, `crates/ferrux-futex/src/waitv.rs` | Partial | **Partial** | Preserved existing `FutexTable` (`wait`, `wake`, `requeue`, `cancel_waiter`) and Kani proofs; closed all three tracker-noted primitive gaps with `RobustListTable` (`set_robust_list`, `get_robust_list`, `exit_robust_list`, `FUTEX_OWNER_DIED`, `FUTEX_WAITERS`), `PiFutexTable` (`trylock_pi`, `lock_pi`, `unlock_pi`, priority inheritance boosting, `Ebusy`/`Eperm`), and `futex_waitv` (`FUTEX_WAITV_MAX = 128`, atomic validation, zero partial state). |

## Explicit Remaining Gaps

- **`kernel/futex/core.c` wiring:**
  - `ferrux-kernel` syscall dispatch does not yet expose `set_robust_list`/`get_robust_list`, `FUTEX_LOCK_PI`/`UNLOCK_PI`, or `futex_waitv` syscalls.
  - Multi-hop transitive PI chain cycle detection across nested locks is not yet implemented.
  - `futex_waitv` registers the primary key after full-batch validation; full multi-bucket wakeup indexing is deferred until `ferrux-futex` supports multi-key waiter entries per PID.

## Verification

- `cargo test -p ferrux-futex`: **15 passed; 0 failed; 0 ignored** (6 unit + 6 `futex_it` + 3 `futex_advanced`)
- `cargo clippy -p ferrux-futex --all-targets -- -D warnings`: **0 warnings / exit 0**
