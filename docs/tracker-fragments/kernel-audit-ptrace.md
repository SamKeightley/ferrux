# Tracker Fragment: `kernel/audit.c` & `kernel/ptrace.c`

Branch: `feat/kernel-audit-ptrace` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-audit/`, `crates/ferrux-ptrace/`, `docs/tracker-fragments/kernel-audit-ptrace.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `kernel/audit.c`, `kernel/auditfilter.c` | `crates/ferrux-audit/src/lib.rs`, `crates/ferrux-audit/tests/audit_it.rs`, `crates/ferrux-audit/README.md` | Partial (unwired) | **Partial** | Added `AuditKind::from_code`, `AuditStatus` / `status()`, order-preserving `remove_rule()`, immutable configuration lock (`lock_immutable`, `is_locked`, `try_set_enabled`, mirroring `audit_enabled = 2`), invariant check for `locked => enabled`, and included `locked` in `hash_state()`. |
| `kernel/ptrace.c` | `crates/ferrux-ptrace/src/lib.rs`, `crates/ferrux-ptrace/tests/ptrace_it.rs`, `crates/ferrux-ptrace/README.md` | Partial (unwired) | **Partial** | Added `PTRACE_SETOPTIONS` (`PTRACE_O_*` bitmask validation), `PTRACE_INTERRUPT` (`StopReason::SeizeStop` for seized tracees), `PTRACE_O_EXITKILL` termination (`-SIGKILL`) on tracer exit in `deliver_exit`/`remove_process`, `options_of()`, `verify_invariants()`, and included `options` in `write_hash()`. |

## Explicit Remaining Gaps

- **`kernel/audit.c`:** Not yet wired into `ferrux-kernel` syscall dispatch or netlink `NETLINK_AUDIT` socket transport.
- **`kernel/ptrace.c`:** Not yet wired into `ferrux-kernel` `sys_ptrace` / signal delivery / `sys_fork` event stops, and no Yama `ptrace_scope` LSM check yet.
- **`kernel/fork.c` / `kernel/exit.c`:** Remaining gaps (`CLONE_THREAD` shared-TGID scheduling, `CLONE_CHILD_CLEARTID` futex wake, `UserContext` copy) require `ferrux-kernel` edits outside this PR to avoid sibling collisions.

## Verification

- `cargo test -p ferrux-audit -p ferrux-ptrace`: **12 passed; 0 failed; 0 ignored**
  - `ferrux-audit` `tests/audit_it.rs`: 5 passed; 0 failed
  - `ferrux-ptrace` `tests/ptrace_it.rs`: 7 passed; 0 failed
- `cargo clippy -p ferrux-audit -p ferrux-ptrace --all-targets -- -D warnings`: **0 warnings / exit 0**
