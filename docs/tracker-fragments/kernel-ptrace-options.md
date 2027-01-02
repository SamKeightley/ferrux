# Tracker Fragment: `kernel/ptrace.c` (`ferrux-ptrace`)

Branch: `feat/kernel-ptrace-options` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-ptrace/`, `docs/tracker-fragments/kernel-ptrace-options.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `kernel/ptrace.c` | `crates/ferrux-ptrace/src/lib.rs`, `crates/ferrux-ptrace/src/options.rs` | Partial (unwired) | **Partial** (unwired) | Added `PtraceOptions` (`PTRACE_O_*`), `PTRACE_SETOPTIONS`/`PTRACE_INTERRUPT`/`PTRACE_LISTEN` constants, `is_seized`, `interrupt` (`PTRACE_INTERRUPT`), `take_pending_signal`, and `verify_invariants`. |

## Explicit Remaining Gaps

- Not yet wired into `ferrux-kernel` syscall dispatch (`ptrace`).
- Per-tracee stored `PtraceOptions` and `PTRACE_LISTEN` state transitions are not yet integrated into `TraceeSlot`.

## Verification

- `cargo test -p ferrux-ptrace`: **7 passed; 0 failed; 0 ignored** (6 `ptrace_it` + 1 `ptrace_options`)
- `cargo clippy -p ferrux-ptrace --all-targets -- -D warnings`: **0 warnings / exit 0**
