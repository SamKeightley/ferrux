# ferrux-seccomp

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap classic-BPF `seccomp-bpf` filter engine.

## Implemented Semantics

- Linux `struct seccomp_data` ABI serialization and bounds-checked reads (`read_u32`, `read_u16`, `read_u8`).
- Static classic-BPF program validator rejecting empty filters, programs exceeding `MAX_FILTER_INSNS` (128), backward/out-of-bounds jumps, invalid data offsets, invalid scratch slots, division by zero by constant, and missing `BPF_RET`.
- Strict mode (`SeccompMode::Strict`) allowing only `read`, `write`, `exit`, and `rt_sigreturn` (`StrictSyscalls::X86_64` or custom arch table).
- Filter mode (`SeccompMode::Filter`) with stacked filters (`MAX_STACK_FILTERS = 16`), cumulative instruction budget (`MAX_TOTAL_STACK_INSNS = 1024`), and most-restrictive action precedence (`KillProcess` > `KillThread` > `Trap` > `Errno` > `Trace` > `Log` > `Allow`).
- `PR_SET_NO_NEW_PRIVS` one-way latch (`no_new_privs()` / `set_no_new_privs()`) and checked installation (`push_filter_checked(filter, has_cap_sys_admin)`).
- Fail-closed defaults: unknown `SECCOMP_RET_*` tags decode to `SeccompAction::KillProcess`, inconsistent filter stacks return `SeccompError::InvalidStackState`, and `evaluate_fail_closed` maps any evaluation error to `SeccompAction::KillProcess`.
- Structural invariant verification (`verify_invariants()`) and deterministic FNV-1a state digest (`hash_state()`).

## Verification

```sh
cargo test -p ferrux-seccomp
cargo clippy -p ferrux-seccomp --all-targets -- -D warnings
```
