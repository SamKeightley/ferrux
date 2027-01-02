# `ferrux-ptrace`

Deterministic, `no_std`, `#![forbid(unsafe_code)]`, fixed-capacity `ptrace(2)` tracing state machine (`kernel/ptrace.c`).

## Features

- **Core State Machine (`lib.rs`)**: `Attach`, `Seize`, `Detach`, `Cont`, `SingleStep`, `Syscall`, `PeekData`, `PokeData`, `GetRegs`, `SetRegs`, `GetEventMsg`, tracer/tracee exit cleanup, and insertion-order-independent `hash_state`.
- **Options & Seize Helpers (`options.rs`)**: `PtraceOptions` (`PTRACE_O_TRACESYSGOOD`, `PTRACE_O_TRACEFORK`, `PTRACE_O_TRACEVFORK`, `PTRACE_O_TRACECLONE`, `PTRACE_O_TRACEEXEC`, `PTRACE_O_TRACEVFORKDONE`, `PTRACE_O_TRACEEXIT`, `PTRACE_O_TRACESECCOMP`, `PTRACE_O_EXITKILL`), `is_seized`, `interrupt` (`PTRACE_INTERRUPT`), `take_pending_signal`, and `verify_invariants`.

## Verification

```sh
cargo test -p ferrux-ptrace
cargo clippy -p ferrux-ptrace --all-targets -- -D warnings
```
