# `ferrux-ptrace`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, fixed-capacity `ptrace(2)` tracing state machine (`kernel/ptrace.c`).

## Features

- Strict tracer/tracee ownership, self-attach (`Eperm`) and double-attach (`Ebusy`) rejection, and stopped-state gating.
- `PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_INTERRUPT` (`StopReason::SeizeStop`), `PTRACE_DETACH`, `PTRACE_CONT`, `PTRACE_SINGLESTEP`, `PTRACE_SYSCALL`, `PTRACE_PEEKDATA`, `PTRACE_POKEDATA`, `PTRACE_GETREGS`, `PTRACE_SETREGS`, `PTRACE_GETEVENTMSG`, and `PTRACE_SETOPTIONS`.
- Linux `PTRACE_O_*` options bitmask validation (`PTRACE_O_TRACESYSGOOD`, `PTRACE_O_TRACEFORK`, `PTRACE_O_TRACEVFORK`, `PTRACE_O_TRACECLONE`, `PTRACE_O_TRACEEXEC`, `PTRACE_O_TRACEVFORKDONE`, `PTRACE_O_TRACEEXIT`, `PTRACE_O_TRACESECCOMP`, `PTRACE_O_EXITKILL`).
- Automatic tracer-exit cleanup in `deliver_exit` / `remove_process`: detaches normal tracees and terminates `PTRACE_O_EXITKILL` tracees with `-SIGKILL`.
- Structural invariant checking (`verify_invariants`) and insertion-order-independent FNV-1a state hashing (`hash_state`).

## Verification

```bash
cargo test -p ferrux-ptrace
cargo clippy -p ferrux-ptrace --all-targets -- -D warnings
```
