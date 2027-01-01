# `ferrux-msg`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap SysV message queue subsystem for Ferrux (`ipc/msg.c` counterpart).

## Scope

- `MsgTable` / `MsgQueue`: bounded SysV message queues supporting `msgget` (`IPC_PRIVATE`, `IPC_CREAT`, `IPC_EXCL`), `msgctl` (`IPC_STAT`, `IPC_RMID`), `msgsnd`, and `msgrcv`.
- Standard Linux `mtype` selection (`0`, `> 0`, `MSG_EXCEPT`, `< 0` lowest `mtype <= |msgtyp|`) with FIFO tie-breaking.
- `MSG_NOERROR` truncation (otherwise `MsgError::E2big` leaving the queued message intact) and `IPC_RMID` tombstone history returning `MsgError::Eidrm`.

## Kernel-Facing Helpers

- Error model: `MsgError` preserves Linux UAPI codes including `ENOMSG` (`-42`) and `EIDRM` (`-43`) that are outside `ferrux_types::Errno`, with `to_kernel_ret`, `as_errno`, and `from_errno`.
- Inspection: `MsgTable::capacity`, `len`, `is_empty`, and `get`.
- Invariants: `MsgTable::check_invariants(&self) -> Result<(), Errno>` (alongside `verify_invariants(&self) -> bool`).
- Deterministic hashing: `MsgTable::hash_state_into(&self, &mut DeterministicHasher)` (alongside `hash_state(&self) -> u64`).

## Remaining Wiring

- Add `ferrux-msg` to `crates/ferrux-kernel/Cargo.toml` and wire `msgget`, `msgctl`, `msgsnd`, and `msgrcv` syscall handlers and `verify_all_invariants()`.
