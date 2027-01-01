# `ferrux-sem`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap SysV semaphore sets subsystem (`ipc/sem.c` counterpart).

## Scope

- `SemTable` / `SemSet`: bounded SysV semaphore sets backed by generational `Arena` handles (`SemId`).
- `semget` (`IPC_PRIVATE`, `IPC_CREAT`, `IPC_EXCL`), `semctl` (`GETVAL`, `SETVAL`, `GETALL`, `SETALL`, `IPC_RMID`, `IPC_STAT`), and atomic multi-op `semop` with full rollback on block/error.
- Per-PID `SEM_UNDO` tracking with saturating exit cleanup via `SemTable::exit_process`.

## Kernel-Facing Helpers

- Error model: `ferrux_types::Errno` directly across all public APIs.
- Inspection: `SemTable::get(&self, SemId) -> Option<&SemSet>`, `SemSet::key`, `mode`, and `nsems`.
- Invariants: `SemTable::check_invariants(&self) -> Result<(), Errno>` (alongside `verify_invariants(&self) -> Result<(), &'static str>`).
- Deterministic hashing: `SemTable::hash_state_into(&self, &mut DeterministicHasher)` (alongside `hash_state(&self) -> u64`).

## Remaining Wiring

- Add `ferrux-sem` to `crates/ferrux-kernel/Cargo.toml`, wire `semget`/`semctl`/`semop` syscall dispatch, call `exit_process` on `do_exit`, and hook `check_invariants` into `verify_all_invariants()`.
