# `ferrux-shm`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap shared memory, named FIFO rings, and priority message queues for Ferrux (`ipc/shm.c` counterpart).

## Scope

- `ShmTable` / `ShmSegment`: POSIX (`shm_open`) and SysV (`shmget`, including `IPC_PRIVATE`) shared memory segments with explicit per-PID attach/detach tracking, write permissions, deferred destroy (`IPC_RMID` / `shm_unlink`), and `ShmTable::detach_all_for_pid` for `do_exit` cleanup.
- `FifoTable` / `FifoRing`: named fixed-capacity byte ring buffers (`EPIPE` / `EAGAIN` / EOF semantics; Sans-IO non-blocking).
- `MqTable` / `MessageQueue`: lightweight priority-ordered message queue table inside `IpcExtrasState`.

## Kernel-Facing Helpers

- Error model: `ferrux_types::Errno` directly across all public APIs.
- Invariants: `ShmTable::check_invariants(&self) -> Result<(), Errno>` (alongside `verify_invariants(&self) -> bool`).
- Deterministic hashing: `ShmTable::hash_state_into(&self, &mut DeterministicHasher)` (alongside `hash_state(&self) -> u64`).
- Process lifecycle: `ShmTable::detach_all_for_pid(&mut self, Pid, LogicalTick) -> usize`.
- Capacity inspection: `ShmTable::capacity(&self) -> usize`.

## Remaining Wiring

- Add `ferrux-shm` to `crates/ferrux-kernel/Cargo.toml`, map `ShmSegment` ranges into `ferrux-mm` VMAs (`shmat` / `shmdt`), dispatch `shmget`/`shmctl`/`shmat`/`shmdt`, and call `detach_all_for_pid` from `do_exit`.
