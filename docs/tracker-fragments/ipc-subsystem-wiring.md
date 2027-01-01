# Tracker Fragment: IPC & Eventfd Subsystem Wiring (`feat/ipc-subsystem-wiring`)

**Base Commit:** `b59dab54e5619d8628715b46249c84e14568cd1e`
**Owned Crates:** `ferrux-shm`, `ferrux-msg`, `ferrux-mqueue`, `ferrux-sem`, `ferrux-eventfd`

## Updated Matrix Rows

| Upstream `torvalds/linux` File | Ferrux Crate | Status | Verified Changes | Remaining `ferrux-kernel` / `ferrux-mm` Wiring |
| :--- | :--- | :--- | :--- | :--- |
| `ipc/shm.c` | `crates/ferrux-shm` | Partial (ready to wire) | Added `capacity`, `detach_all_for_pid`, `hash_state_into`, `check_invariants` (`Result<(), Errno>`), unit tests, and `README.md`. | Add dependency to `ferrux-kernel`, map `ShmSegment` ranges into `ferrux-mm` VMAs (`shmat`/`shmdt`), dispatch `shmget`/`shmctl`, call `detach_all_for_pid` in `do_exit`. |
| `ipc/msg.c` | `crates/ferrux-msg` | Partial (ready to wire) | Added `MsgError::as_errno`, `MsgTable::{capacity, len, is_empty, get, hash_state_into, check_invariants}`, unit tests, and `README.md`. | Add dependency to `ferrux-kernel`, dispatch `msgget`/`msgctl`/`msgsnd`/`msgrcv` (preserving `ENOMSG`/`EIDRM` via `to_kernel_ret`), hook `check_invariants`. |
| `ipc/mqueue.c` | `crates/ferrux-mqueue` | Partial (ready to wire) | Added `MqError::from_errno`, `POLLIN`/`POLLOUT`, `MqTable::{poll_events, close_process, hash_state_into, check_invariants}`, unit tests, and `README.md`. | Add dependency to `ferrux-kernel`, bind `MqDesc` into `ferrux-vfs` `FdTable`, hook `poll_events` into `ferrux-epoll`, call `close_process` in `do_exit`. |
| `ipc/sem.c` | `crates/ferrux-sem` | Partial (ready to wire) | Added `SemSet::{key, mode, nsems}`, `SemTable::{get, hash_state_into, check_invariants}`, unit tests, and `README.md`. | Add dependency to `ferrux-kernel`, dispatch `semget`/`semctl`/`semop`, call `exit_process` in `do_exit`, hook `check_invariants`. |
| `fs/eventfd.c` | `crates/ferrux-eventfd` | Partial (ready to wire) | Added `EventTable::{capacity, create_eventfd, create_signalfd, create_timerfd, eventfd_read, eventfd_write, poll_events, read_u64_bytes, write_u64_bytes}`, unit tests, and `README.md`. | Add dependency to `ferrux-kernel`, bind `EventId` into `ferrux-vfs` `FdTable`, dispatch `eventfd2`/`read`/`write`/`close`, hook `poll_events` into `ferrux-epoll`. |

## Alignment Notes (vs `ferrux-ipc` Read-Only Reference)

- All 5 crates are `#![cfg_attr(not(test), no_std)]` and `#![forbid(unsafe_code)]` with zero heap allocation.
- Invariant checks across all 5 crates now expose `Result<(), Errno>` (`check_invariants` / `verify_invariants`), matching `ferrux-ipc::PipeArena::verify_invariants`.
- Deterministic hashing across all 5 crates now supports streaming `&mut DeterministicHasher` (`hash_state_into` / `hash_state`).
- `ferrux-msg::MsgError` (`ENOMSG`, `EIDRM`) and `ferrux-mqueue::MqError` (`EMSGSIZE`) retain their local error enums to represent Linux UAPI codes absent from `ferrux_types::Errno`, with symmetric `as_errno` / `from_errno` / `to_kernel_ret` helpers.

## Verification Summary

- `cargo test -p ferrux-shm -p ferrux-msg -p ferrux-mqueue -p ferrux-sem -p ferrux-eventfd`: **43 passed, 0 failed** (17 unit tests + 26 integration tests; 0 doc-tests).
- `cargo clippy -p ferrux-shm -p ferrux-msg -p ferrux-mqueue -p ferrux-sem -p ferrux-eventfd --all-targets -- -D warnings`: **0 warnings**.
- **Not Run:** Full workspace test/clippy suite and `ferrux-kernel` integration tests (outside exclusive file ownership for this wave).
