# `ferrux-mqueue`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap POSIX message queue subsystem (`/dev/mqueue`, `ipc/mqueue.c` counterpart).

## Scope

- `MqTable`: bounded namespace of named POSIX message queues and generational open descriptors (`MqDesc`).
- `mq_open` (`O_CREAT`, `O_EXCL`, `O_NONBLOCK`, `O_RDONLY`/`O_WRONLY`/`O_RDWR`), `mq_unlink` (deferred reclamation while open), `mq_close`, `mq_send`, `mq_receive`, `mq_getattr`, and `mq_setattr`.
- Priority-ordered delivery (`0..=MQ_PRIO_MAX`) with strict FIFO tie-breaking within equal priority levels.

## Kernel-Facing Helpers

- Error model: `MqError` preserves `EMSGSIZE` (`-90`) alongside `to_kernel_ret`, `as_errno`, and `from_errno`.
- Readiness: `MqTable::poll_events(&self, MqDesc) -> Result<u32, MqError>` returning `POLLIN` / `POLLOUT` bits matching `ferrux-eventfd`.
- Process exit cleanup: `MqTable::close_process(&mut self, Pid) -> usize`.
- Invariants: `MqTable::check_invariants(&self) -> Result<(), Errno>` (alongside `verify_invariants(&self) -> bool`).
- Deterministic hashing: `MqTable::hash_state_into(&self, &mut DeterministicHasher)` (alongside `hash_state(&self) -> u64`).

## Remaining Wiring

- Add `ferrux-mqueue` to `crates/ferrux-kernel/Cargo.toml`, mount `/dev/mqueue` or bind `MqDesc` into `ferrux-vfs` `FdTable`, hook `poll_events` into `ferrux-epoll`, and call `close_process` from `do_exit`.
