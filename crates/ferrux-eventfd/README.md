# `ferrux-eventfd`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap notification descriptors (`fs/eventfd.c`, `fs/signalfd.c`, `fs/timerfd.c` counterparts).

## Scope

- `Eventfd`: counter and `EFD_SEMAPHORE` modes with `EFD_NONBLOCK` / `EFD_CLOEXEC` validation and `EFD_COUNTER_MAX` overflow checks.
- `Signalfd`: bounded pending signal queue snapshot filtered by `SignalMask`.
- `Timerfd`: monotonic/realtime/boottime expiration counter with periodic reload.
- `EventTable`: fixed-capacity generational `Arena` table managing all three descriptor kinds.

## Kernel-Facing Helpers

- Error model: `ferrux_types::Errno` directly across all public APIs.
- Typed constructors: `EventTable::create_eventfd`, `create_signalfd`, and `create_timerfd`.
- Dispatch & Linux 8-byte ABI: `eventfd_read`, `eventfd_write`, `read_u64_bytes`, `write_u64_bytes`, and `poll_events` (`Ebadf` on stale handle, `Einval` on mismatched kind or short buffer).
- Capacity & invariants: `EventTable::capacity`, `verify_invariants(&self) -> Result<(), Errno>`, and `hash_state(&self, &mut DeterministicHasher)`.

## Remaining Wiring

- Add `ferrux-eventfd` to `crates/ferrux-kernel/Cargo.toml`, bind `EventId` into `ferrux-vfs` `FdTable`, dispatch `eventfd2`/`read`/`write`/`close`, and hook `poll_events` into `ferrux-epoll`.
