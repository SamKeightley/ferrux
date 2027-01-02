# `ferrux-epoll`

Deterministic, `no_std`, `#![forbid(unsafe_code)]`, zero-allocation implementation of Linux `epoll` (`fs/eventpoll.c`).

## Features

- **`EpollFlags` / `EpollEvent`**: Linux UAPI `include/uapi/linux/eventpoll.h` bitflags (`EPOLLIN`, `EPOLLPRI`, `EPOLLOUT`, `EPOLLERR`, `EPOLLHUP`, `EPOLLRDHUP`, `EPOLLONESHOT`, `EPOLLET`).
- **`EpollInstance`**: Fixed-capacity (`MAX_EPOLL_WATCHES = 64`) interest list maintained in strictly ascending `Fd` order for deterministic polling and `hash_state` output. Supports level-triggered, edge-triggered (`EPOLLET`), one-shot (`EPOLLONESHOT`), and always-reported `EPOLLERR | EPOLLHUP`.
- **`EpollTable`**: Generational handle arena (`MAX_EPOLL_INSTANCES = 16`) rejecting stale `EpollId` handles with `Errno::Ebadf`.
- **Unified readiness notifications (`readiness` module)**:
  - `ReadinessSourceKind`, `ReadinessSnapshot`, `ReadinessSource`, `ReadinessProvider`, and `EpollNotification`.
  - Canonical flag builders for `pipe_readiness`, `socket_readiness`, `eventfd_readiness`, and `tty_readiness`.
  - `EpollInstance::poll_with_provider`, `EpollInstance::would_trigger`, `EpollInstance::notify_fd`, and `EpollTable::notify_fd` for non-lossy push-based notifications across multiple epoll instances.

- **`poll(2)` / `select(2)` (`select` module, `fs/select.c`)**:
  - `FD_SETSIZE = 1024`, `POLL*` bitflags, `PollFd`, `epoll_to_poll_bits`, `do_poll`, `FdSet`, and `do_select` built directly on `ReadinessProvider` and `EpollFlags`.

## Verification

```sh
cargo test -p ferrux-epoll
cargo clippy -p ferrux-epoll --all-targets -- -D warnings
```
