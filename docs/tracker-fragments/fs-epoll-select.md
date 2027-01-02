# Tracker Fragment: Epoll & Select (`fs-epoll-select`)

**Branch:** `feat/fs-epoll-select` (base `main` at `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
**Scope:** `crates/ferrux-epoll/`, `docs/tracker-fragments/fs-epoll-select.md` (zero `ferrux-procnet*`, `ferrux-kernel`, root `Cargo.toml`, or `.github/workflows/` edits).

## Verified Status

Extended `crates/ferrux-epoll/` with deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free `fs/select.c` fidelity:

- **`crates/ferrux-epoll/src/select.rs`**:
  - `FD_SETSIZE = 1024`, `POLLIN`, `POLLPRI`, `POLLOUT`, `POLLERR`, `POLLHUP`, `POLLNVAL`, `POLLRDHUP`, `PollFd`, `epoll_to_poll_bits`, `do_poll`, `FdSet`, and `do_select`.
  - Built directly on `ReadinessProvider` and `EpollFlags`.
- **`crates/ferrux-epoll/src/lib.rs`**: exported `pub mod select;` and re-exported public types/constants/functions.
- **`crates/ferrux-epoll/tests/select_it.rs`** and **`crates/ferrux-epoll/README.md`** updated.

## Test & Lint Results (Observed)

- `cargo test -p ferrux-epoll`: **22 passed, 0 failed** (9 unit, 7 `tests/epoll_it.rs`, 4 `tests/readiness_it.rs`, 2 `tests/select_it.rs`)
- `cargo clippy -p ferrux-epoll --all-targets -- -D warnings`: **0 warnings, 0 errors**
