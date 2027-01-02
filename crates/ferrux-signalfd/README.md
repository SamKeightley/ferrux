# `ferrux-signalfd`

Deterministic, `no_std`, `#![forbid(unsafe_code)]`, zero-heap `signalfd4(2)` model (`fs/signalfd.c` / `kernel/signal.c` interface).

## Features

- **ABI & Queue (`lib.rs`)**: 128-byte little-endian `SignalfdSiginfo` encode/decode, `SignalfdFlags` (`SFD_NONBLOCK`, `SFD_CLOEXEC`), 64-bit `SignalMask`, bounded ring buffer, `read_into` (`EINVAL` on short buffer, `EAGAIN` when empty), `poll_events`, `verify_invariants`, and deterministic state hashing.
- **Linux Semantics (`semantics.rs`)**: `SIGKILL`/`SIGSTOP` uncatchable mask sanitization (`without_uncatchable`), `enqueue_linux` (uncatchable drop, standard-signal coalescing for `1..=31`, FIFO RT queuing for `32..=64`), `contains_pending_signo`, and `retain_masked`.

## Verification

```sh
cargo test -p ferrux-signalfd
cargo clippy -p ferrux-signalfd --all-targets -- -D warnings
```
