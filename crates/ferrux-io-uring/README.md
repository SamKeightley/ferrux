# `ferrux-io-uring`

Deterministic, `no_std`, `#![forbid(unsafe_code)]`, zero-allocation implementation of Linux `io_uring` SQE/CQE ABI framing and ring dispatch (`io_uring/io_uring.c`).

## Features

- **`IoUringOpcode`**: Validated subset of `enum io_uring_op` (`Nop`, `Fsync`, `PollAdd`, `Close`, `Read`, `Write`).
- **`IoUringSqe` / `IoUringCqe`**: Canonical 64-byte SQE and 16-byte CQE little-endian ABI encoding/decoding (`encode_le`, `decode_le`), plus `IOSQE_*` flag constants and `IoUringSqe::validate_for_dispatch` (verifies opcode, known `IOSQE_*` flags, zeroed `pad2`, non-negative `fd` for fd-bearing ops, and non-null `addr` when `len > 0` for `Read`/`Write`).
- **`IoUring<SQ_CAP, CQ_CAP>`**: Wrapping `u32` head/tail FIFO rings with `submit_sqe`, `submit_batch`, `submit_validated`, `submit_validated_batch`, `complete_batch`, `drain_cqes`, `peek_sqe`, `peek_cqe`, `verify_invariants`, and deterministic `hash_state`.
- **`IoUringDispatcher` & `dispatch_batch`**: Kernel-facing dispatch trait that validates each SQE before invoking the handler and encodes `Err(errno)` directly as a negative `-errno` CQE (`IoUringCqe::from_errno`).

## Verification

```sh
cargo test -p ferrux-io-uring
cargo clippy -p ferrux-io-uring --all-targets -- -D warnings
```
