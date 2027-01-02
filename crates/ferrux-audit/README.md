# ferrux-audit

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Linux audit subsystem (`kernel/audit.c`).

## Implemented Semantics

- Fixed-capacity FIFO backlog with overflow tracking (`lost_count`).
- Rule filtering supporting `Never` suppression and `Always` emission.
- Per-window rate limiting (`rate_limited_count` and `Errno::Eagain`).
- `verify_invariants()` and deterministic FNV-1a `hash_state()` / `state_hash()`.

## Verification

```sh
cargo test -p ferrux-audit
cargo clippy -p ferrux-audit --all-targets -- -D warnings
```
