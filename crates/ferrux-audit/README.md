# `ferrux-audit`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap model of the Linux audit subsystem (`kernel/audit.c`, `kernel/auditfilter.c`).

## Features

- Structured `AuditKind` (`Syscall`, `Execve`, `Path`, `Avc`, `UserAuth`, `ConfigChange`) with `code()` and `from_code()` round-trip conversion.
- Filter rules (`AuditFilterRule`, `AuditAction::Never` / `Always`) with `add_rule`, order-preserving `remove_rule`, and `clear_rules`.
- Immutable configuration lock (`lock_immutable`, `is_locked`, `try_set_enabled`) mirroring Linux `audit_enabled = 2`.
- `AUDIT_GET`-style `status()` snapshot (`AuditStatus`).
- Fixed-window `RateLimit` and bounded FIFO backlog ring buffer with explicit `lost_count` and `rate_limited_count`.
- Atomic `pop_formatted()` into caller-provided buffers, `verify_invariants()`, and deterministic FNV-1a `state_hash()`.

## Verification

```bash
cargo test -p ferrux-audit
cargo clippy -p ferrux-audit --all-targets -- -D warnings
```
