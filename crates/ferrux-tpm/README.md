# ferrux-tpm

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap TPM 2.0 PCR bank and command/response header model (`drivers/char/tpm/`).

## Implemented Semantics

- Fixed 24-slot 32-byte PCR bank (`PcrBank`) with per-slot `extend_count`.
- Locality-gated `extend_allowed` (`17..=20` require locality >= 1, `21..=22` require >= 2) and `reset_allowed` (`0..=15` never resettable, `16`/`23` localities `0..=4`, `17..=22` locality `4` only).
- Command/response header framing validation and deterministic FNV-1a `hash_state()`.
- Note: PCR extend uses deterministic domain-separated FNV-1a mixing in place of SHA-256 for zero-dependency modeling.

## Verification

```sh
cargo test -p ferrux-tpm
cargo clippy -p ferrux-tpm --all-targets -- -D warnings
```
