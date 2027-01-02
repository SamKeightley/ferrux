# ferrux-csprng

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap ChaCha20 CSPRNG (`crypto/`, `drivers/char/random.c`).

## Implemented Semantics

- RFC 8439 ChaCha20 quarter-round and block function verified against official test vectors.
- Unseeded error enforcement (`CsprngError::Unseeded` -> `Errno::Eagain`) across `fill_bytes` and `getrandom` (`GRND_NONBLOCK`, `GRND_RANDOM`).
- Counter rollover protection (`CsprngError::CounterExhausted` -> `Errno::Eoverflow`) and explicit reseed divergence.
- Snapshot/restore replay determinism and `hash_state()`.

## Verification

```sh
cargo test -p ferrux-csprng
cargo clippy -p ferrux-csprng --all-targets -- -D warnings
```
