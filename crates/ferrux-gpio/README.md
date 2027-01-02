# `ferrux-gpio`

Deterministic, fixed-capacity, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap GPIO chip and line controller (`drivers/gpio/`).

- Per-line exclusive ownership (`Ebusy`/`Eperm`), direction checks, active-low polarity inversion, bounded FIFO edge-event ring, and overflow counting.
- Owner-gated `set_direction`, `set_edge_trigger`, `set_debounce` (with nanosecond edge suppression), `is_requested`, and `hash_state`.

```sh
cargo test -p ferrux-gpio
cargo clippy -p ferrux-gpio --all-targets -- -D warnings
```
