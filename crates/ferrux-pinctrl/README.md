# `ferrux-pinctrl`

Deterministic, fixed-capacity, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap pin controller and pinmux state machine (`drivers/pinctrl/`).

- Per-pin electrical config (`PullBias`, `DriveStrength`, `open_drain`), exclusive ownership, atomic `select_group_mux`, `set_group_config`, and `release_group`.
- Queries: `owner_of`, `function_of`, `count_owned_by`, and insertion-order-independent `hash_state`.

```sh
cargo test -p ferrux-pinctrl
cargo clippy -p ferrux-pinctrl --all-targets -- -D warnings
```
