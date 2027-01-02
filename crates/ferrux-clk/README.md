# `ferrux-clk`

Deterministic, fixed-capacity, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Common Clock Framework tree (`drivers/clk/`).

- Node kinds: `FixedRate`, `Gate`, `Divider`, and `Mux`.
- Acyclic parent linking, refcounted `enable`/`disable` propagation, `lookup_by_name`, `parent`, `round_rate`, `set_rate`, `recalc_rate`, `verify_invariants`, and `hash_state`.

```sh
cargo test -p ferrux-clk
cargo clippy -p ferrux-clk --all-targets -- -D warnings
```
