# `ferrux-thermal`

Deterministic, fixed-capacity, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap thermal zone and cooling device subsystem (`drivers/thermal/`).

- Millicelsius temperature tracking, monotonically ordered trip points (`Active`, `Passive`, `Hot`, `Critical`) with hysteresis release.
- Cooling device clamping, `zone_temp`, `get_trip`, critical shutdown latch with safe `clear_critical_latch`, `verify_invariants`, and `hash_state`.

```sh
cargo test -p ferrux-thermal
cargo clippy -p ferrux-thermal --all-targets -- -D warnings
```
