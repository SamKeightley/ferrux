# `ferrux-cpufreq`

Deterministic, fixed-capacity, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap CPUFreq policy and governor model (`drivers/cpufreq/`).

- Strictly ascending `Opp` table validation and `(min_khz, max_khz)` policy limits.
- Governors: `Performance`, `Powersave`, `Ondemand`, `Conservative`, and `Userspace`.
- Residency (`time_in_state`) and transition accounting with `reset_stats`, `opp_count`, `opp_at`, `verify_invariants`, and `hash_state`.

```sh
cargo test -p ferrux-cpufreq
cargo clippy -p ferrux-cpufreq --all-targets -- -D warnings
```
