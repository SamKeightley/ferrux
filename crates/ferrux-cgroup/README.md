# `ferrux-cgroup`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap model of the Linux cgroup v2 unified hierarchy and resource controllers (`kernel/cgroup/`).

## Features

- Unified hierarchy backed by a generational `Arena<CgroupNode, MAX_CGROUPS>` with sibling-name uniqueness and bounded depth (`MAX_DEPTH`).
- Hierarchical resource controllers with atomic ancestor-chain validation:
  - `pids.max` / `pids.current` enforcement (`Errno::Eagain`).
  - `memory.max` / `memory.high` / `memory.current` accounting, peak/event tracking (`Errno::Enomem`), and deterministic OOM victim selection.
  - `cpu.max` (quota / period) window accounting and throttling (`cpu.stat`).
  - `io.max` (`rbps` / `wbps` / `riops` / `wiops`) window accounting and throttling (`io.stat`).
- Effective limit queries across the ancestor chain: `effective_pids_max`, `effective_memory_max`, and `effective_cpu_max` (exact `u128` cross-multiplication for quota/period ratios).
- Atomic process lifecycle: `attach_proc`, `detach_proc`, `exit_proc` (returning reclaimed RSS bytes), and LCA-aware `migrate_proc`.
- Full tree and accounting verification (`verify_invariants`) covering topology, sibling uniqueness, `nr_children`/`nr_descendants`, sorted `procs` ordering, and exact recomputed `pids`/`memory` totals.
- Deterministic 64-bit FNV-1a state hashing (`hash_state`), including in-window I/O throttle counters (`window_read_bytes`, `window_write_bytes`, `window_read_ios`, `window_write_ios`).

## Verification

```bash
cargo test -p ferrux-cgroup
cargo clippy -p ferrux-cgroup --all-targets -- -D warnings
```
