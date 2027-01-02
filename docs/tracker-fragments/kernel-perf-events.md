# Tracker Fragment: `kernel/events/` (`ferrux-perf`)

Branch: `feat/kernel-perf-events` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-perf/`, `docs/tracker-fragments/kernel-perf-events.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `kernel/events/` | `crates/ferrux-perf/src/lib.rs`, `crates/ferrux-perf/src/ioctl.rs` | Partial (unwired) | **Partial** (unwired) | Added `PerfIoctl` (`Enable`, `Disable`, `Reset`, `Period`, `PauseOutput`), `PerfRead::scaled_value()` overflow-safe multiplexing scaling, `drain_samples()`, `detach_and_close_group()`, and `verify_invariants()`. |

## Explicit Remaining Gaps

- Not yet wired into `ferrux-kernel` syscall dispatch (`perf_event_open`).
- No hardware PMU register backend or callchain/stack sampling records yet.

## Verification

- `cargo test -p ferrux-perf`: **5 passed; 0 failed; 0 ignored** (4 `perf_it` + 1 `perf_ioctl`)
- `cargo clippy -p ferrux-perf --all-targets -- -D warnings`: **0 warnings / exit 0**
