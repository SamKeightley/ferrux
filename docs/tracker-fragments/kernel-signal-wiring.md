# Tracker Fragment: `kernel/signal.c`

Branch: `feat/kernel-signal-wiring` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-signal/`, `docs/tracker-fragments/kernel-signal-wiring.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `kernel/signal.c` | `crates/ferrux-signal/src/lib.rs`, `crates/ferrux-signal/src/altstack.rs`, `crates/ferrux-signal/src/rt.rs`, `crates/ferrux-signal/src/traits.rs` | Partial | **Partial** | Extended `SigSet` to full 64-bit Linux `sigset_t` masking (`1..=64`), preserved `SIGKILL`/`SIGSTOP` uncatchable invariants across `rt_sigprocmask`/`rt_sigaction`/`sigsuspend`/`sigreturn`/delivery, added `SignalNum` (`SIGRTMIN = 32..=SIGRTMAX = 64`), `SigInfo`/`SigCode`/`SigVal`, fixed-capacity FIFO `PendingRtQueue` (`Errno::Eagain` on full) alongside coalescing standard `PendingQueue`, added `SigAltStack` (`SS_ONSTACK`, `SS_DISABLE`, `MINSIGSTKSZ`, `Eperm` when active/on-stack), `DeliveryPlan`/`RtDeliveryOutcome` with `SA_ONSTACK`/`SA_RESTART`/`SA_NODEFER`/`SA_RESETHAND`, and kernel-facing `SignalProvider` + `SignalDeliveryHook` traits implemented by `SignalTable`. Backwards-compatible with all existing `ferrux-kernel` call sites. |

## Explicit Remaining Gaps

- **`kernel/signal.c` wiring:**
  - `ferrux-kernel` currently consumes standard `SignalTable` methods (`kill`, `sigaction`, `sigprocmask`, `deliver_next`) rather than `SignalProvider` / `deliver_next_with_rt` / `sigaltstack` / `rt_sigreturn`.
  - No thread-group shared signal queue (`CLONE_THREAD` / `tgkill`) or `SA_SIGINFO` userspace frame serialization yet.
  - No `signalfd` consumer integration (outside `ferrux-signal` ownership boundary).

## Verification

- `cargo test -p ferrux-signal`: **10 passed; 0 failed; 0 ignored** (4 unit tests + 6 integration tests in `tests/signal_semantics.rs`)
- `cargo clippy -p ferrux-signal --all-targets -- -D warnings`: **0 warnings / exit 0**
