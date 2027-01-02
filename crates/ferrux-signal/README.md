# `ferrux-signal`

Deterministic, `no_std`, `#![forbid(unsafe_code)]`, zero-allocation implementation of Linux signal semantics (`kernel/signal.c`).

## Features

- **Standard & Real-Time Signal Numbers (`1..=64`)**:
  - `Signal` covers standard POSIX signals (`1..=31`) with Linux default actions (`Terminate`, `CoreDump`, `Ignore`, `Stop`, `Continue`).
  - `SignalNum` extends coverage to real-time signals (`SIGRTMIN = 32..=SIGRTMAX = 64`).
- **64-Bit `sigset_t` Masking (`SigSet`)**:
  - Standard (`1..=31`) and full 64-bit (`1..=64`) bitmask helpers (`from_raw_full`, `union_full`, `intersection_full`, `difference_full`, `complement`, `complement_full`, `is_subset_of`, `contains_realtime`, `lowest_num`).
  - Always enforces uncatchable `SIGKILL` / `SIGSTOP` stripping across `sigprocmask`, `rt_sigprocmask`, `sigsuspend`, `sigreturn`, and `sigaction` masks.
- **Pending Standard Coalescing vs. Real-Time FIFO Queuing**:
  - `PendingQueue` coalesces standard POSIX signals (`1..=31`) at one entry per signal number.
  - `PendingRtQueue` (`MAX_RT_PENDING_SIGNALS = 32`) FIFO-queues real-time signals (`32..=64`) with `SigInfo` / `SigCode` / `SigVal` payloads and returns `Errno::Eagain` when full.
  - Canonical delivery order selects the lowest-numbered unblocked signal across standard and RT sets (`1..=31` before `32..=64`), delivering duplicate RT signals in ascending `seq` order.
- **Alternate Signal Stack (`sigaltstack`) & Delivery Planning**:
  - `SigAltStack` validates `SS_DISABLE` / `SS_ONSTACK`, `MINSIGSTKSZ = 2048`, non-null base addresses, overflow checks, and rejects changes while active/on-stack with `Errno::Eperm`.
  - `DeliveryPlan` and `RtDeliveryOutcome` record `SA_ONSTACK`, `altstack_top`, `SA_RESTART`, `SA_NODEFER`, `SA_RESETHAND`, and `saved_mask` for `rt_sigreturn`.
- **Kernel-Facing Traits (`traits`)**:
  - `SignalProvider` abstracts send, mask, altstack, pending query, delivery, and `sigreturn` operations over `SignalTable`.
  - `SignalDeliveryHook` and `SignalTable::dispatch_with_hook` decouple delivery policy from scheduler/HAL frame setup.
- **Verification Invariants & Determinism**:
  - `verify_invariants()` and canonical-order `hash_state()` cover standard and RT actions, pending queues, blocked masks, and alternate stack state.
  - Existing Kani proof harnesses remain under `#[cfg(kani)]`.

## Verification

```sh
cargo test -p ferrux-signal
cargo clippy -p ferrux-signal --all-targets -- -D warnings
```
