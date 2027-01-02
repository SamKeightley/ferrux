# Tracker Fragment: `fs/signalfd.c` / `kernel/signal.c` (`ferrux-signalfd`)

Branch: `feat/kernel-signalfd-semantics` (base `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`)
Owned paths: `crates/ferrux-signalfd/`, `docs/tracker-fragments/kernel-signalfd-semantics.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `fs/signalfd.c` / `kernel/signal.c` | `crates/ferrux-signalfd/src/lib.rs`, `crates/ferrux-signalfd/src/semantics.rs` | Partial (unwired) | **Partial** (unwired) | Added `SIGKILL`/`SIGSTOP` uncatchable mask sanitization (`without_uncatchable`), `enqueue_linux` (uncatchable drop, standard-signal coalescing for `1..=31`, FIFO RT queuing for `32..=64`), `contains_pending_signo`, and `retain_masked`. |

## Explicit Remaining Gaps

- Not yet wired into `ferrux-kernel` syscall dispatch (`signalfd4`) or task pending signal queues.
- Blocking `read` wait-queue integration is not yet wired.

## Verification

- `cargo test -p ferrux-signalfd`: **6 passed; 0 failed; 0 ignored** (5 `signalfd_it` + 1 `signalfd_semantics`)
- `cargo clippy -p ferrux-signalfd --all-targets -- -D warnings`: **0 warnings / exit 0**
