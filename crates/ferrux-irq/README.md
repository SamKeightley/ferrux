# `ferrux-irq`

Deterministic, fixed-capacity, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap IRQ domain and interrupt descriptor state machine for Ferrux (`kernel/irq/`).

## Capabilities

- **Strict bijection:** `IrqDomain<MAX_IRQS>` maps `Virq <-> Hwirq` uniquely, rejecting duplicate virtual or hardware lines with `Errno::Eexist` and full tables with `Errno::Enospc`.
- **Affinity & masking invariants:** `CpuMask` models logical CPUs `0..64` with bounds checks (`Errno::Einval` for `cpu >= 64`). `set_affinity` rejects `CpuMask::EMPTY` (`Errno::Einval`). Supports independent explicit `mask`/`unmask` and nested `disable`/`enable` depth tracking (rejecting unbalanced enables).
- **Deterministic dispatch:** `raise`, `ack_next_pending`, `ack_next_pending_for_cpu`, `dispatch_next_for_cpu` (returning `IrqDispatch`), and `eoi` deterministically select the lowest eligible `virq` and prevent re-dispatch while `in_service`.
- **Inspection & hashing:** Provides `is_deliverable`, `pending_count`, `in_service_count`, and order-independent `hash_state` / `state_hash` (including affinity).

## Verification

```sh
cargo test -p ferrux-irq
cargo clippy -p ferrux-irq --all-targets -- -D warnings
```
