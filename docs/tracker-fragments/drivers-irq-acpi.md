# Tracker Fragment — `kernel/irq/`, `drivers/acpi/`

- **Branch:** `feat/drivers-irq-acpi`
- **Base:** `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`
- **Crates Owned:** `crates/ferrux-acpi`, `crates/ferrux-irq`
- **Status:** Partial (safe table validation, affinity invariants, and deterministic dispatch complete; `ferrux-kernel` / `ferrux-hal-x86-64` wiring pending)

## What Changed

- **`ferrux-acpi`:** Added `RSDT_SIGNATURE`/`XSDT_SIGNATURE` constants, checksum- and alignment-validated `Rsdt`/`RsdtEntryIter` (4-byte entries) and `Xsdt`/`XsdtEntryIter` (8-byte entries) with deterministic `hash_state`, and typed `MadtEntry::parse` decoding (`LocalApic`, `IoApic`, `InterruptSourceOverride`, `LocalApicNmi`, `X2Apic`, `Gicc`, `Unknown`). Added integration tests covering RSDT/XSDT parsing, typed MADT decoding, and truncated/corrupt RSDP, RSDT, XSDT, and MADT rejection. Added `crates/ferrux-acpi/README.md`.
- **`ferrux-irq`:** Added `CpuMask` (64-CPU affinity mask with `cpu >= 64` bounds checks), `affinity` field and `set_affinity`/`affinity` methods (rejecting `CpuMask::EMPTY` with `Errno::Einval`), `IrqDispatch`, `dispatch_next_for_cpu`, `ack_next_pending_for_cpu`, `is_deliverable`, `pending_count`, and `in_service_count`. Included affinity in deterministic `hash_state`. Added integration tests covering mask bounds, affinity invariants, per-CPU deterministic dispatch, EOI gating, and hash sensitivity. Added `crates/ferrux-irq/README.md`.

## Remaining `ferrux-kernel` Wiring Steps

1. Add `ferrux-acpi` and `ferrux-irq` dependencies in `crates/ferrux-kernel/Cargo.toml` once `feat/hal-x86-64-adapters` merges.
2. Feed boot-time firmware RSDP/XSDT/MADT pointers through `Rsdp::parse`, `Xsdt::parse` (falling back to `Rsdt::parse`), and `MadtEntryIter` + `MadtEntry::parse` to populate Local APIC, I/O APIC, and ISO descriptors.
3. Map platform GSIs/ISOs into `IrqDomain`, apply CPU affinity masks via `set_affinity`, and dispatch external interrupts through `dispatch_next_for_cpu` paired with `eoi`.
