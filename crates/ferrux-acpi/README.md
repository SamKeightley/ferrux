# `ferrux-acpi`

Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap firmware table parsers for Ferrux (`drivers/acpi/`).

## Capabilities

- **ACPI RSDP (`Rsdp`):** Parses and checksum-validates v1.0 (20-byte) and v2.0+ (36-byte+ extended) RSDP structures, rejecting short buffers, bad signatures, out-of-range lengths, and invalid wrapping 8-bit checksums.
- **ACPI SDT / RSDT / XSDT (`SdtHeader`, `SdtTable`, `Rsdt`, `Xsdt`):** Bounds-checked, checksum-validated table header and pointer-table parsers enforcing 4-byte (`RSDT`) and 8-byte (`XSDT`) entry alignment with safe iterators (`RsdtEntryIter`, `XsdtEntryIter`).
- **ACPI MADT (`MadtSummary`, `MadtEntryIter`, `MadtEntry`):** Extracts summary counts and decodes typed entries for Local APIC, I/O APIC, Interrupt Source Override, Local APIC NMI, x2APIC, and GICC, rejecting zero-length, overrun, and truncated entries.
- **ACPI FADT (`FadtSummary`):** Extracts core PM/boot fields plus optional ACPI 2.0+ reset and 64-bit extended addresses.
- **Flattened Devicetree (`Fdt`):** Big-endian header validation, memory-reservation iteration, structure-block token iteration, and depth/balance verification.
- **Deterministic hashing:** Every primary summary/table type exposes `hash_state(&self, &mut DeterministicHasher)`.

## Verification

```sh
cargo test -p ferrux-acpi
cargo clippy -p ferrux-acpi --all-targets -- -D warnings
```
