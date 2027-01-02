# `ferrux-pci`

Deterministic, zero-allocation (`#![no_std]`, `#![forbid(unsafe_code)]`) PCI configuration space primitives for Ferrux.

## Capabilities

- **Addressing (`Bdf`):** Bounds-checked bus/device/function construction (`device < 32`, `function < 8`) and PCIe ECAM byte-offset computation.
- **Type 0 Configuration Header (`PciHeaderType0`):** Little-endian encode/decode for fixed 256-byte buffers and bounded byte slices (`>= 64` bytes), multifunction/cap-list helpers, and unpopulated-slot detection (`vendor_id == 0xFFFF` via `decode_present`).
- **BAR Decoding, Sizing, and Validation:** `decode_bar` for 32-bit memory, 64-bit memory, and I/O BARs; `decode_bar_size` for standard probe-mask sizing with power-of-two checks; and `validate_bar_alignment` / `decode_bar_with_size` for natural alignment, slot-width agreement, and address-space overflow checks.
- **Bounded Capability Traversal:** `iter_capabilities` (standard `0x40..0x100` list with 64-bit visited mask) and `iter_ext_capabilities` (PCIe ECAM `>= 0x100` list with fixed 1024-bit visited bitset), both exposing `cycle_detected()` and `is_truncated()`.

## Testing

```bash
cargo test -p ferrux-pci
cargo clippy -p ferrux-pci --all-targets -- -D warnings
```
