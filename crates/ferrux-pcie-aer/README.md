# `ferrux-pcie-aer`

Deterministic, zero-allocation (`#![no_std]`, `#![forbid(unsafe_code)]`) PCIe Advanced Error Reporting (AER) extended capability model for Ferrux.

## Capabilities

- **Extended Capability Header (`ExtCapHeader`):** Encode/decode and validation for `cap_id = 0x0001`, 4-bit version, and DWORD-aligned 12-bit `next_offset`.
- **Register Block Encode/Decode (`AerState`):** Bounded 44-byte (`PCIE_AER_CAP_LEN`) little-endian wire serialization and deserialization across uncorrectable/correctable status, mask, severity, `first_error_ptr`, and 4-DWORD TLP header log registers.
- **Bounded Error Decoding:** `decode_uncorrectable_errors` and `decode_correctable_errors` iterate unmasked error bits in ascending bit order (strictly bounded to 32 steps), mapping bits to `AerUncorrectableKind` / `AerCorrectableKind` (including `Unknown(bit)` for reserved bits) and `AerSeverity`.
- **First-Error Latch & W1C Clearing:** Preserves `first_error_ptr` and `header_log` on subsequent uncorrectable errors until the first-error bit is cleared via write-1-to-clear (`clear_uncorr_status`), plus deterministic FNV-1a `hash_state()`.

## Workspace Status

`crates/ferrux-pcie-aer` is currently unlisted in the root `Cargo.toml` workspace members (kept untouched here to avoid parallel edit conflicts). Register `"crates/ferrux-pcie-aer"` in root `Cargo.toml` when integrating into the workspace.
