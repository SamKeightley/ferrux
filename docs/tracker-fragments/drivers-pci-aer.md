# Tracker Fragment — `drivers/pci/` (PCI & PCIe AER)

- **Branch:** `feat/drivers-pci-aer`
- **Base:** `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`
- **Crates Owned:** `crates/ferrux-pci`, `crates/ferrux-pcie-aer`
- **Status:** Partial (PCI config/BAR sizing/alignment and PCIe AER bounded decoding hardened; `ferrux-pcie-aer` workspace registration pending root `Cargo.toml` edit)

## What Changed

- **`ferrux-pci`:**
  - Added bounded slice decoding (`PciHeaderType0::decode_slice`, `PCI_HEADER_SIZE = 64`), unpopulated-slot detection (`PCI_VENDOR_ID_NONE = 0xFFFF`, `is_vendor_present`, `PciHeaderType0::decode_present` returning `Errno::Enodev`), and `is_multifunction()` / `has_cap_list()` / `is_present()` helpers.
  - Added BAR sizing and validation (`decode_bar_size`, `validate_bar_alignment`, `decode_bar_with_size`, `PciBarInfo`, `PciBar::base_address`, `PciBar::is_aligned`) enforcing power-of-two sizing, minimum BAR windows, natural base alignment, slot-width agreement, and address-space overflow checks.
  - Added `cycle_detected()` and `is_truncated()` reporting to `PciCapIter`, and added bounded ECAM extended capability traversal (`PciExtCap`, `PciExtCapIter`, `iter_ext_capabilities`) with a fixed 1024-bit visited bitset (`no_std`, zero allocation).
  - Expanded `tests/pci_it.rs` (7 integration tests) and added `README.md`.
- **`ferrux-pcie-aer`:**
  - Added PCIe Base Spec 6.x uncorrectable/correctable bit definitions (`AER_UNC_KNOWN_MASK`, `AER_COR_KNOWN_MASK`, `AER_DEFAULT_FATAL_SEVERITY`).
  - Added bounded 44-byte (`PCIE_AER_CAP_LEN = 0x2C`) register-block encode/decode (`AerState::decode`, `AerState::encode`) without indexing or panics.
  - Added deterministic bounded error decoding iterators (`decode_uncorrectable_errors`, `decode_correctable_errors`, `AerUncorrIter`, `AerCorrIter`) and `AerUncorrectableKind` / `AerCorrectableKind` bit mappers plus `active_uncorrectable()`, `active_correctable()`, `has_fatal()`, and `has_nonfatal()` helpers.
  - Cleaned up `.unwrap()` usage in `tests/pcie_aer_it.rs` to satisfy workspace clippy lints (6 integration tests) and added `README.md`.

## Remaining Integration Steps

1. Add `"crates/ferrux-pcie-aer"` to root `Cargo.toml` workspace members (not edited here to avoid parallel merge conflicts with sibling workers).
2. Wire `ferrux-pci` and `ferrux-pcie-aer` into PCI bus enumeration / ECAM fault reporting in `ferrux-kernel` when ready.
