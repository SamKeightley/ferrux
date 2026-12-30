#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation PCIe Advanced Error Reporting (AER)
//! extended capability model.
//!
//! Covers the 4-byte extended capability header (`cap_id = 0x0001`),
//! uncorrectable error status/mask/severity registers, correctable error
//! status/mask registers with write-1-to-clear (W1C) semantics,
//! `first_error_ptr`, bounded 4-DWORD TLP header log capture, and a
//! deterministic FNV-1a `hash_state()` helper.

use ferrux_types::{DeterministicHasher, Errno};

/// PCIe Extended Capability ID for Advanced Error Reporting (AER).
pub const PCIE_EXT_CAP_ID_AER: u16 = 0x0001;

/// Wire size of the PCIe Extended Capability Header in bytes.
pub const PCIE_EXT_CAP_HDR_LEN: usize = 4;

// Uncorrectable error bit positions (PCIe Base Spec 6.x Section 7.8.4.2).
pub const AER_UNC_DLP: u32 = 1 << 4;
pub const AER_UNC_SDES: u32 = 1 << 5;
pub const AER_UNC_POISON_TLP: u32 = 1 << 12;
pub const AER_UNC_FCP: u32 = 1 << 13;
pub const AER_UNC_COMP_TIME: u32 = 1 << 14;
pub const AER_UNC_COMP_ABORT: u32 = 1 << 15;
pub const AER_UNC_UNX_COMP: u32 = 1 << 16;
pub const AER_UNC_RX_OVER: u32 = 1 << 17;
pub const AER_UNC_MALF_TLP: u32 = 1 << 18;
pub const AER_UNC_ECRC: u32 = 1 << 19;
pub const AER_UNC_UNSUP: u32 = 1 << 20;

// Correctable error bit positions (PCIe Base Spec 6.x Section 7.8.4.5).
pub const AER_COR_RCVR: u32 = 1 << 0;
pub const AER_COR_BAD_TLP: u32 = 1 << 6;
pub const AER_COR_BAD_DLLP: u32 = 1 << 7;
pub const AER_COR_REP_ROLL: u32 = 1 << 8;
pub const AER_COR_REP_TIMER: u32 = 1 << 12;
pub const AER_COR_ADV_NFAT: u32 = 1 << 13;

/// 4-byte little-endian PCIe Extended Capability Header:
/// `[15:0]` Capability ID, `[19:16]` Capability Version, `[31:20]` Next Offset.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ExtCapHeader {
    pub cap_id: u16,
    pub cap_version: u8,
    pub next_offset: u16,
}

impl ExtCapHeader {
    /// Creates a new AER extended capability header, validating that
    /// `cap_version <= 0x0F`, `next_offset <= 0x0FFF`, and `next_offset` is
    /// DWORD-aligned (`next_offset & 0x3 == 0`).
    pub const fn new_aer(cap_version: u8, next_offset: u16) -> Result<Self, Errno> {
        if cap_version > 0x0f || next_offset > 0x0fff || (next_offset & 0x3) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            cap_id: PCIE_EXT_CAP_ID_AER,
            cap_version,
            next_offset,
        })
    }

    /// Encodes the header into a 4-byte little-endian wire buffer.
    #[must_use]
    pub fn encode(self) -> [u8; PCIE_EXT_CAP_HDR_LEN] {
        let raw = u32::from(self.cap_id)
            | (u32::from(self.cap_version & 0x0f) << 16)
            | (u32::from(self.next_offset & 0x0fff) << 20);
        raw.to_le_bytes()
    }

    /// Decodes a 4-byte little-endian PCIe extended capability header and
    /// validates `cap_id == PCIE_EXT_CAP_ID_AER` and DWORD-aligned `next_offset`.
    pub fn decode_aer(buf: &[u8]) -> Result<Self, Errno> {
        let bytes: [u8; 4] = buf
            .get(0..4)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let raw = u32::from_le_bytes(bytes);
        let cap_id = u16::try_from(raw & 0xffff).map_err(|_| Errno::Einval)?;
        let cap_version = u8::try_from((raw >> 16) & 0x0f).map_err(|_| Errno::Einval)?;
        let next_offset = u16::try_from((raw >> 20) & 0x0fff).map_err(|_| Errno::Einval)?;
        if cap_id != PCIE_EXT_CAP_ID_AER || (next_offset & 0x3) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            cap_id,
            cap_version,
            next_offset,
        })
    }

    fn write_hash(self, h: &mut DeterministicHasher) {
        h.write_u32(u32::from(self.cap_id));
        h.write_u32(u32::from(self.cap_version));
        h.write_u32(u32::from(self.next_offset));
    }
}

/// Classification of a recorded PCIe error.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum AerSeverity {
    Correctable,
    UncorrectableNonFatal,
    UncorrectableFatal,
}

/// Error descriptor submitted to [`AerState::record_error`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum AerErrorKind {
    Correctable { bit: u32 },
    Uncorrectable { bit: u32, tlp_header: [u32; 4] },
}

/// Deterministic PCIe Advanced Error Reporting (AER) register model.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct AerState {
    pub header: ExtCapHeader,
    pub uncorr_status: u32,
    pub uncorr_mask: u32,
    pub uncorr_severity: u32,
    pub corr_status: u32,
    pub corr_mask: u32,
    pub first_error_ptr: u8,
    pub header_log: [u32; 4],
    pub header_log_valid: bool,
}

impl AerState {
    /// Creates a clean AER register block with default fatal severity bits
    /// (`DLP | SDES | FCP | RX_OVER | MALF_TLP`).
    pub const fn new(cap_version: u8, next_offset: u16) -> Result<Self, Errno> {
        let header = match ExtCapHeader::new_aer(cap_version, next_offset) {
            Ok(h) => h,
            Err(e) => return Err(e),
        };
        Ok(Self {
            header,
            uncorr_status: 0,
            uncorr_mask: 0,
            uncorr_severity: AER_UNC_DLP
                | AER_UNC_SDES
                | AER_UNC_FCP
                | AER_UNC_RX_OVER
                | AER_UNC_MALF_TLP,
            corr_status: 0,
            corr_mask: 0,
            first_error_ptr: 0,
            header_log: [0u32; 4],
            header_log_valid: false,
        })
    }

    /// Records a correctable or uncorrectable PCIe error.
    ///
    /// Rejects zero or multi-bit masks with `Errno::Einval`.
    /// For uncorrectable errors, captures `first_error_ptr` and `header_log`
    /// only when not already latched (first-error preservation).
    /// Returns the effective [`AerSeverity`], or `Ok(None)` if the bit is masked.
    pub fn record_error(&mut self, err: AerErrorKind) -> Result<Option<AerSeverity>, Errno> {
        match err {
            AerErrorKind::Correctable { bit } => {
                if bit.count_ones() != 1 {
                    return Err(Errno::Einval);
                }
                if (self.corr_mask & bit) != 0 {
                    return Ok(None);
                }
                self.corr_status |= bit;
                Ok(Some(AerSeverity::Correctable))
            }
            AerErrorKind::Uncorrectable { bit, tlp_header } => {
                if bit.count_ones() != 1 {
                    return Err(Errno::Einval);
                }
                if (self.uncorr_mask & bit) != 0 {
                    return Ok(None);
                }
                self.uncorr_status |= bit;
                if !self.header_log_valid {
                    let pos = u8::try_from(bit.trailing_zeros()).map_err(|_| Errno::Einval)?;
                    self.first_error_ptr = pos;
                    self.header_log = tlp_header;
                    self.header_log_valid = true;
                }
                let sev = if (self.uncorr_severity & bit) != 0 {
                    AerSeverity::UncorrectableFatal
                } else {
                    AerSeverity::UncorrectableNonFatal
                };
                Ok(Some(sev))
            }
        }
    }

    /// Write-1-to-clear (W1C) on the uncorrectable error status register.
    ///
    /// When the bit pointed to by `first_error_ptr` is cleared, resets
    /// `header_log_valid` so a subsequent uncorrectable error can latch.
    pub fn clear_uncorr_status(&mut self, w1c_mask: u32) {
        self.uncorr_status &= !w1c_mask;
        if self.header_log_valid {
            let ptr_bit = 1u32.checked_shl(u32::from(self.first_error_ptr)).unwrap_or(0);
            if (w1c_mask & ptr_bit) != 0 {
                self.header_log_valid = false;
                self.header_log = [0u32; 4];
                self.first_error_ptr = 0;
            }
        }
    }

    /// Write-1-to-clear (W1C) on the correctable error status register.
    pub fn clear_corr_status(&mut self, w1c_mask: u32) {
        self.corr_status &= !w1c_mask;
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the complete AER state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        self.header.write_hash(&mut h);
        h.write_u32(self.uncorr_status);
        h.write_u32(self.uncorr_mask);
        h.write_u32(self.uncorr_severity);
        h.write_u32(self.corr_status);
        h.write_u32(self.corr_mask);
        h.write_u32(u32::from(self.first_error_ptr));
        for &dw in &self.header_log {
            h.write_u32(dw);
        }
        h.write_u32(u32::from(self.header_log_valid));
        h.finish()
    }
}
