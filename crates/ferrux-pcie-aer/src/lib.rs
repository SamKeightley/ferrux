#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation PCIe Advanced Error Reporting (AER)
//! extended capability model.
//!
//! Covers the 4-byte extended capability header (`cap_id = 0x0001`),
//! bounded 44-byte AER register-block encode/decode, uncorrectable error
//! status/mask/severity registers, correctable error status/mask registers
//! with write-1-to-clear (W1C) semantics, `first_error_ptr`, bounded
//! 4-DWORD TLP header log capture, deterministic bounded error-bit decoding
//! iterators, and a deterministic FNV-1a `hash_state()` helper.

use ferrux_types::{DeterministicHasher, Errno};

/// PCIe Extended Capability ID for Advanced Error Reporting (AER).
pub const PCIE_EXT_CAP_ID_AER: u16 = 0x0001;

/// Wire size of the PCIe Extended Capability Header in bytes.
pub const PCIE_EXT_CAP_HDR_LEN: usize = 4;

/// Minimum wire size of the core PCIe AER register block (header through Header Log DW3).
pub const PCIE_AER_CAP_LEN: usize = 0x2C;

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
pub const AER_UNC_ACSV: u32 = 1 << 21;
pub const AER_UNC_INT_ERR: u32 = 1 << 22;
pub const AER_UNC_MC_BLOCKED_TLP: u32 = 1 << 23;
pub const AER_UNC_ATOMIC_EGRESS: u32 = 1 << 24;
pub const AER_UNC_TLP_PREFIX_BLOCKED: u32 = 1 << 25;
pub const AER_UNC_POISON_TLP_EGRESS: u32 = 1 << 26;

/// Bitmask of all defined uncorrectable AER error status bits.
pub const AER_UNC_KNOWN_MASK: u32 = AER_UNC_DLP
    | AER_UNC_SDES
    | AER_UNC_POISON_TLP
    | AER_UNC_FCP
    | AER_UNC_COMP_TIME
    | AER_UNC_COMP_ABORT
    | AER_UNC_UNX_COMP
    | AER_UNC_RX_OVER
    | AER_UNC_MALF_TLP
    | AER_UNC_ECRC
    | AER_UNC_UNSUP
    | AER_UNC_ACSV
    | AER_UNC_INT_ERR
    | AER_UNC_MC_BLOCKED_TLP
    | AER_UNC_ATOMIC_EGRESS
    | AER_UNC_TLP_PREFIX_BLOCKED
    | AER_UNC_POISON_TLP_EGRESS;

// Correctable error bit positions (PCIe Base Spec 6.x Section 7.8.4.5).
pub const AER_COR_RCVR: u32 = 1 << 0;
pub const AER_COR_BAD_TLP: u32 = 1 << 6;
pub const AER_COR_BAD_DLLP: u32 = 1 << 7;
pub const AER_COR_REP_ROLL: u32 = 1 << 8;
pub const AER_COR_REP_TIMER: u32 = 1 << 12;
pub const AER_COR_ADV_NFAT: u32 = 1 << 13;
pub const AER_COR_INT_ERR: u32 = 1 << 14;
pub const AER_COR_HDR_LOG_OVR: u32 = 1 << 15;

/// Bitmask of all defined correctable AER error status bits.
pub const AER_COR_KNOWN_MASK: u32 = AER_COR_RCVR
    | AER_COR_BAD_TLP
    | AER_COR_BAD_DLLP
    | AER_COR_REP_ROLL
    | AER_COR_REP_TIMER
    | AER_COR_ADV_NFAT
    | AER_COR_INT_ERR
    | AER_COR_HDR_LOG_OVR;

/// Default fatal severity mask for newly initialized [`AerState`] instances.
pub const AER_DEFAULT_FATAL_SEVERITY: u32 =
    AER_UNC_DLP | AER_UNC_SDES | AER_UNC_FCP | AER_UNC_RX_OVER | AER_UNC_MALF_TLP;

/// Mask for the 5-bit `first_error_ptr` field in Advanced Error Capabilities and Control (`0x18`).
const AER_CAP_CTRL_FIRST_ERR_MASK: u32 = 0x1F;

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

/// Decoded uncorrectable AER error bit identity.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum AerUncorrectableKind {
    DataLinkProtocol,
    SurpriseDown,
    PoisonedTlp,
    FlowControlProtocol,
    CompletionTimeout,
    CompleterAbort,
    UnexpectedCompletion,
    ReceiverOverflow,
    MalformedTlp,
    EcrcError,
    UnsupportedRequest,
    AcsViolation,
    InternalError,
    McBlockedTlp,
    AtomicOpEgressBlocked,
    TlpPrefixBlocked,
    PoisonedTlpEgressBlocked,
    Unknown(u8),
}

impl AerUncorrectableKind {
    /// Decodes a single-bit uncorrectable error mask into its spec identity.
    #[must_use]
    pub const fn from_bit(bit: u32) -> Option<Self> {
        if bit.count_ones() != 1 {
            return None;
        }
        Some(match bit {
            AER_UNC_DLP => Self::DataLinkProtocol,
            AER_UNC_SDES => Self::SurpriseDown,
            AER_UNC_POISON_TLP => Self::PoisonedTlp,
            AER_UNC_FCP => Self::FlowControlProtocol,
            AER_UNC_COMP_TIME => Self::CompletionTimeout,
            AER_UNC_COMP_ABORT => Self::CompleterAbort,
            AER_UNC_UNX_COMP => Self::UnexpectedCompletion,
            AER_UNC_RX_OVER => Self::ReceiverOverflow,
            AER_UNC_MALF_TLP => Self::MalformedTlp,
            AER_UNC_ECRC => Self::EcrcError,
            AER_UNC_UNSUP => Self::UnsupportedRequest,
            AER_UNC_ACSV => Self::AcsViolation,
            AER_UNC_INT_ERR => Self::InternalError,
            AER_UNC_MC_BLOCKED_TLP => Self::McBlockedTlp,
            AER_UNC_ATOMIC_EGRESS => Self::AtomicOpEgressBlocked,
            AER_UNC_TLP_PREFIX_BLOCKED => Self::TlpPrefixBlocked,
            AER_UNC_POISON_TLP_EGRESS => Self::PoisonedTlpEgressBlocked,
            _ => Self::Unknown(bit.trailing_zeros() as u8),
        })
    }
}

/// Decoded correctable AER error bit identity.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum AerCorrectableKind {
    ReceiverError,
    BadTlp,
    BadDllp,
    ReplayNumRollover,
    ReplayTimerTimeout,
    AdvisoryNonFatal,
    InternalError,
    HeaderLogOverflow,
    Unknown(u8),
}

impl AerCorrectableKind {
    /// Decodes a single-bit correctable error mask into its spec identity.
    #[must_use]
    pub const fn from_bit(bit: u32) -> Option<Self> {
        if bit.count_ones() != 1 {
            return None;
        }
        Some(match bit {
            AER_COR_RCVR => Self::ReceiverError,
            AER_COR_BAD_TLP => Self::BadTlp,
            AER_COR_BAD_DLLP => Self::BadDllp,
            AER_COR_REP_ROLL => Self::ReplayNumRollover,
            AER_COR_REP_TIMER => Self::ReplayTimerTimeout,
            AER_COR_ADV_NFAT => Self::AdvisoryNonFatal,
            AER_COR_INT_ERR => Self::InternalError,
            AER_COR_HDR_LOG_OVR => Self::HeaderLogOverflow,
            _ => Self::Unknown(bit.trailing_zeros() as u8),
        })
    }
}

/// Decoded uncorrectable error entry yielded by [`AerUncorrIter`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DecodedUncorrectable {
    pub bit: u32,
    pub kind: AerUncorrectableKind,
    pub severity: AerSeverity,
}

/// Decoded correctable error entry yielded by [`AerCorrIter`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DecodedCorrectable {
    pub bit: u32,
    pub kind: AerCorrectableKind,
}

/// Bounded iterator (at most 32 steps) over unmasked uncorrectable AER error bits
/// in ascending bit order.
#[derive(Debug, Copy, Clone)]
pub struct AerUncorrIter {
    remaining: u32,
    severity_mask: u32,
}

impl Iterator for AerUncorrIter {
    type Item = DecodedUncorrectable;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let bit_pos = self.remaining.trailing_zeros();
        let bit = 1u32.checked_shl(bit_pos)?;
        self.remaining &= !bit;
        let kind = AerUncorrectableKind::from_bit(bit)?;
        let severity = if (self.severity_mask & bit) != 0 {
            AerSeverity::UncorrectableFatal
        } else {
            AerSeverity::UncorrectableNonFatal
        };
        Some(DecodedUncorrectable {
            bit,
            kind,
            severity,
        })
    }
}

/// Bounded iterator (at most 32 steps) over unmasked correctable AER error bits
/// in ascending bit order.
#[derive(Debug, Copy, Clone)]
pub struct AerCorrIter {
    remaining: u32,
}

impl Iterator for AerCorrIter {
    type Item = DecodedCorrectable;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let bit_pos = self.remaining.trailing_zeros();
        let bit = 1u32.checked_shl(bit_pos)?;
        self.remaining &= !bit;
        let kind = AerCorrectableKind::from_bit(bit)?;
        Some(DecodedCorrectable { bit, kind })
    }
}

/// Decodes active (`status & !mask`) uncorrectable AER error bits deterministically
/// in ascending bit order.
#[must_use]
pub const fn decode_uncorrectable_errors(status: u32, mask: u32, severity: u32) -> AerUncorrIter {
    AerUncorrIter {
        remaining: status & !mask,
        severity_mask: severity,
    }
}

/// Decodes active (`status & !mask`) correctable AER error bits deterministically
/// in ascending bit order.
#[must_use]
pub const fn decode_correctable_errors(status: u32, mask: u32) -> AerCorrIter {
    AerCorrIter {
        remaining: status & !mask,
    }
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
            uncorr_severity: AER_DEFAULT_FATAL_SEVERITY,
            corr_status: 0,
            corr_mask: 0,
            first_error_ptr: 0,
            header_log: [0u32; 4],
            header_log_valid: false,
        })
    }

    /// Decodes a 44-byte (`PCIE_AER_CAP_LEN`) little-endian PCIe AER extended capability
    /// register block from a bounded byte slice.
    ///
    /// Validates `cap_id == PCIE_EXT_CAP_ID_AER`, DWORD-aligned `next_offset`, and
    /// sets `header_log_valid` when an unmasked uncorrectable error matches `first_error_ptr`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let block = buf.get(0..PCIE_AER_CAP_LEN).ok_or(Errno::Einval)?;
        let header = ExtCapHeader::decode_aer(block)?;
        let uncorr_status = read_u32_le(block, 0x04)?;
        let uncorr_mask = read_u32_le(block, 0x08)?;
        let uncorr_severity = read_u32_le(block, 0x0C)?;
        let corr_status = read_u32_le(block, 0x10)?;
        let corr_mask = read_u32_le(block, 0x14)?;
        let cap_ctrl = read_u32_le(block, 0x18)?;
        let first_error_ptr = u8::try_from(cap_ctrl & AER_CAP_CTRL_FIRST_ERR_MASK)
            .map_err(|_| Errno::Einval)?;

        let header_log = [
            read_u32_le(block, 0x1C)?,
            read_u32_le(block, 0x20)?,
            read_u32_le(block, 0x24)?,
            read_u32_le(block, 0x28)?,
        ];

        let ptr_bit = 1u32
            .checked_shl(u32::from(first_error_ptr))
            .unwrap_or(0);
        let active_uncorr = uncorr_status & !uncorr_mask;
        let header_log_valid = (active_uncorr & ptr_bit) != 0;

        Ok(Self {
            header,
            uncorr_status,
            uncorr_mask,
            uncorr_severity,
            corr_status,
            corr_mask,
            first_error_ptr,
            header_log,
            header_log_valid,
        })
    }

    /// Encodes the core 44-byte (`PCIE_AER_CAP_LEN`) little-endian PCIe AER register block
    /// into `buf`.
    pub fn encode(&self, buf: &mut [u8]) -> Result<(), Errno> {
        let block = buf.get_mut(0..PCIE_AER_CAP_LEN).ok_or(Errno::Einval)?;
        let hdr_bytes = self.header.encode();
        write_bytes(block, 0x00, &hdr_bytes)?;
        write_u32_le(block, 0x04, self.uncorr_status)?;
        write_u32_le(block, 0x08, self.uncorr_mask)?;
        write_u32_le(block, 0x0C, self.uncorr_severity)?;
        write_u32_le(block, 0x10, self.corr_status)?;
        write_u32_le(block, 0x14, self.corr_mask)?;
        let cap_ctrl = u32::from(self.first_error_ptr) & AER_CAP_CTRL_FIRST_ERR_MASK;
        write_u32_le(block, 0x18, cap_ctrl)?;
        for (i, &dw) in self.header_log.iter().enumerate() {
            let off = i.checked_mul(4).and_then(|v| v.checked_add(0x1C)).ok_or(Errno::Einval)?;
            write_u32_le(block, off, dw)?;
        }
        Ok(())
    }

    /// Returns active (unmasked) uncorrectable error status bits.
    #[must_use]
    pub const fn active_uncorrectable(&self) -> u32 {
        self.uncorr_status & !self.uncorr_mask
    }

    /// Returns active (unmasked) correctable error status bits.
    #[must_use]
    pub const fn active_correctable(&self) -> u32 {
        self.corr_status & !self.corr_mask
    }

    /// Returns `true` if any active uncorrectable error is classified as fatal.
    #[must_use]
    pub const fn has_fatal(&self) -> bool {
        (self.active_uncorrectable() & self.uncorr_severity) != 0
    }

    /// Returns `true` if any active uncorrectable error is classified as non-fatal.
    #[must_use]
    pub const fn has_nonfatal(&self) -> bool {
        (self.active_uncorrectable() & !self.uncorr_severity) != 0
    }

    /// Returns a bounded iterator over active uncorrectable errors in ascending bit order.
    #[must_use]
    pub const fn decode_uncorrectable(&self) -> AerUncorrIter {
        decode_uncorrectable_errors(self.uncorr_status, self.uncorr_mask, self.uncorr_severity)
    }

    /// Returns a bounded iterator over active correctable errors in ascending bit order.
    #[must_use]
    pub const fn decode_correctable(&self) -> AerCorrIter {
        decode_correctable_errors(self.corr_status, self.corr_mask)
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
            let ptr_bit = 1u32
                .checked_shl(u32::from(self.first_error_ptr))
                .unwrap_or(0);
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

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let bytes: [u8; 4] = buf
        .get(offset..end)
        .ok_or(Errno::Einval)?
        .try_into()
        .map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(bytes))
}

fn write_bytes(buf: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(offset..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(src);
    Ok(())
}

fn write_u32_le(buf: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    write_bytes(buf, offset, &val.to_le_bytes())
}
