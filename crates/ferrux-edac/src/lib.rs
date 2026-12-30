#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default number of memory DIMMs/channels tracked by `EdacController`.
pub const DEFAULT_NUM_DIMMS: usize = 8;
/// Default bounded error-log capacity in `EdacController`.
pub const DEFAULT_LOG_CAP: usize = 32;

/// Hamming(72, 64) codeword bit position (`1..=71`) for each data bit `0..=63`.
///
/// Positions `1, 2, 4, 8, 16, 32, 64` are reserved for check bits `c0..c6`.
const DATA_POSITIONS: [u8; 64] = [
    3, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21,
    22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 33, 34, 35, 36, 37, 38,
    39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54,
    55, 56, 57, 58, 59, 60, 61, 62, 63, 65, 66, 67, 68, 69, 70, 71,
];

/// Reverse map from Hamming position `0..=71` to data bit index (`0..=63`) or `u8::MAX`.
const POS_TO_DATA: [u8; 72] = [
    255, 255, 255, 0, 255, 1, 2, 3, 255, 4, 5, 6,
    7, 8, 9, 10, 255, 11, 12, 13, 14, 15, 16, 17,
    18, 19, 20, 21, 22, 23, 24, 25, 255, 26, 27, 28,
    29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52,
    53, 54, 55, 56, 255, 57, 58, 59, 60, 61, 62, 63,
];

/// Computes the 8-bit Hamming(72, 64) SEC-DED check byte for a 64-bit data word.
///
/// - Bits `0..=6` hold even-parity Hamming check bits `c0..c6`.
/// - Bit `7` holds overall even parity across all 64 data bits and `c0..c6`.
#[must_use]
pub fn encode_secded(data: u64) -> u8 {
    let mut check_bits: u8 = 0;
    let mut bit_idx: usize = 0;
    while bit_idx < 64 {
        if ((data >> bit_idx) & 1) == 1
            && let Some(&pos) = DATA_POSITIONS.get(bit_idx)
        {
            check_bits ^= pos;
        }
        bit_idx = bit_idx.saturating_add(1);
    }

    let parity = (data.count_ones().wrapping_add(check_bits.count_ones())) & 1;
    let overall_bit = (parity as u8) << 7;
    (check_bits & 0x7F) | overall_bit
}

/// Outcome of decoding a 64-bit data word with an 8-bit SEC-DED ECC byte.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum DecodeResult {
    /// No error detected.
    Clean(u64),
    /// Single-bit error detected and corrected.
    ///
    /// `bit_pos` is `0..=63` for data bits, `64..=70` for check bits `c0..c6`,
    /// and `71` for the overall parity bit `c7`.
    Corrected { value: u64, bit_pos: u8 },
    /// Double-bit (uncorrectable) error detected.
    Uncorrectable,
}

/// Decodes and corrects a `(data, ecc)` pair using Hamming(72, 64) SEC-DED.
#[must_use]
pub fn decode_secded(data: u64, ecc: u8) -> DecodeResult {
    let expected = encode_secded(data);
    let syndrome = (ecc ^ expected) & 0x7F;
    let total_parity = (data.count_ones().wrapping_add(ecc.count_ones())) & 1;

    match (syndrome, total_parity) {
        (0, 0) => DecodeResult::Clean(data),
        (0, _) => DecodeResult::Corrected {
            value: data,
            bit_pos: 71,
        },
        (syn, 0) => {
            let _ = syn;
            DecodeResult::Uncorrectable
        }
        (syn, _) => {
            if syn.is_power_of_two() {
                let check_idx = syn.trailing_zeros() as u8;
                return DecodeResult::Corrected {
                    value: data,
                    bit_pos: 64u8.saturating_add(check_idx),
                };
            }
            let Some(&data_idx) = POS_TO_DATA.get(syn as usize) else {
                return DecodeResult::Uncorrectable;
            };
            if data_idx >= 64 {
                return DecodeResult::Uncorrectable;
            }
            let corrected = data ^ (1u64 << data_idx);
            DecodeResult::Corrected {
                value: corrected,
                bit_pos: data_idx,
            }
        }
    }
}

/// Severity classification for recorded EDAC events.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum ErrorSeverity {
    Corrected,
    Uncorrectable,
}

impl ErrorSeverity {
    const fn as_u32(self) -> u32 {
        match self {
            Self::Corrected => 1,
            Self::Uncorrectable => 2,
        }
    }
}

/// Bounded log entry describing a single detected memory error event.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct EdacErrorEvent {
    pub dimm: usize,
    pub addr: u64,
    pub severity: ErrorSeverity,
    pub bit_pos: Option<u8>,
}

/// Per-DIMM/channel error counters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct DimmCounters {
    pub ce_count: u64,
    pub ue_count: u64,
}

/// Deterministic, fixed-capacity EDAC controller tracking per-DIMM CE/UE counters
/// and a bounded FIFO error log.
#[derive(Debug)]
pub struct EdacController<
    const NUM_DIMMS: usize = DEFAULT_NUM_DIMMS,
    const LOG_CAP: usize = DEFAULT_LOG_CAP,
> {
    counters: [DimmCounters; NUM_DIMMS],
    log: [Option<EdacErrorEvent>; LOG_CAP],
    log_head: u32,
    log_tail: u32,
    log_dropped: u64,
}

impl<const NUM_DIMMS: usize, const LOG_CAP: usize> Default for EdacController<NUM_DIMMS, LOG_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const NUM_DIMMS: usize, const LOG_CAP: usize> EdacController<NUM_DIMMS, LOG_CAP> {
    /// Creates a new EDAC controller with zeroed counters and an empty error log.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            counters: [const {
                DimmCounters {
                    ce_count: 0,
                    ue_count: 0,
                }
            }; NUM_DIMMS],
            log: [const { None }; LOG_CAP],
            log_head: 0,
            log_tail: 0,
            log_dropped: 0,
        }
    }

    /// Returns the number of queued error log entries.
    #[must_use]
    pub const fn log_len(&self) -> usize {
        self.log_tail.wrapping_sub(self.log_head) as usize
    }

    /// Returns the number of log entries dropped due to full log capacity.
    #[must_use]
    pub const fn log_dropped(&self) -> u64 {
        self.log_dropped
    }

    /// Returns the CE/UE counters for `dimm`.
    pub fn counters(&self, dimm: usize) -> Result<DimmCounters, Errno> {
        self.counters.get(dimm).copied().ok_or(Errno::Einval)
    }

    /// Decodes a `(data, ecc)` read on `(dimm, addr)`, updating CE/UE counters and the log.
    pub fn check_word(
        &mut self,
        dimm: usize,
        addr: u64,
        data: u64,
        ecc: u8,
    ) -> Result<DecodeResult, Errno> {
        let counter = self.counters.get_mut(dimm).ok_or(Errno::Einval)?;
        let result = decode_secded(data, ecc);
        match result {
            DecodeResult::Clean(_) => {}
            DecodeResult::Corrected { bit_pos, .. } => {
                counter.ce_count = counter.ce_count.saturating_add(1);
                self.push_log(EdacErrorEvent {
                    dimm,
                    addr,
                    severity: ErrorSeverity::Corrected,
                    bit_pos: Some(bit_pos),
                });
            }
            DecodeResult::Uncorrectable => {
                counter.ue_count = counter.ue_count.saturating_add(1);
                self.push_log(EdacErrorEvent {
                    dimm,
                    addr,
                    severity: ErrorSeverity::Uncorrectable,
                    bit_pos: None,
                });
            }
        }
        Ok(result)
    }

    fn push_log(&mut self, event: EdacErrorEvent) {
        if LOG_CAP == 0 || self.log_len() >= LOG_CAP {
            self.log_dropped = self.log_dropped.saturating_add(1);
            return;
        }
        let Some(idx) = (self.log_tail as usize).checked_rem(LOG_CAP) else {
            self.log_dropped = self.log_dropped.saturating_add(1);
            return;
        };
        if let Some(slot) = self.log.get_mut(idx) {
            *slot = Some(event);
            self.log_tail = self.log_tail.wrapping_add(1);
        } else {
            self.log_dropped = self.log_dropped.saturating_add(1);
        }
    }

    /// Pops the oldest error event from the bounded log.
    pub fn pop_event(&mut self) -> Option<EdacErrorEvent> {
        if self.log_len() == 0 || LOG_CAP == 0 {
            return None;
        }
        let idx = (self.log_head as usize).checked_rem(LOG_CAP)?;
        let slot = self.log.get_mut(idx)?;
        let ev = slot.take();
        self.log_head = self.log_head.wrapping_add(1);
        ev
    }

    /// Resets all per-DIMM CE/UE counters and clears the bounded error log.
    pub fn reset_counters(&mut self) {
        self.counters.fill(DimmCounters {
            ce_count: 0,
            ue_count: 0,
        });
        self.log.fill(None);
        self.log_head = 0;
        self.log_tail = 0;
        self.log_dropped = 0;
    }

    /// Deterministically hashes all DIMM counters, log entries, and drop count.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.counters.len() as u64);
        for (idx, c) in self.counters.iter().enumerate() {
            hasher.write_u32(idx as u32);
            hasher.write_u64(c.ce_count);
            hasher.write_u64(c.ue_count);
        }
        hasher.write_u32(self.log_head);
        hasher.write_u32(self.log_tail);
        hasher.write_u64(self.log_dropped);
        let count = self.log_len();
        let mut cursor = self.log_head;
        let mut seen: usize = 0;
        while seen < count {
            if let Some(idx) = (cursor as usize).checked_rem(LOG_CAP)
                && let Some(Some(ev)) = self.log.get(idx)
            {
                hasher.write_u64(ev.dimm as u64);
                hasher.write_u64(ev.addr);
                hasher.write_u32(ev.severity.as_u32());
                hasher.write_u32(u32::from(ev.bit_pos.unwrap_or(u8::MAX)));
            }
            cursor = cursor.wrapping_add(1);
            seen = seen.saturating_add(1);
        }
    }
}
