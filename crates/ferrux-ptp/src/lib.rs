// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation IEEE 1588 PTP header codec & Linux PHC clock model
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - 34-byte big-endian [`PtpHeader`] codec with strict length and PTPv2
//!   version validation (`Errno::Einval`).
//! - Deterministic [`PtpClock`] (PHC) software model supporting
//!   [`PtpClock::get_time_ns`], [`PtpClock::step_offset_ns`] (checked
//!   arithmetic), and [`PtpClock::adj_ppb`] bounded by `max_adj_ppb`.
//! - Deterministic [`PtpClock::hash_state`] and [`PtpClock::verify_invariants`]
//!   helpers for deterministic simulation testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed wire size of an IEEE 1588 PTPv2 common message header in bytes.
pub const PTP_HEADER_LEN: usize = 34;
/// IEEE 1588-2008 / PTPv2 protocol version number.
pub const PTP_VERSION_2: u8 = 2;
/// One billion parts-per-billion (1.0 ratio).
pub const PPB_SCALE: i128 = 1_000_000_000;

/// 34-byte big-endian IEEE 1588 PTPv2 common message header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PtpHeader {
    pub msg_type: u8,
    pub version_ptp: u8,
    pub message_length: u16,
    pub domain_number: u8,
    pub flags: u16,
    pub correction_field: i64,
    pub clock_identity: [u8; 8],
    pub port_number: u16,
    pub sequence_id: u16,
    pub control_field: u8,
    pub log_message_interval: i8,
}

impl PtpHeader {
    /// Validates header fields against PTPv2 wire invariants.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.msg_type > 0x0f {
            return Err(Errno::Einval);
        }
        if self.version_ptp != PTP_VERSION_2 {
            return Err(Errno::Einval);
        }
        if (self.message_length as usize) < PTP_HEADER_LEN {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the header in big-endian wire format into `out` (must be `>= 34` bytes).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        if out.len() < PTP_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let target = out.get_mut(..PTP_HEADER_LEN).ok_or(Errno::Einval)?;
        target.fill(0);

        if let Some(b) = target.get_mut(0) {
            *b = self.msg_type & 0x0f;
        }
        if let Some(b) = target.get_mut(1) {
            *b = self.version_ptp & 0x0f;
        }
        write_be_bytes(target, 2, &self.message_length.to_be_bytes())?;
        if let Some(b) = target.get_mut(4) {
            *b = self.domain_number;
        }
        // byte 5 reserved (minorSdoId = 0)
        write_be_bytes(target, 6, &self.flags.to_be_bytes())?;
        write_be_bytes(target, 8, &self.correction_field.to_be_bytes())?;
        // bytes 16..20 reserved (messageTypeSpecific = 0)
        write_be_bytes(target, 20, &self.clock_identity)?;
        write_be_bytes(target, 28, &self.port_number.to_be_bytes())?;
        write_be_bytes(target, 30, &self.sequence_id.to_be_bytes())?;
        if let Some(b) = target.get_mut(32) {
            *b = self.control_field;
        }
        if let Some(b) = target.get_mut(33) {
            *b = self.log_message_interval.cast_unsigned();
        }
        Ok(PTP_HEADER_LEN)
    }

    /// Decodes a 34-byte big-endian PTPv2 common message header from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < PTP_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let msg_type = buf.first().copied().ok_or(Errno::Einval)? & 0x0f;
        let version_ptp = buf.get(1).copied().ok_or(Errno::Einval)? & 0x0f;
        let message_length = u16::from_be_bytes(read_array::<2>(buf, 2)?);
        let domain_number = buf.get(4).copied().ok_or(Errno::Einval)?;
        let flags = u16::from_be_bytes(read_array::<2>(buf, 6)?);
        let correction_field = i64::from_be_bytes(read_array::<8>(buf, 8)?);
        let clock_identity = read_array::<8>(buf, 20)?;
        let port_number = u16::from_be_bytes(read_array::<2>(buf, 28)?);
        let sequence_id = u16::from_be_bytes(read_array::<2>(buf, 30)?);
        let control_field = buf.get(32).copied().ok_or(Errno::Einval)?;
        let log_message_interval = buf
            .get(33)
            .copied()
            .ok_or(Errno::Einval)?
            .cast_signed();

        let header = Self {
            msg_type,
            version_ptp,
            message_length,
            domain_number,
            flags,
            correction_field,
            clock_identity,
            port_number,
            sequence_id,
            control_field,
            log_message_interval,
        };
        header.validate()?;
        Ok(header)
    }
}

fn write_be_bytes(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    slice.copy_from_slice(src);
    Ok(())
}

fn read_array<const N: usize>(src: &[u8], offset: usize) -> Result<[u8; N], Errno> {
    let end = offset.checked_add(N).ok_or(Errno::Einval)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

/// Deterministic software PTP Hardware Clock (PHC) model.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PtpClock {
    base_time_ns: i64,
    last_raw_ns: u64,
    freq_adj_ppb: i64,
    max_adj_ppb: i64,
}

impl PtpClock {
    /// Creates a new [`PtpClock`] anchored at `initial_time_ns` with maximum
    /// frequency adjustment bound `max_adj_ppb` (`>= 0`).
    pub fn new(initial_time_ns: i64, max_adj_ppb: i64) -> Result<Self, Errno> {
        if max_adj_ppb < 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            base_time_ns: initial_time_ns,
            last_raw_ns: 0,
            freq_adj_ppb: 0,
            max_adj_ppb,
        })
    }

    /// Computes adjusted PHC time in nanoseconds at monotonic `raw_now_ns`.
    pub fn get_time_ns(&self, raw_now_ns: u64) -> Result<i64, Errno> {
        if raw_now_ns < self.last_raw_ns {
            return Err(Errno::Einval);
        }
        let elapsed = i128::from(raw_now_ns.saturating_sub(self.last_raw_ns));
        let ppb_delta = elapsed
            .checked_mul(i128::from(self.freq_adj_ppb))
            .and_then(|v| v.checked_div(PPB_SCALE))
            .ok_or(Errno::Eoverflow)?;
        let adjusted_elapsed = elapsed.checked_add(ppb_delta).ok_or(Errno::Eoverflow)?;
        let total = i128::from(self.base_time_ns)
            .checked_add(adjusted_elapsed)
            .ok_or(Errno::Eoverflow)?;
        i64::try_from(total).map_err(|_| Errno::Eoverflow)
    }

    /// Steps the PHC clock immediately by `offset_ns` at monotonic `raw_now_ns`.
    pub fn step_offset_ns(&mut self, offset_ns: i64, raw_now_ns: u64) -> Result<i64, Errno> {
        let cur = self.get_time_ns(raw_now_ns)?;
        let stepped = cur.checked_add(offset_ns).ok_or(Errno::Eoverflow)?;
        self.base_time_ns = stepped;
        self.last_raw_ns = raw_now_ns;
        Ok(stepped)
    }

    /// Sets the frequency adjustment in parts-per-billion (`|ppb| <= max_adj_ppb`),
    /// committing elapsed time prior to `raw_now_ns` under the previous rate.
    pub fn adj_ppb(&mut self, ppb: i64, raw_now_ns: u64) -> Result<i64, Errno> {
        if ppb.unsigned_abs() > self.max_adj_ppb.unsigned_abs() {
            return Err(Errno::Einval);
        }
        let committed = self.get_time_ns(raw_now_ns)?;
        self.base_time_ns = committed;
        self.last_raw_ns = raw_now_ns;
        self.freq_adj_ppb = ppb;
        Ok(ppb)
    }

    /// Returns the currently applied frequency adjustment in parts-per-billion.
    #[must_use]
    pub const fn freq_adj_ppb(&self) -> i64 {
        self.freq_adj_ppb
    }

    /// Returns the configured maximum absolute frequency adjustment in ppb.
    #[must_use]
    pub const fn max_adj_ppb(&self) -> i64 {
        self.max_adj_ppb
    }

    /// Verifies clock adjustment bounds.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        self.max_adj_ppb >= 0 && self.freq_adj_ppb.unsigned_abs() <= self.max_adj_ppb.unsigned_abs()
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the PHC state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.base_time_ns.cast_unsigned());
        hasher.write_u64(self.last_raw_ns);
        hasher.write_u64(self.freq_adj_ppb.cast_unsigned());
        hasher.write_u64(self.max_adj_ppb.cast_unsigned());
        hasher.finish()
    }
}
