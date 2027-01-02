// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic TPM 2.0 command/response framing and 24-slot PCR bank model
//! for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`TpmCmdHeader`] and [`TpmRspHeader`]: 10-byte big-endian TPM 2.0 frame
//!   headers with strict tag and length validation.
//! - [`PcrBank`]: fixed 24-slot `[u8; 32]` PCR bank with deterministic
//!   software mixing for `extend`, `read`, and locality-gated `reset_locality`.
//! - Deterministic `hash_state` helper via `ferrux_types::DeterministicHasher`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed byte length of a TPM 2.0 command or response header.
pub const TPM_HEADER_SIZE: usize = 10;
/// Maximum allowed TPM 2.0 command or response size in bytes.
pub const TPM_MAX_CMD_SIZE: usize = 4096;

/// TPM 2.0 header tag indicating no authorization sessions (`TPM_ST_NO_SESSIONS`).
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// TPM 2.0 header tag indicating authorization sessions follow (`TPM_ST_SESSIONS`).
pub const TPM_ST_SESSIONS: u16 = 0x8002;

/// TPM 2.0 command code for `TPM2_PCR_Reset`.
pub const TPM_CC_PCR_RESET: u32 = 0x0000_013D;
/// TPM 2.0 command code for `TPM2_PCR_Read`.
pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
/// TPM 2.0 command code for `TPM2_PCR_Extend`.
pub const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;

/// TPM 2.0 success response code (`TPM_RC_SUCCESS`).
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;

/// Number of PCR slots in a standard TPM 2.0 bank.
pub const TPM_PCR_COUNT: usize = 24;
/// Digest byte length per PCR slot (SHA-256-sized 32-byte register).
pub const TPM_DIGEST_SIZE: usize = 32;
/// Maximum inclusive TPM 2.0 locality (`0..=4`).
pub const TPM_MAX_LOCALITY: u8 = 4;

const fn is_valid_tag(tag: u16) -> bool {
    tag == TPM_ST_NO_SESSIONS || tag == TPM_ST_SESSIONS
}

const fn is_valid_frame_size(size: u32) -> bool {
    let min_sz = TPM_HEADER_SIZE as u32;
    let max_sz = TPM_MAX_CMD_SIZE as u32;
    size >= min_sz && size <= max_sz
}

fn read_be_u16(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let b0 = *buf.get(offset).ok_or(Errno::Einval)?;
    let b1 = *buf
        .get(offset.checked_add(1).ok_or(Errno::Einval)?)
        .ok_or(Errno::Einval)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

fn read_be_u32(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let b0 = *buf.get(offset).ok_or(Errno::Einval)?;
    let b1 = *buf
        .get(offset.checked_add(1).ok_or(Errno::Einval)?)
        .ok_or(Errno::Einval)?;
    let b2 = *buf
        .get(offset.checked_add(2).ok_or(Errno::Einval)?)
        .ok_or(Errno::Einval)?;
    let b3 = *buf
        .get(offset.checked_add(3).ok_or(Errno::Einval)?)
        .ok_or(Errno::Einval)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn write_be_u16(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let bytes = val.to_be_bytes();
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    for (out, &b) in target.iter_mut().zip(bytes.iter()) {
        *out = b;
    }
    Ok(())
}

fn write_be_u32(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let bytes = val.to_be_bytes();
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    for (out, &b) in target.iter_mut().zip(bytes.iter()) {
        *out = b;
    }
    Ok(())
}

/// 10-byte big-endian TPM 2.0 command header (`tag`, `command_size`, `command_code`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct TpmCmdHeader {
    /// Session tag (`TPM_ST_NO_SESSIONS` or `TPM_ST_SESSIONS`).
    pub tag: u16,
    /// Total command byte length including the 10-byte header.
    pub command_size: u32,
    /// TPM 2.0 command code (`TPM_CC_*`).
    pub command_code: u32,
}

impl TpmCmdHeader {
    /// Constructs a validated command header.
    pub const fn new(tag: u16, command_size: u32, command_code: u32) -> Result<Self, Errno> {
        if !is_valid_tag(tag) || !is_valid_frame_size(command_size) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            tag,
            command_size,
            command_code,
        })
    }

    /// Decodes a 10-byte big-endian command header with strict tag and length validation.
    ///
    /// Rejects truncated buffers, frames smaller than [`TPM_HEADER_SIZE`],
    /// frames exceeding [`TPM_MAX_CMD_SIZE`], and buffers shorter than the
    /// declared `command_size`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < TPM_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        let tag = read_be_u16(buf, 0)?;
        let command_size = read_be_u32(buf, 2)?;
        let command_code = read_be_u32(buf, 6)?;
        if !is_valid_tag(tag) || !is_valid_frame_size(command_size) {
            return Err(Errno::Einval);
        }
        let declared = usize::try_from(command_size).map_err(|_| Errno::Einval)?;
        if buf.len() < declared {
            return Err(Errno::Einval);
        }
        Ok(Self {
            tag,
            command_size,
            command_code,
        })
    }

    /// Encodes the command header as 10 big-endian bytes into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if !is_valid_tag(self.tag)
            || !is_valid_frame_size(self.command_size)
            || dst.len() < TPM_HEADER_SIZE
        {
            return Err(Errno::Einval);
        }
        write_be_u16(dst, 0, self.tag)?;
        write_be_u32(dst, 2, self.command_size)?;
        write_be_u32(dst, 6, self.command_code)?;
        Ok(TPM_HEADER_SIZE)
    }
}

/// 10-byte big-endian TPM 2.0 response header (`tag`, `response_size`, `response_code`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct TpmRspHeader {
    /// Session tag (`TPM_ST_NO_SESSIONS` or `TPM_ST_SESSIONS`).
    pub tag: u16,
    /// Total response byte length including the 10-byte header.
    pub response_size: u32,
    /// TPM 2.0 response code (`TPM_RC_*`).
    pub response_code: u32,
}

impl TpmRspHeader {
    /// Constructs a validated response header.
    pub const fn new(tag: u16, response_size: u32, response_code: u32) -> Result<Self, Errno> {
        if !is_valid_tag(tag) || !is_valid_frame_size(response_size) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            tag,
            response_size,
            response_code,
        })
    }

    /// Decodes a 10-byte big-endian response header with strict tag and length validation.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < TPM_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        let tag = read_be_u16(buf, 0)?;
        let response_size = read_be_u32(buf, 2)?;
        let response_code = read_be_u32(buf, 6)?;
        if !is_valid_tag(tag) || !is_valid_frame_size(response_size) {
            return Err(Errno::Einval);
        }
        let declared = usize::try_from(response_size).map_err(|_| Errno::Einval)?;
        if buf.len() < declared {
            return Err(Errno::Einval);
        }
        Ok(Self {
            tag,
            response_size,
            response_code,
        })
    }

    /// Encodes the response header as 10 big-endian bytes into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if !is_valid_tag(self.tag)
            || !is_valid_frame_size(self.response_size)
            || dst.len() < TPM_HEADER_SIZE
        {
            return Err(Errno::Einval);
        }
        write_be_u16(dst, 0, self.tag)?;
        write_be_u32(dst, 2, self.response_size)?;
        write_be_u32(dst, 6, self.response_code)?;
        Ok(TPM_HEADER_SIZE)
    }
}

/// Returns `true` if `locality` (`0..=4`) is permitted to extend `pcr_idx`.
#[must_use]
pub const fn extend_allowed(pcr_idx: usize, locality: u8) -> bool {
    if pcr_idx >= TPM_PCR_COUNT || locality > TPM_MAX_LOCALITY {
        return false;
    }
    match pcr_idx {
        17..=20 => locality >= 1,
        21..=22 => locality >= 2,
        _ => true,
    }
}

/// Returns `true` if `locality` (`0..=4`) is permitted to reset `pcr_idx`.
///
/// Static PCRs `0..=15` are never resettable. Debug/application PCRs `16` and
/// `23` are resettable at localities `0..=4`. DRTM PCRs `17..=22` are
/// resettable only at locality `4`.
#[must_use]
pub const fn reset_allowed(pcr_idx: usize, locality: u8) -> bool {
    if pcr_idx >= TPM_PCR_COUNT || locality > TPM_MAX_LOCALITY {
        return false;
    }
    match pcr_idx {
        16 | 23 => true,
        17..=22 => locality == TPM_MAX_LOCALITY,
        _ => false,
    }
}

/// Deterministic software mixing replacing SHA-256 extend for this `no_std`,
/// zero-dependency state-machine model.
///
/// Uses four domain-separated FNV-1a 64-bit lanes over `(pcr_idx, old, digest)`.
fn mix_pcr_digest(
    pcr_idx: usize,
    old: &[u8; TPM_DIGEST_SIZE],
    incoming: &[u8; TPM_DIGEST_SIZE],
) -> [u8; TPM_DIGEST_SIZE] {
    let mut out = [0u8; TPM_DIGEST_SIZE];
    let idx_u32 = u32::try_from(pcr_idx).unwrap_or(0);
    for lane in 0u32..4 {
        let mut h = DeterministicHasher::new();
        h.write_u32(0x5043_5232 ^ lane.wrapping_mul(0x9E37_79B9));
        h.write_u32(idx_u32);
        h.write_bytes(old);
        h.write_bytes(incoming);
        h.write_u32(lane);
        let word = h.finish().to_le_bytes();
        let start = (lane as usize).saturating_mul(8);
        let end = start.saturating_add(8);
        if let Some(dst) = out.get_mut(start..end) {
            for (d, &s) in dst.iter_mut().zip(word.iter()) {
                *d = s;
            }
        }
    }
    out
}

/// Fixed 24-slot TPM 2.0 PCR bank (`[u8; 32]` digests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrBank {
    pcrs: [[u8; TPM_DIGEST_SIZE]; TPM_PCR_COUNT],
    extend_counts: [u64; TPM_PCR_COUNT],
}

impl Default for PcrBank {
    fn default() -> Self {
        Self::new()
    }
}

impl PcrBank {
    /// Constructs a zero-initialized 24-slot PCR bank.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pcrs: [[0u8; TPM_DIGEST_SIZE]; TPM_PCR_COUNT],
            extend_counts: [0u64; TPM_PCR_COUNT],
        }
    }

    /// Reads the 32-byte digest at `pcr_idx`.
    pub fn read(&self, pcr_idx: usize) -> Result<[u8; TPM_DIGEST_SIZE], Errno> {
        self.pcrs.get(pcr_idx).copied().ok_or(Errno::Einval)
    }

    /// Returns the number of `extend` operations performed on `pcr_idx` since init/reset.
    pub fn extend_count(&self, pcr_idx: usize) -> Result<u64, Errno> {
        self.extend_counts
            .get(pcr_idx)
            .copied()
            .ok_or(Errno::Einval)
    }

    /// Extends `pcr_idx` with `digest` under `locality`, returning the new digest.
    ///
    /// Returns [`Errno::Einval`] for out-of-range `pcr_idx` or `locality`, and
    /// [`Errno::Eperm`] when the requested locality is not allowed to extend
    /// that PCR slot.
    pub fn extend(
        &mut self,
        pcr_idx: usize,
        digest: &[u8; TPM_DIGEST_SIZE],
        locality: u8,
    ) -> Result<[u8; TPM_DIGEST_SIZE], Errno> {
        if pcr_idx >= TPM_PCR_COUNT || locality > TPM_MAX_LOCALITY {
            return Err(Errno::Einval);
        }
        if !extend_allowed(pcr_idx, locality) {
            return Err(Errno::Eperm);
        }
        let slot = self.pcrs.get_mut(pcr_idx).ok_or(Errno::Einval)?;
        let next = mix_pcr_digest(pcr_idx, slot, digest);
        *slot = next;
        if let Some(cnt) = self.extend_counts.get_mut(pcr_idx) {
            *cnt = cnt.saturating_add(1);
        }
        Ok(next)
    }

    /// Resets `pcr_idx` to all zeroes if `locality` is permitted to reset it.
    ///
    /// Returns [`Errno::Einval`] for out-of-range `pcr_idx` or `locality`, and
    /// [`Errno::Eperm`] for non-resettable PCRs (`0..=15`) or insufficient locality.
    pub fn reset_locality(&mut self, pcr_idx: usize, locality: u8) -> Result<(), Errno> {
        if pcr_idx >= TPM_PCR_COUNT || locality > TPM_MAX_LOCALITY {
            return Err(Errno::Einval);
        }
        if !reset_allowed(pcr_idx, locality) {
            return Err(Errno::Eperm);
        }
        let slot = self.pcrs.get_mut(pcr_idx).ok_or(Errno::Einval)?;
        *slot = [0u8; TPM_DIGEST_SIZE];
        if let Some(cnt) = self.extend_counts.get_mut(pcr_idx) {
            *cnt = 0;
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest over all 24 PCRs and extend counts.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        for (idx, digest) in self.pcrs.iter().enumerate() {
            hasher.write_u64(u64::try_from(idx).unwrap_or(0));
            hasher.write_bytes(digest);
            if let Some(&cnt) = self.extend_counts.get(idx) {
                hasher.write_u64(cnt);
            }
        }
        hasher.finish()
    }
}
