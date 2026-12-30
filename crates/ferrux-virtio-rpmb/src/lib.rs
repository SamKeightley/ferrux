// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation VirtIO-RPMB (Replay Protected Memory Block)
//! frame metadata codec and monotonic write-counter validator for Ferrux
//! (`no_std`, zero `unsafe`).
//!
//! Provides:
//! - [`RpmbFrameMeta`]: 28-byte big-endian RPMB frame metadata codec
//!   (`nonce`, `write_counter`, `address`, `block_count`, `result`, `req_resp`)
//!   matching the VirtIO-RPMB / JEDEC eMMC wire order.
//! - [`RpmbResult`]: result status enum (`Ok`, `GeneralFailure`, `AuthFailure`,
//!   `CounterFailure`, `AddressFailure`, `WriteFailure`, `ReadFailure`).
//! - [`RpmbCounterValidator`]: monotonic write-counter and nonce verifier
//!   rejecting stale counters with [`Errno::Eperm`] and mismatched nonces with
//!   [`Errno::Einval`].
//! - Deterministic `hash_state` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Serialized width of [`RpmbFrameMeta`] in bytes (`16 + 4 + 2 + 2 + 2 + 2`).
pub const RPMB_FRAME_META_LEN: usize = 28;
/// Width of the RPMB nonce field in bytes.
pub const RPMB_NONCE_LEN: usize = 16;

/// RPMB request code: program authentication key.
pub const VIRTIO_RPMB_REQ_PROGRAM_KEY: u16 = 0x0001;
/// RPMB request code: read monotonic write counter.
pub const VIRTIO_RPMB_REQ_GET_WRITE_COUNTER: u16 = 0x0002;
/// RPMB request code: authenticated data write.
pub const VIRTIO_RPMB_REQ_DATA_WRITE: u16 = 0x0003;
/// RPMB request code: authenticated data read.
pub const VIRTIO_RPMB_REQ_DATA_READ: u16 = 0x0004;
/// RPMB request code: read result register.
pub const VIRTIO_RPMB_REQ_RESULT_READ: u16 = 0x0005;

/// Decoded VirtIO-RPMB frame result status.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(u16)]
pub enum RpmbResult {
    /// Operation succeeded (`0x0000`).
    #[default]
    Ok = 0x0000,
    /// General failure (`0x0001`).
    GeneralFailure = 0x0001,
    /// Authentication MAC failure (`0x0002`).
    AuthFailure = 0x0002,
    /// Write counter failure (`0x0003`).
    CounterFailure = 0x0003,
    /// Address out of range (`0x0004`).
    AddressFailure = 0x0004,
    /// Write failure (`0x0005`).
    WriteFailure = 0x0005,
    /// Read failure (`0x0006`).
    ReadFailure = 0x0006,
}

impl RpmbResult {
    /// Decodes a raw 16-bit RPMB result code.
    ///
    /// Returns [`Errno::Einval`] for unknown result codes.
    pub const fn from_raw(raw: u16) -> Result<Self, Errno> {
        match raw {
            0x0000 => Ok(Self::Ok),
            0x0001 => Ok(Self::GeneralFailure),
            0x0002 => Ok(Self::AuthFailure),
            0x0003 => Ok(Self::CounterFailure),
            0x0004 => Ok(Self::AddressFailure),
            0x0005 => Ok(Self::WriteFailure),
            0x0006 => Ok(Self::ReadFailure),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw 16-bit wire value.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        self as u16
    }
}

/// 28-byte big-endian RPMB frame metadata block.
///
/// Wire layout (big-endian):
/// - `nonce: [u8; 16]` at `0..16`
/// - `write_counter: u32` at `16..20`
/// - `address: u16` at `20..22`
/// - `block_count: u16` at `22..24`
/// - `result: u16` at `24..26`
/// - `req_resp: u16` at `26..28`
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct RpmbFrameMeta {
    /// Request/response code (`VIRTIO_RPMB_REQ_*` or response equivalent).
    pub req_resp: u16,
    /// Raw result code (see [`RpmbResult`]).
    pub result: u16,
    /// Number of 256-byte RPMB blocks transferred.
    pub block_count: u16,
    /// Starting block address.
    pub address: u16,
    /// Monotonic write counter.
    pub write_counter: u32,
    /// Replay-protection nonce.
    pub nonce: [u8; RPMB_NONCE_LEN],
}

impl RpmbFrameMeta {
    /// Encodes the frame metadata into 28 big-endian bytes.
    #[must_use]
    pub fn encode_be(&self) -> [u8; RPMB_FRAME_META_LEN] {
        let mut out = [0u8; RPMB_FRAME_META_LEN];
        if let Some(s) = out.get_mut(0..16) {
            s.copy_from_slice(&self.nonce);
        }
        if let Some(s) = out.get_mut(16..20) {
            s.copy_from_slice(&self.write_counter.to_be_bytes());
        }
        if let Some(s) = out.get_mut(20..22) {
            s.copy_from_slice(&self.address.to_be_bytes());
        }
        if let Some(s) = out.get_mut(22..24) {
            s.copy_from_slice(&self.block_count.to_be_bytes());
        }
        if let Some(s) = out.get_mut(24..26) {
            s.copy_from_slice(&self.result.to_be_bytes());
        }
        if let Some(s) = out.get_mut(26..28) {
            s.copy_from_slice(&self.req_resp.to_be_bytes());
        }
        out
    }

    /// Decodes a 28-byte big-endian RPMB frame metadata block from `buf`.
    ///
    /// Returns [`Errno::Einval`] if `buf.len() < RPMB_FRAME_META_LEN`.
    pub fn decode_be(buf: &[u8]) -> Result<Self, Errno> {
        let nonce: [u8; RPMB_NONCE_LEN] = buf
            .get(0..16)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let wc_b: [u8; 4] = buf
            .get(16..20)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let addr_b: [u8; 2] = buf
            .get(20..22)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let bc_b: [u8; 2] = buf
            .get(22..24)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let res_b: [u8; 2] = buf
            .get(24..26)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let rr_b: [u8; 2] = buf
            .get(26..28)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;

        Ok(Self {
            req_resp: u16::from_be_bytes(rr_b),
            result: u16::from_be_bytes(res_b),
            block_count: u16::from_be_bytes(bc_b),
            address: u16::from_be_bytes(addr_b),
            write_counter: u32::from_be_bytes(wc_b),
            nonce,
        })
    }

    /// Decodes the [`RpmbResult`] status code from `self.result`.
    pub const fn decoded_result(&self) -> Result<RpmbResult, Errno> {
        RpmbResult::from_raw(self.result)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of this frame metadata.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&self.encode_be());
        h.finish()
    }
}

/// Monotonic write-counter and nonce replay-protection validator.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct RpmbCounterValidator {
    write_counter: u32,
}

impl RpmbCounterValidator {
    /// Creates a validator initialized to `initial_counter`.
    #[must_use]
    pub const fn new(initial_counter: u32) -> Self {
        Self {
            write_counter: initial_counter,
        }
    }

    /// Returns the current trusted monotonic write counter.
    #[must_use]
    pub const fn write_counter(&self) -> u32 {
        self.write_counter
    }

    /// Validates a response frame's nonce and ensures its write counter is not
    /// stale relative to the current trusted counter.
    ///
    /// Returns [`Errno::Einval`] on nonce mismatch and [`Errno::Eperm`] on a
    /// stale counter.
    pub fn validate_frame(
        &self,
        frame: &RpmbFrameMeta,
        expected_nonce: &[u8; RPMB_NONCE_LEN],
    ) -> Result<RpmbResult, Errno> {
        if frame.nonce != *expected_nonce {
            return Err(Errno::Einval);
        }
        if frame.write_counter < self.write_counter {
            return Err(Errno::Eperm);
        }
        frame.decoded_result()
    }

    /// Validates an authenticated write commit response and advances the
    /// monotonic write counter by exactly `1`.
    ///
    /// Returns [`Errno::Einval`] on nonce mismatch or invalid result code, and
    /// [`Errno::Eperm`] on stale/non-consecutive counter, counter overflow, or
    /// non-`Ok` device result.
    pub fn commit_write(
        &mut self,
        frame: &RpmbFrameMeta,
        expected_nonce: &[u8; RPMB_NONCE_LEN],
    ) -> Result<u32, Errno> {
        if frame.nonce != *expected_nonce {
            return Err(Errno::Einval);
        }
        let status = frame.decoded_result()?;
        if status != RpmbResult::Ok {
            return Err(Errno::Eperm);
        }
        let expected_next = self.write_counter.checked_add(1).ok_or(Errno::Eperm)?;
        if frame.write_counter != expected_next {
            return Err(Errno::Eperm);
        }
        self.write_counter = expected_next;
        Ok(self.write_counter)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the validator state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.write_counter);
        h.finish()
    }
}
