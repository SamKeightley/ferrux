//! Deterministic, zero-allocation Linux RPMsg (`rpmsg_hdr`) framing codec and
//! fixed-capacity endpoint table for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]` implementation of:
//! - 16-byte little-endian [`RpmsgHdr`] (`src`, `dst`, `reserved`, `len`, `flags`)
//!   enforcing `reserved == 0`, `len <= MAX_RPMSG_PAYLOAD` (496 bytes), and exact
//!   slice length checks
//! - Fixed-capacity [`RpmsgEndpointTable`] mapping endpoint addresses to bounded
//!   ASCII names and destination addresses
//! - Deterministic `hash_state` helpers for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::str;
use ferrux_types::{DeterministicHasher, Errno};

/// Encoded byte length of [`RpmsgHdr`].
pub const RPMSG_HDR_SIZE: usize = 16;
/// Maximum payload byte length in a standard 512-byte RPMsg buffer (`512 - 16`).
pub const MAX_RPMSG_PAYLOAD: usize = 496;
/// Maximum byte length of an RPMsg endpoint name.
pub const RPMSG_NAME_SIZE: usize = 32;

/// Validates an RPMsg endpoint name:
/// non-empty, at most [`RPMSG_NAME_SIZE`] bytes, strictly ASCII, and no NUL bytes.
pub fn validate_rpmsg_name(name: &[u8]) -> Result<&str, Errno> {
    if name.is_empty() || name.len() > RPMSG_NAME_SIZE {
        return Err(Errno::Einval);
    }
    if !name.iter().all(|b| b.is_ascii() && *b != 0) {
        return Err(Errno::Einval);
    }
    str::from_utf8(name).map_err(|_| Errno::Einval)
}

/// 16-byte little-endian Linux RPMsg message header (`struct rpmsg_hdr`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct RpmsgHdr {
    pub src: u32,
    pub dst: u32,
    pub reserved: u32,
    pub len: u16,
    pub flags: u16,
}

impl RpmsgHdr {
    /// Validates `reserved == 0` and `(len as usize) <= MAX_RPMSG_PAYLOAD`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.reserved != 0 {
            return Err(Errno::Einval);
        }
        if (self.len as usize) > MAX_RPMSG_PAYLOAD {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the header as 16 little-endian bytes without validation.
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; RPMSG_HDR_SIZE] {
        let s = self.src.to_le_bytes();
        let d = self.dst.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        let l = self.len.to_le_bytes();
        let f = self.flags.to_le_bytes();
        [
            s[0], s[1], s[2], s[3], d[0], d[1], d[2], d[3], r[0], r[1], r[2], r[3], l[0], l[1],
            f[0], f[1],
        ]
    }

    /// Decodes and validates a 16-byte little-endian [`RpmsgHdr`] from `bytes`.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, Errno> {
        let (head, _) = bytes
            .split_first_chunk::<RPMSG_HDR_SIZE>()
            .ok_or(Errno::Einval)?;
        let (src_b, rest) = head.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (dst_b, rest) = rest.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (res_b, rest) = rest.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (len_b, rest) = rest.split_first_chunk::<2>().ok_or(Errno::Einval)?;
        let (flg_b, _) = rest.split_first_chunk::<2>().ok_or(Errno::Einval)?;

        let hdr = Self {
            src: u32::from_le_bytes(*src_b),
            dst: u32::from_le_bytes(*dst_b),
            reserved: u32::from_le_bytes(*res_b),
            len: u16::from_le_bytes(*len_b),
            flags: u16::from_le_bytes(*flg_b),
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Encodes a header and payload into `out`, enforcing exact length checks.
    pub fn encode_frame(&self, payload: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        if payload.len() != (self.len as usize) {
            return Err(Errno::Einval);
        }
        let total = RPMSG_HDR_SIZE.checked_add(payload.len()).ok_or(Errno::Einval)?;
        let target = out.get_mut(..total).ok_or(Errno::Einval)?;
        let (hdr_dst, data_dst) = target.split_at_mut(RPMSG_HDR_SIZE);
        hdr_dst.copy_from_slice(&self.to_le_bytes());
        data_dst.copy_from_slice(payload);
        Ok(total)
    }

    /// Decodes a complete RPMsg frame, enforcing exact `frame.len() == 16 + hdr.len`.
    pub fn decode_frame(frame: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let hdr = Self::from_le_bytes(frame)?;
        let expected = RPMSG_HDR_SIZE
            .checked_add(hdr.len as usize)
            .ok_or(Errno::Einval)?;
        if frame.len() != expected {
            return Err(Errno::Einval);
        }
        let payload = frame.get(RPMSG_HDR_SIZE..).ok_or(Errno::Einval)?;
        Ok((hdr, payload))
    }

    /// Computes a deterministic 64-bit hash of the header bytes.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&self.to_le_bytes());
        h.finish()
    }
}

/// Registered RPMsg endpoint record.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct RpmsgEndpoint {
    pub addr: u32,
    pub dst: u32,
    name: [u8; RPMSG_NAME_SIZE],
    name_len: usize,
}

impl RpmsgEndpoint {
    #[must_use]
    pub fn name(&self) -> &str {
        let slice = self.name.get(..self.name_len).unwrap_or(&[]);
        str::from_utf8(slice).unwrap_or("")
    }
}

/// Fixed-capacity table mapping RPMsg endpoint addresses to bounded ASCII names and destinations.
#[derive(Debug, Clone)]
pub struct RpmsgEndpointTable<const MAX_EPS: usize> {
    slots: [Option<RpmsgEndpoint>; MAX_EPS],
}

impl<const MAX_EPS: usize> Default for RpmsgEndpointTable<MAX_EPS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_EPS: usize> RpmsgEndpointTable<MAX_EPS> {
    /// Creates an empty endpoint table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_EPS],
        }
    }

    fn find_index(&self, addr: u32) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(ep) if ep.addr == addr))
    }

    /// Returns the number of registered endpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Registers a new endpoint. Rejects invalid names (`EINVAL`), duplicate
    /// addresses (`EEXIST`), and full tables (`ENOSPC`).
    pub fn register(&mut self, addr: u32, name: &[u8], dst: u32) -> Result<(), Errno> {
        let valid_name = validate_rpmsg_name(name)?;
        if self.find_index(addr).is_some() {
            return Err(Errno::Eexist);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        let mut name_buf = [0u8; RPMSG_NAME_SIZE];
        let raw = valid_name.as_bytes();
        if let Some(target) = name_buf.get_mut(..raw.len()) {
            target.copy_from_slice(raw);
        }
        *slot = Some(RpmsgEndpoint {
            addr,
            dst,
            name: name_buf,
            name_len: raw.len(),
        });
        Ok(())
    }

    /// Looks up a registered endpoint by local address.
    pub fn lookup(&self, addr: u32) -> Result<&RpmsgEndpoint, Errno> {
        let idx = self.find_index(addr).ok_or(Errno::Enoent)?;
        self.slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)
    }

    /// Removes and returns the endpoint registered at `addr`.
    pub fn remove(&mut self, addr: u32) -> Result<RpmsgEndpoint, Errno> {
        let idx = self.find_index(addr).ok_or(Errno::Enoent)?;
        self.slots
            .get_mut(idx)
            .and_then(Option::take)
            .ok_or(Errno::Enoent)
    }

    /// Computes a deterministic 64-bit hash over all endpoint table entries.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(MAX_EPS as u64);
        for slot in &self.slots {
            match slot {
                None => h.write_bytes(&[0]),
                Some(ep) => {
                    h.write_bytes(&[1]);
                    h.write_u32(ep.addr);
                    h.write_u32(ep.dst);
                    h.write_u64(ep.name_len as u64);
                    if let Some(n) = ep.name.get(..ep.name_len) {
                        h.write_bytes(n);
                    }
                }
            }
        }
        h.finish()
    }
}
