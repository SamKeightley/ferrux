//! Deterministic, zero-allocation IPMI v2.0 IPMB message framing and sequence table for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - IPMB request/response framing (`rs_addr`, `netfn_rslun`, `checksum1`, `rq_addr`, `rqseq_rqlun`,
//!   `cmd`, payload, `checksum2`) with strict two's-complement checksum validation
//!   ([`Errno::Einval`] on short buffers, [`Errno::Eio`] on checksum mismatch).
//! - [`CompletionCode`] decoding (`Ok`, `NodeBusy`, `InvalidCmd`, `Timeout`, `Unknown(u8)`).
//! - Fixed-capacity [`SeqTable`] for in-flight request/response matching.
//! - Deterministic [`SeqTable::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Minimum IPMB frame length: 6-byte header + trailing `checksum2`.
pub const IPMB_MIN_FRAME_LEN: usize = 7;
/// Maximum 6-bit IPMB requester sequence number (exclusive: `0..64`).
pub const IPMB_MAX_SEQ: u8 = 64;

/// IPMI v2.0 completion code subset.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum CompletionCode {
    /// `0x00`: Command completed normally.
    Ok,
    /// `0xC0`: Node busy.
    NodeBusy,
    /// `0xC1`: Invalid command.
    InvalidCmd,
    /// `0xC3`: Timeout while processing command.
    Timeout,
    /// Any other vendor/standard completion code.
    Unknown(u8),
}

impl CompletionCode {
    /// Decodes a raw IPMI completion code byte.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => Self::Ok,
            0xC0 => Self::NodeBusy,
            0xC1 => Self::InvalidCmd,
            0xC3 => Self::Timeout,
            other => Self::Unknown(other),
        }
    }

    /// Encodes this completion code to its raw wire byte.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Ok => 0x00,
            Self::NodeBusy => 0xC0,
            Self::InvalidCmd => 0xC1,
            Self::Timeout => 0xC3,
            Self::Unknown(v) => v,
        }
    }
}

/// Decoded IPMB request or response message frame.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct IpmbFrame<'a> {
    pub rs_addr: u8,
    pub netfn_rslun: u8,
    pub rq_addr: u8,
    pub rqseq_rqlun: u8,
    pub cmd: u8,
    pub data: &'a [u8],
}

impl<'a> IpmbFrame<'a> {
    /// Packs a 6-bit `netfn` and 2-bit `lun` into `netfn_rslun`.
    #[must_use]
    pub const fn pack_netfn_lun(netfn: u8, lun: u8) -> u8 {
        ((netfn & 0x3F) << 2) | (lun & 0x03)
    }

    /// Packs a 6-bit `seq` and 2-bit `lun` into `rqseq_rqlun`.
    #[must_use]
    pub const fn pack_seq_lun(seq: u8, lun: u8) -> u8 {
        ((seq & 0x3F) << 2) | (lun & 0x03)
    }

    /// Returns the 6-bit Network Function (`netfn`) field.
    #[must_use]
    pub const fn netfn(&self) -> u8 {
        self.netfn_rslun >> 2
    }

    /// Returns the 2-bit responder LUN field.
    #[must_use]
    pub const fn rslun(&self) -> u8 {
        self.netfn_rslun & 0x03
    }

    /// Returns the 6-bit requester sequence number (`rqseq`).
    #[must_use]
    pub const fn rqseq(&self) -> u8 {
        self.rqseq_rqlun >> 2
    }

    /// Returns the 2-bit requester LUN field.
    #[must_use]
    pub const fn rqlun(&self) -> u8 {
        self.rqseq_rqlun & 0x03
    }

    /// Computes total encoded frame length including header and both checksums.
    pub const fn encoded_len(&self) -> Result<usize, Errno> {
        match IPMB_MIN_FRAME_LEN.checked_add(self.data.len()) {
            Some(n) => Ok(n),
            None => Err(Errno::Einval),
        }
    }

    /// Encodes this IPMB frame with two's-complement checksums into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let total = self.encoded_len()?;
        let buf = out.get_mut(..total).ok_or(Errno::Einval)?;

        let csum1 = twos_complement_sum(&[self.rs_addr, self.netfn_rslun]);
        set_byte(buf, 0, self.rs_addr)?;
        set_byte(buf, 1, self.netfn_rslun)?;
        set_byte(buf, 2, csum1)?;
        set_byte(buf, 3, self.rq_addr)?;
        set_byte(buf, 4, self.rqseq_rqlun)?;
        set_byte(buf, 5, self.cmd)?;

        let data_end = 6usize.checked_add(self.data.len()).ok_or(Errno::Einval)?;
        if let Some(dst) = buf.get_mut(6..data_end) {
            dst.copy_from_slice(self.data);
        } else {
            return Err(Errno::Einval);
        }

        let body = buf.get(3..data_end).ok_or(Errno::Einval)?;
        let csum2 = twos_complement_sum(body);
        set_byte(buf, data_end, csum2)?;

        Ok(total)
    }

    /// Decodes and verifies an IPMB frame from `raw`.
    ///
    /// Returns [`Errno::Einval`] if `raw` is shorter than [`IPMB_MIN_FRAME_LEN`], or
    /// [`Errno::Eio`] if either `checksum1` or `checksum2` fails verification.
    pub fn decode(raw: &'a [u8]) -> Result<Self, Errno> {
        if raw.len() < IPMB_MIN_FRAME_LEN {
            return Err(Errno::Einval);
        }

        let hdr = raw.get(0..3).ok_or(Errno::Einval)?;
        if byte_sum(hdr) != 0 {
            return Err(Errno::Eio);
        }

        let body = raw.get(3..).ok_or(Errno::Einval)?;
        if byte_sum(body) != 0 {
            return Err(Errno::Eio);
        }

        let data_end = raw.len().checked_sub(1).ok_or(Errno::Einval)?;
        let data = raw.get(6..data_end).ok_or(Errno::Einval)?;

        Ok(Self {
            rs_addr: *raw.first().ok_or(Errno::Einval)?,
            netfn_rslun: *raw.get(1).ok_or(Errno::Einval)?,
            rq_addr: *raw.get(3).ok_or(Errno::Einval)?,
            rqseq_rqlun: *raw.get(4).ok_or(Errno::Einval)?,
            cmd: *raw.get(5).ok_or(Errno::Einval)?,
            data,
        })
    }
}

/// Metadata for an in-flight IPMB request tracked in [`SeqTable`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct InflightReq {
    pub seq: u8,
    pub netfn: u8,
    pub cmd: u8,
    pub rs_addr: u8,
    pub rq_addr: u8,
}

/// Fixed-capacity sequence-number tracking table for matching IPMB responses to requests.
#[derive(Debug)]
pub struct SeqTable<const MAX_INFLIGHT: usize = 64> {
    slots: [Option<InflightReq>; MAX_INFLIGHT],
    len: usize,
}

impl<const MAX_INFLIGHT: usize> Default for SeqTable<MAX_INFLIGHT> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_INFLIGHT: usize> SeqTable<MAX_INFLIGHT> {
    /// Creates an empty sequence tracking table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_INFLIGHT],
            len: 0,
        }
    }

    /// Number of active in-flight requests.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no requests are currently in flight.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Registers an in-flight request keyed by its 6-bit sequence number.
    pub fn register(&mut self, req: InflightReq) -> Result<(), Errno> {
        if req.seq >= IPMB_MAX_SEQ {
            return Err(Errno::Einval);
        }
        for existing in self.slots.iter().flatten() {
            if existing.seq == req.seq {
                return Err(Errno::Eexist);
            }
        }
        for slot in &mut self.slots {
            if slot.is_none() {
                *slot = Some(req);
                self.len = self.len.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Enospc)
    }

    /// Matches an incoming response frame to its in-flight request and removes the entry.
    pub fn complete(&mut self, resp: &IpmbFrame<'_>) -> Result<(InflightReq, CompletionCode), Errno> {
        let code_byte = *resp.data.first().ok_or(Errno::Einval)?;
        let code = CompletionCode::from_raw(code_byte);
        let seq = resp.rqseq();

        for slot in &mut self.slots {
            if let Some(req) = slot
                && req.seq == seq
                && req.cmd == resp.cmd
            {
                let matched = *req;
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return Ok((matched, code));
            }
        }

        Err(Errno::Enoent)
    }

    /// Cancels an in-flight request by sequence number.
    pub fn cancel(&mut self, seq: u8) -> Result<InflightReq, Errno> {
        for slot in &mut self.slots {
            if let Some(req) = slot
                && req.seq == seq
            {
                let removed = *req;
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return Ok(removed);
            }
        }
        Err(Errno::Enoent)
    }

    /// Hashes all in-flight entries deterministically in ascending `seq` order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        let mut sorted: [Option<InflightReq>; MAX_INFLIGHT] = [None; MAX_INFLIGHT];
        let mut count: usize = 0;
        for req in self.slots.iter().flatten() {
            if let Some(slot) = sorted.get_mut(count) {
                *slot = Some(*req);
                count = count.saturating_add(1);
            }
        }

        let mut i: usize = 1;
        while i < count {
            let mut j = i;
            while j > 0 {
                let prev = j.saturating_sub(1);
                let swap = match (sorted.get(prev), sorted.get(j)) {
                    (Some(Some(a)), Some(Some(b))) => a.seq > b.seq,
                    _ => false,
                };
                if swap {
                    sorted.swap(prev, j);
                    j = prev;
                } else {
                    break;
                }
            }
            i = i.saturating_add(1);
        }

        hasher.write_u64(count as u64);
        for req in sorted.iter().flatten() {
            hasher.write_u32(u32::from(req.seq));
            hasher.write_u32(u32::from(req.netfn));
            hasher.write_u32(u32::from(req.cmd));
            hasher.write_u32(u32::from(req.rs_addr));
            hasher.write_u32(u32::from(req.rq_addr));
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit deterministic hash of the current state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

/// Computes the two's-complement checksum byte such that `sum(bytes) + csum == 0 (mod 256)`.
#[must_use]
pub fn twos_complement_sum(bytes: &[u8]) -> u8 {
    0u8.wrapping_sub(byte_sum(bytes))
}

fn byte_sum(bytes: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum
}

fn set_byte(buf: &mut [u8], idx: usize, val: u8) -> Result<(), Errno> {
    let slot = buf.get_mut(idx).ok_or(Errno::Einval)?;
    *slot = val;
    Ok(())
}
