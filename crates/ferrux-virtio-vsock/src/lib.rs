//! Deterministic, zero-allocation VirtIO vsock header codec and credit-based flow-control tracker.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - 44-byte little-endian [`VirtioVsockHdr`] encode/decode validating [`VsockType`] and
//!   [`VsockOp`] and rejecting truncated buffers with [`Errno::Einval`].
//! - Wrapping `u32` credit window accounting ([`CreditTracker`]) enforcing send allowances.
//! - Deterministic [`CreditTracker::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Exact wire size of `struct virtio_vsock_hdr` in bytes.
pub const VIRTIO_VSOCK_HDR_LEN: usize = 44;

/// VirtIO vsock socket types.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum VsockType {
    Stream = 1,
    SeqPacket = 2,
}

impl VsockType {
    /// Decodes a raw `u16` socket type, rejecting unknown values with [`Errno::Einval`].
    pub const fn from_raw(raw: u16) -> Result<Self, Errno> {
        match raw {
            1 => Ok(Self::Stream),
            2 => Ok(Self::SeqPacket),
            _ => Err(Errno::Einval),
        }
    }

    /// Encodes this socket type as its raw wire value.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        self as u16
    }
}

/// VirtIO vsock protocol operations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum VsockOp {
    Request = 1,
    Response = 2,
    Rst = 3,
    Shutdown = 4,
    Rw = 5,
    CreditUpdate = 6,
    CreditRequest = 7,
}

impl VsockOp {
    /// Decodes a raw `u16` operation code, rejecting unknown values with [`Errno::Einval`].
    pub const fn from_raw(raw: u16) -> Result<Self, Errno> {
        match raw {
            1 => Ok(Self::Request),
            2 => Ok(Self::Response),
            3 => Ok(Self::Rst),
            4 => Ok(Self::Shutdown),
            5 => Ok(Self::Rw),
            6 => Ok(Self::CreditUpdate),
            7 => Ok(Self::CreditRequest),
            _ => Err(Errno::Einval),
        }
    }

    /// Encodes this operation code as its raw wire value.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        self as u16
    }
}

/// 44-byte little-endian VirtIO vsock packet header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioVsockHdr {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub sock_type: VsockType,
    pub op: VsockOp,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VirtioVsockHdr {
    /// Encodes this header in little-endian wire format into the first 44 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let dst = out.get_mut(..VIRTIO_VSOCK_HDR_LEN).ok_or(Errno::Einval)?;
        write_u64_le(dst, 0x00, self.src_cid)?;
        write_u64_le(dst, 0x08, self.dst_cid)?;
        write_u32_le(dst, 0x10, self.src_port)?;
        write_u32_le(dst, 0x14, self.dst_port)?;
        write_u32_le(dst, 0x18, self.len)?;
        write_u16_le(dst, 0x1C, self.sock_type.to_raw())?;
        write_u16_le(dst, 0x1E, self.op.to_raw())?;
        write_u32_le(dst, 0x20, self.flags)?;
        write_u32_le(dst, 0x24, self.buf_alloc)?;
        write_u32_le(dst, 0x28, self.fwd_cnt)?;
        Ok(VIRTIO_VSOCK_HDR_LEN)
    }

    /// Decodes a 44-byte little-endian VirtIO vsock header from `raw`.
    ///
    /// Rejects buffers shorter than 44 bytes or unknown `sock_type`/`op` values with
    /// [`Errno::Einval`].
    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        let src = raw.get(..VIRTIO_VSOCK_HDR_LEN).ok_or(Errno::Einval)?;
        Ok(Self {
            src_cid: read_u64_le(src, 0x00)?,
            dst_cid: read_u64_le(src, 0x08)?,
            src_port: read_u32_le(src, 0x10)?,
            dst_port: read_u32_le(src, 0x14)?,
            len: read_u32_le(src, 0x18)?,
            sock_type: VsockType::from_raw(read_u16_le(src, 0x1C)?)?,
            op: VsockOp::from_raw(read_u16_le(src, 0x1E)?)?,
            flags: read_u32_le(src, 0x20)?,
            buf_alloc: read_u32_le(src, 0x24)?,
            fwd_cnt: read_u32_le(src, 0x28)?,
        })
    }

    /// Hashes every header field deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.src_cid);
        hasher.write_u64(self.dst_cid);
        hasher.write_u32(self.src_port);
        hasher.write_u32(self.dst_port);
        hasher.write_u32(self.len);
        hasher.write_u32(u32::from(self.sock_type.to_raw()));
        hasher.write_u32(u32::from(self.op.to_raw()));
        hasher.write_u32(self.flags);
        hasher.write_u32(self.buf_alloc);
        hasher.write_u32(self.fwd_cnt);
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of this header.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

/// Credit-based flow-control tracker using wrapping `u32` VirtIO vsock counters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct CreditTracker {
    pub buf_alloc: u32,
    pub peer_fwd_cnt: u32,
    pub tx_cnt: u32,
}

impl CreditTracker {
    /// Creates a new credit tracker with the peer's advertised receive buffer size.
    #[must_use]
    pub const fn new(buf_alloc: u32) -> Self {
        Self {
            buf_alloc,
            peer_fwd_cnt: 0,
            tx_cnt: 0,
        }
    }

    /// Computes available send credit: `buf_alloc - (tx_cnt - peer_fwd_cnt)` with wrapping `u32`.
    #[must_use]
    pub const fn free_space(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.buf_alloc.saturating_sub(in_flight)
    }

    /// Returns `true` if `bytes` fit within the peer's currently advertised credit window.
    #[must_use]
    pub const fn can_send(&self, bytes: u32) -> bool {
        bytes <= self.free_space()
    }

    /// Reserves `bytes` of send credit, advancing `tx_cnt` with wrapping arithmetic.
    ///
    /// Returns [`Errno::Eagain`] if `bytes` exceeds [`Self::free_space`].
    pub fn consume_tx(&mut self, bytes: u32) -> Result<(), Errno> {
        if !self.can_send(bytes) {
            return Err(Errno::Eagain);
        }
        self.tx_cnt = self.tx_cnt.wrapping_add(bytes);
        Ok(())
    }

    /// Applies an incoming peer credit update (`buf_alloc`, `fwd_cnt`).
    pub fn update_peer_credit(&mut self, buf_alloc: u32, fwd_cnt: u32) {
        self.buf_alloc = buf_alloc;
        self.peer_fwd_cnt = fwd_cnt;
    }

    /// Hashes the tracker state deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.buf_alloc);
        hasher.write_u32(self.peer_fwd_cnt);
        hasher.write_u32(self.tx_cnt);
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of this tracker.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, Errno> {
    let end = off.checked_add(2).ok_or(Errno::Einval)?;
    let s = buf.get(off..end).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
    ]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(off..end).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
    ]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, Errno> {
    let end = off.checked_add(8).ok_or(Errno::Einval)?;
    let s = buf.get(off..end).ok_or(Errno::Einval)?;
    Ok(u64::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
        *s.get(4).ok_or(Errno::Einval)?,
        *s.get(5).ok_or(Errno::Einval)?,
        *s.get(6).ok_or(Errno::Einval)?,
        *s.get(7).ok_or(Errno::Einval)?,
    ]))
}

fn write_u16_le(buf: &mut [u8], off: usize, val: u16) -> Result<(), Errno> {
    let end = off.checked_add(2).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(off..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) -> Result<(), Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(off..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u64_le(buf: &mut [u8], off: usize, val: u64) -> Result<(), Errno> {
    let end = off.checked_add(8).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(off..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}
