//! Deterministic, zero-allocation Linux Netlink message and attribute framing.
//!
//! Implements `#![no_std]`, `#![forbid(unsafe_code)]` encoders, decoders, and
//! iterators for:
//! - [`NlMsgHdr`]: 16-byte little-endian `struct nlmsghdr` with 4-byte
//!   [`NLMSG_ALIGNTO`] alignment and strict bounds checks.
//! - [`NlAttr`], [`NlAttrIter`], and [`NlAttrBuilder`]: 4-byte [`NLA_ALIGNTO`]
//!   TLV attribute framing including [`NLA_F_NESTED`] containers.
//! - Standard control helpers: [`NLMSG_NOOP`], [`NLMSG_ERROR`] (ACK and error
//!   encoding/decoding via [`NlErrorMsg`]), [`NLMSG_DONE`], and `NLM_F_*` flags.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Length of a Netlink message header (`sizeof(struct nlmsghdr)`).
pub const NLMSG_HDRLEN: usize = 16;
/// Alignment boundary for Netlink messages.
pub const NLMSG_ALIGNTO: usize = 4;
/// Length of a Netlink attribute header (`sizeof(struct nlattr)`).
pub const NLA_HDRLEN: usize = 4;
/// Alignment boundary for Netlink attributes.
pub const NLA_ALIGNTO: usize = 4;

/// Netlink control message: no operation.
pub const NLMSG_NOOP: u16 = 0x0001;
/// Netlink control message: error or ACK (`error == 0`).
pub const NLMSG_ERROR: u16 = 0x0002;
/// Netlink control message: end of a multipart dump.
pub const NLMSG_DONE: u16 = 0x0003;
/// Netlink control message: data lost due to queue overrun.
pub const NLMSG_OVERRUN: u16 = 0x0004;
/// First message type reserved for protocol subsystems (`>= 0x10`).
pub const NLMSG_MIN_TYPE: u16 = 0x0010;

/// Flag: request message.
pub const NLM_F_REQUEST: u16 = 0x0001;
/// Flag: multipart message terminated by [`NLMSG_DONE`].
pub const NLM_F_MULTI: u16 = 0x0002;
/// Flag: reply with an ACK (`NLMSG_ERROR` with `error == 0`).
pub const NLM_F_ACK: u16 = 0x0004;
/// Flag: echo this request.
pub const NLM_F_ECHO: u16 = 0x0008;
/// Flag: dump was inconsistent due to sequence change.
pub const NLM_F_DUMP_INTR: u16 = 0x0010;
/// Flag: dump was filtered as requested.
pub const NLM_F_DUMP_FILTERED: u16 = 0x0020;
/// Flag: specify tree root for dump.
pub const NLM_F_ROOT: u16 = 0x0100;
/// Flag: return all matching entries for dump.
pub const NLM_F_MATCH: u16 = 0x0200;
/// Flag: atomic snapshot.
pub const NLM_F_ATOMIC: u16 = 0x0400;
/// Composite flag: `NLM_F_ROOT | NLM_F_MATCH`.
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

/// Attribute flag: payload contains nested `NlAttr` TLVs.
pub const NLA_F_NESTED: u16 = 1 << 15;
/// Attribute flag: payload is stored in network byte order.
pub const NLA_F_NET_BYTEORDER: u16 = 1 << 14;
/// Mask of all valid `NLA_F_*` attribute flags.
pub const NLA_FLAGS_MASK: u16 = NLA_F_NESTED | NLA_F_NET_BYTEORDER;
/// Mask extracting the base attribute type without `NLA_F_*` flags.
pub const NLA_TYPE_MASK: u16 = !NLA_FLAGS_MASK;

/// Rounds `len` up to a 4-byte boundary (`align` must be a non-zero power of two).
const fn align_up_4(len: usize) -> Result<usize, Errno> {
    let added = match len.checked_add(3) {
        Some(v) => v,
        None => return Err(Errno::Eoverflow),
    };
    Ok(added & !3usize)
}

/// Aligns a Netlink message length up to [`NLMSG_ALIGNTO`] (4 bytes).
pub const fn nlmsg_align(len: usize) -> Result<usize, Errno> {
    align_up_4(len)
}

/// Aligns a Netlink attribute length up to [`NLA_ALIGNTO`] (4 bytes).
pub const fn nla_align(len: usize) -> Result<usize, Errno> {
    align_up_4(len)
}

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    let b2 = *slice.get(2).ok_or(Errno::Einval)?;
    let b3 = *slice.get(3).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_i32_le(src: &[u8], offset: usize) -> Result<i32, Errno> {
    let bits = read_u32_le(src, offset)?;
    Ok(i32::from_le_bytes(bits.to_le_bytes()))
}

fn write_u16_le(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_i32_le(dst: &mut [u8], offset: usize, val: i32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// 16-byte little-endian Linux `struct nlmsghdr`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct NlMsgHdr {
    pub len: u32,
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

impl NlMsgHdr {
    /// Creates a new header whose `len` covers [`NLMSG_HDRLEN`] plus `payload_len`.
    pub fn new(
        msg_type: u16,
        flags: u16,
        seq: u32,
        pid: u32,
        payload_len: usize,
    ) -> Result<Self, Errno> {
        let total = NLMSG_HDRLEN
            .checked_add(payload_len)
            .ok_or(Errno::Eoverflow)?;
        let len = u32::try_from(total).map_err(|_| Errno::Eoverflow)?;
        Ok(Self {
            len,
            msg_type,
            flags,
            seq,
            pid,
        })
    }

    /// Encodes the header into the first 16 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < NLMSG_HDRLEN {
            return Err(Errno::Enospc);
        }
        write_u32_le(dst, 0, self.len)?;
        write_u16_le(dst, 4, self.msg_type)?;
        write_u16_le(dst, 6, self.flags)?;
        write_u32_le(dst, 8, self.seq)?;
        write_u32_le(dst, 12, self.pid)?;
        Ok(NLMSG_HDRLEN)
    }

    /// Decodes a header from the first 16 bytes of `src`, rejecting `len < NLMSG_HDRLEN`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < NLMSG_HDRLEN {
            return Err(Errno::Einval);
        }
        let len = read_u32_le(src, 0)?;
        let len_usize = usize::try_from(len).map_err(|_| Errno::Eoverflow)?;
        if len_usize < NLMSG_HDRLEN {
            return Err(Errno::Einval);
        }
        Ok(Self {
            len,
            msg_type: read_u16_le(src, 4)?,
            flags: read_u16_le(src, 6)?,
            seq: read_u32_le(src, 8)?,
            pid: read_u32_le(src, 12)?,
        })
    }

    /// Payload length in bytes (`len - NLMSG_HDRLEN`).
    pub fn payload_len(&self) -> Result<usize, Errno> {
        let len_usize = usize::try_from(self.len).map_err(|_| Errno::Eoverflow)?;
        len_usize.checked_sub(NLMSG_HDRLEN).ok_or(Errno::Einval)
    }

    /// Total length aligned up to [`NLMSG_ALIGNTO`].
    pub fn aligned_len(&self) -> Result<usize, Errno> {
        let len_usize = usize::try_from(self.len).map_err(|_| Errno::Eoverflow)?;
        nlmsg_align(len_usize)
    }

    #[must_use]
    pub const fn is_request(&self) -> bool {
        (self.flags & NLM_F_REQUEST) != 0
    }

    #[must_use]
    pub const fn is_multi(&self) -> bool {
        (self.flags & NLM_F_MULTI) != 0
    }

    #[must_use]
    pub const fn is_ack(&self) -> bool {
        (self.flags & NLM_F_ACK) != 0
    }

    #[must_use]
    pub const fn is_dump(&self) -> bool {
        (self.flags & NLM_F_DUMP) == NLM_F_DUMP
    }
}

/// Decoded payload of an [`NLMSG_ERROR`] control message (`struct nlmsgerr`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NlErrorMsg {
    pub error: i32,
    pub orig_hdr: NlMsgHdr,
}

impl NlErrorMsg {
    /// Minimum payload length for `struct nlmsgerr` (4-byte `error` + 16-byte `nlmsghdr`).
    pub const MIN_LEN: usize = 4 + NLMSG_HDRLEN;

    /// Decodes `struct nlmsgerr` from an [`NLMSG_ERROR`] message payload.
    pub fn decode(payload: &[u8]) -> Result<Self, Errno> {
        if payload.len() < Self::MIN_LEN {
            return Err(Errno::Einval);
        }
        let error = read_i32_le(payload, 0)?;
        let hdr_slice = payload.get(4..Self::MIN_LEN).ok_or(Errno::Einval)?;
        let orig_hdr = NlMsgHdr::decode(hdr_slice)?;
        Ok(Self { error, orig_hdr })
    }

    /// Returns `true` when this `NLMSG_ERROR` carries `error == 0` (ACK).
    #[must_use]
    pub const fn is_ack(&self) -> bool {
        self.error == 0
    }
}

/// Zero-allocation iterator over aligned Netlink messages in a byte slice.
#[derive(Debug, Clone)]
pub struct NlMsgIter<'a> {
    remaining: &'a [u8],
}

impl<'a> NlMsgIter<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    /// Returns the unconsumed tail slice.
    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }
}

impl<'a> Iterator for NlMsgIter<'a> {
    type Item = Result<(NlMsgHdr, &'a [u8]), Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        let hdr = match NlMsgHdr::decode(self.remaining) {
            Ok(h) => h,
            Err(e) => {
                self.remaining = &[];
                return Some(Err(e));
            }
        };
        let msg_len = match usize::try_from(hdr.len) {
            Ok(v) => v,
            Err(_) => {
                self.remaining = &[];
                return Some(Err(Errno::Eoverflow));
            }
        };
        if self.remaining.len() < msg_len {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        }
        let payload = match self.remaining.get(NLMSG_HDRLEN..msg_len) {
            Some(p) => p,
            None => {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            }
        };
        let aligned = match nlmsg_align(msg_len) {
            Ok(a) => a,
            Err(e) => {
                self.remaining = &[];
                return Some(Err(e));
            }
        };
        // Match Linux `NLMSG_OK` / `NLMSG_NEXT`: an unpadded final message is valid
        // as long as `msg_len <= remaining.len()`; advance past aligned padding if present.
        self.remaining = if aligned >= self.remaining.len() {
            &[]
        } else {
            self.remaining.get(aligned..).unwrap_or(&[])
        };
        Some(Ok((hdr, payload)))
    }
}

/// Zero-allocation builder for encoding aligned Netlink messages into a fixed buffer.
#[derive(Debug)]
pub struct NlMsgBuilder<'a> {
    buf: &'a mut [u8],
    cursor: usize,
}

impl<'a> NlMsgBuilder<'a> {
    #[must_use]
    pub const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, cursor: 0 }
    }

    #[must_use]
    pub const fn written(&self) -> usize {
        self.cursor
    }

    /// Consumes the builder and returns the initialized slice.
    #[must_use]
    pub fn finish(self) -> &'a [u8] {
        self.buf.get(..self.cursor).unwrap_or(&[])
    }

    /// Appends a complete Netlink message with header, payload, and 4-byte zero padding.
    pub fn write_msg(
        &mut self,
        msg_type: u16,
        flags: u16,
        seq: u32,
        pid: u32,
        payload: &[u8],
    ) -> Result<usize, Errno> {
        let hdr = NlMsgHdr::new(msg_type, flags, seq, pid, payload.len())?;
        let unaligned_end = NLMSG_HDRLEN
            .checked_add(payload.len())
            .ok_or(Errno::Eoverflow)?;
        let aligned_len = nlmsg_align(unaligned_end)?;
        let next_cursor = self
            .cursor
            .checked_add(aligned_len)
            .ok_or(Errno::Eoverflow)?;
        let target = self
            .buf
            .get_mut(self.cursor..next_cursor)
            .ok_or(Errno::Enospc)?;
        let _ = hdr.encode(target)?;
        if let Some(p_dst) = target.get_mut(NLMSG_HDRLEN..unaligned_end) {
            p_dst.copy_from_slice(payload);
        } else {
            return Err(Errno::Enospc);
        }
        if let Some(pad) = target.get_mut(unaligned_end..aligned_len) {
            pad.fill(0);
        }
        self.cursor = next_cursor;
        Ok(aligned_len)
    }

    /// Appends an [`NLMSG_NOOP`] control message.
    pub fn write_noop(&mut self, seq: u32, pid: u32) -> Result<usize, Errno> {
        self.write_msg(NLMSG_NOOP, 0, seq, pid, &[])
    }

    /// Appends an [`NLMSG_DONE`] multipart terminator with a 4-byte status payload.
    pub fn write_done(&mut self, seq: u32, pid: u32, status: i32) -> Result<usize, Errno> {
        self.write_msg(NLMSG_DONE, NLM_F_MULTI, seq, pid, &status.to_le_bytes())
    }

    /// Appends an [`NLMSG_ERROR`] message (`error == 0` encodes an ACK).
    pub fn write_error(
        &mut self,
        seq: u32,
        pid: u32,
        error: i32,
        orig_hdr: NlMsgHdr,
    ) -> Result<usize, Errno> {
        let mut payload = [0u8; NlErrorMsg::MIN_LEN];
        write_i32_le(&mut payload, 0, error)?;
        if let Some(hdr_dst) = payload.get_mut(4..NlErrorMsg::MIN_LEN) {
            let _ = orig_hdr.encode(hdr_dst)?;
        } else {
            return Err(Errno::Einval);
        }
        self.write_msg(NLMSG_ERROR, 0, seq, pid, &payload)
    }

    /// Appends an [`NLMSG_ERROR`] ACK (`error == 0`) referencing `orig_hdr`.
    pub fn write_ack(&mut self, seq: u32, pid: u32, orig_hdr: NlMsgHdr) -> Result<usize, Errno> {
        self.write_error(seq, pid, 0, orig_hdr)
    }
}

/// Decoded Netlink TLV attribute (`struct nlattr` plus payload slice).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NlAttr<'a> {
    pub nla_len: u16,
    pub raw_type: u16,
    pub payload: &'a [u8],
}

impl<'a> NlAttr<'a> {
    /// Base attribute type with [`NLA_F_NESTED`] and [`NLA_F_NET_BYTEORDER`] masked off.
    #[must_use]
    pub const fn attr_type(&self) -> u16 {
        self.raw_type & NLA_TYPE_MASK
    }

    #[must_use]
    pub const fn is_nested(&self) -> bool {
        (self.raw_type & NLA_F_NESTED) != 0
    }

    #[must_use]
    pub const fn is_net_byteorder(&self) -> bool {
        (self.raw_type & NLA_F_NET_BYTEORDER) != 0
    }

    /// Returns an iterator over child attributes if [`NLA_F_NESTED`] is set.
    pub fn nested_iter(&self) -> Result<NlAttrIter<'a>, Errno> {
        if !self.is_nested() {
            return Err(Errno::Einval);
        }
        Ok(NlAttrIter::new(self.payload))
    }
}

/// Zero-allocation TLV iterator enforcing [`NLA_HDRLEN`], bounds, and [`NLA_ALIGNTO`].
#[derive(Debug, Clone)]
pub struct NlAttrIter<'a> {
    remaining: &'a [u8],
}

impl<'a> NlAttrIter<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }
}

impl<'a> Iterator for NlAttrIter<'a> {
    type Item = Result<NlAttr<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        if self.remaining.len() < NLA_HDRLEN {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        }
        let nla_len = match read_u16_le(self.remaining, 0) {
            Ok(v) => v,
            Err(e) => {
                self.remaining = &[];
                return Some(Err(e));
            }
        };
        let raw_type = match read_u16_le(self.remaining, 2) {
            Ok(v) => v,
            Err(e) => {
                self.remaining = &[];
                return Some(Err(e));
            }
        };
        let len_usize = usize::from(nla_len);
        if len_usize < NLA_HDRLEN || len_usize > self.remaining.len() {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        }
        let payload = match self.remaining.get(NLA_HDRLEN..len_usize) {
            Some(p) => p,
            None => {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            }
        };
        let aligned = match nla_align(len_usize) {
            Ok(a) => a,
            Err(e) => {
                self.remaining = &[];
                return Some(Err(e));
            }
        };
        // Match Linux `nla_ok` / `nla_next`: an unpadded final attribute is valid
        // when `len_usize <= remaining.len()`.
        self.remaining = if aligned >= self.remaining.len() {
            &[]
        } else {
            self.remaining.get(aligned..).unwrap_or(&[])
        };
        Some(Ok(NlAttr {
            nla_len,
            raw_type,
            payload,
        }))
    }
}

/// Zero-allocation builder for encoding aligned `struct nlattr` TLVs into a fixed buffer.
#[derive(Debug)]
pub struct NlAttrBuilder<'a> {
    buf: &'a mut [u8],
    cursor: usize,
}

impl<'a> NlAttrBuilder<'a> {
    #[must_use]
    pub const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, cursor: 0 }
    }

    #[must_use]
    pub const fn written(&self) -> usize {
        self.cursor
    }

    /// Consumes the builder and returns the initialized slice.
    #[must_use]
    pub fn finish(self) -> &'a [u8] {
        self.buf.get(..self.cursor).unwrap_or(&[])
    }

    /// Appends a TLV attribute with optional `NLA_F_*` flags and 4-byte zero padding.
    pub fn write_attr(
        &mut self,
        attr_type: u16,
        flags: u16,
        payload: &[u8],
    ) -> Result<usize, Errno> {
        let unaligned_len = NLA_HDRLEN
            .checked_add(payload.len())
            .ok_or(Errno::Eoverflow)?;
        let nla_len = u16::try_from(unaligned_len).map_err(|_| Errno::Eoverflow)?;
        let aligned_len = nla_align(unaligned_len)?;
        let next_cursor = self
            .cursor
            .checked_add(aligned_len)
            .ok_or(Errno::Eoverflow)?;
        let target = self
            .buf
            .get_mut(self.cursor..next_cursor)
            .ok_or(Errno::Enospc)?;
        let raw_type = (attr_type & NLA_TYPE_MASK) | (flags & NLA_FLAGS_MASK);
        write_u16_le(target, 0, nla_len)?;
        write_u16_le(target, 2, raw_type)?;
        if let Some(p_dst) = target.get_mut(NLA_HDRLEN..unaligned_len) {
            p_dst.copy_from_slice(payload);
        } else {
            return Err(Errno::Enospc);
        }
        if let Some(pad) = target.get_mut(unaligned_len..aligned_len) {
            pad.fill(0);
        }
        self.cursor = next_cursor;
        Ok(aligned_len)
    }

    /// Appends a little-endian `u32` attribute.
    pub fn write_u32(&mut self, attr_type: u16, val: u32) -> Result<usize, Errno> {
        self.write_attr(attr_type, 0, &val.to_le_bytes())
    }

    /// Appends a nested attribute container marked with [`NLA_F_NESTED`].
    pub fn write_nested<F>(&mut self, attr_type: u16, f: F) -> Result<usize, Errno>
    where
        F: FnOnce(&mut NlAttrBuilder<'_>) -> Result<(), Errno>,
    {
        let start = self.cursor;
        let payload_start = start.checked_add(NLA_HDRLEN).ok_or(Errno::Eoverflow)?;
        let sub_buf = self.buf.get_mut(payload_start..).ok_or(Errno::Enospc)?;
        let mut child = NlAttrBuilder::new(sub_buf);
        f(&mut child)?;
        let child_len = child.written();
        let unaligned_len = NLA_HDRLEN.checked_add(child_len).ok_or(Errno::Eoverflow)?;
        let nla_len = u16::try_from(unaligned_len).map_err(|_| Errno::Eoverflow)?;
        let aligned_len = nla_align(unaligned_len)?;
        let next_cursor = start.checked_add(aligned_len).ok_or(Errno::Eoverflow)?;
        let hdr_dst = self
            .buf
            .get_mut(start..payload_start)
            .ok_or(Errno::Enospc)?;
        write_u16_le(hdr_dst, 0, nla_len)?;
        write_u16_le(hdr_dst, 2, (attr_type & NLA_TYPE_MASK) | NLA_F_NESTED)?;
        if let Some(pad) = self
            .buf
            .get_mut(start.checked_add(unaligned_len).ok_or(Errno::Eoverflow)?..next_cursor)
        {
            pad.fill(0);
        }
        self.cursor = next_cursor;
        Ok(aligned_len)
    }
}
