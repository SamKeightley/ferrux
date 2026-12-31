//! Deterministic, zero-allocation RFC 1035 DNS wire-format codec.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed size of an RFC 1035 DNS message header in bytes.
pub const HEADER_LEN: usize = 12;
/// Maximum length of a single DNS label in bytes.
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum wire-encoded length of a DNS domain name (including terminating zero byte).
pub const MAX_NAME_WIRE_LEN: usize = 255;
/// Maximum number of compression pointer hops followed while decoding a name.
pub const MAX_POINTER_HOPS: usize = 16;

/// Parsed 12-byte RFC 1035 DNS message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsHeader {
    /// Transaction identifier.
    pub id: u16,
    /// Bitfield containing QR, Opcode, AA, TC, RD, RA, Z, and RCODE.
    pub flags: u16,
    /// Number of entries in the question section.
    pub qdcount: u16,
    /// Number of resource records in the answer section.
    pub ancount: u16,
    /// Number of name server resource records in the authority section.
    pub nscount: u16,
    /// Number of resource records in the additional records section.
    pub arcount: u16,
}

fn read_be_u16(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let b0 = *buf.get(offset).ok_or(Errno::Einval)?;
    let b1 = *buf.get(offset.saturating_add(1)).ok_or(Errno::Einval)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

impl DnsHeader {
    /// Parse a DNS header from the first 12 bytes of `buf`.
    ///
    /// Returns `Err(Errno::Einval)` if `buf.len() < 12`.
    pub fn parse(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < HEADER_LEN {
            return Err(Errno::Einval);
        }
        Ok(Self {
            id: read_be_u16(buf, 0)?,
            flags: read_be_u16(buf, 2)?,
            qdcount: read_be_u16(buf, 4)?,
            ancount: read_be_u16(buf, 6)?,
            nscount: read_be_u16(buf, 8)?,
            arcount: read_be_u16(buf, 10)?,
        })
    }

    /// Encode this header in big-endian wire format into `out`.
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) {
        let fields = [
            self.id.to_be_bytes(),
            self.flags.to_be_bytes(),
            self.qdcount.to_be_bytes(),
            self.ancount.to_be_bytes(),
            self.nscount.to_be_bytes(),
            self.arcount.to_be_bytes(),
        ];
        for (i, bytes) in fields.iter().enumerate() {
            let base = i.saturating_mul(2);
            if let Some(dst) = out.get_mut(base) {
                *dst = bytes[0];
            }
            if let Some(dst) = out.get_mut(base.saturating_add(1)) {
                *dst = bytes[1];
            }
        }
    }

    /// Return `true` if the QR (response) flag bit is set.
    pub const fn is_response(&self) -> bool {
        (self.flags & 0x8000) != 0
    }

    /// Return the 4-bit response code (RCODE).
    pub const fn rcode(&self) -> u8 {
        (self.flags & 0x000F) as u8
    }
}

/// Encode a dotted ASCII domain name into RFC 1035 label wire format.
///
/// Validates label lengths (`1..=63`) and total wire length (`<= 255`), rejecting empty
/// interior labels with `Errno::Einval`. Returns `Errno::Enomem` if `out` is too small.
pub fn encode_name(name: &str, out: &mut [u8]) -> Result<usize, Errno> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        let slot = out.first_mut().ok_or(Errno::Enomem)?;
        *slot = 0;
        return Ok(1);
    }

    let mut pos: usize = 0;
    for label in trimmed.split('.') {
        let len = label.len();
        if len == 0 || len > MAX_LABEL_LEN {
            return Err(Errno::Einval);
        }
        // Reserve 1 byte for length prefix, label bytes, and 1 byte for trailing root zero.
        let total_with_root = pos
            .checked_add(1)
            .and_then(|v| v.checked_add(len))
            .and_then(|v| v.checked_add(1))
            .ok_or(Errno::Einval)?;
        if total_with_root > MAX_NAME_WIRE_LEN {
            return Err(Errno::Einval);
        }
        let end = pos
            .checked_add(1)
            .and_then(|v| v.checked_add(len))
            .ok_or(Errno::Einval)?;
        if end > out.len() {
            return Err(Errno::Enomem);
        }
        let len_u8 = u8::try_from(len).map_err(|_| Errno::Einval)?;
        if let Some(len_slot) = out.get_mut(pos) {
            *len_slot = len_u8;
        }
        let dst = out
            .get_mut(pos.saturating_add(1)..end)
            .ok_or(Errno::Enomem)?;
        dst.copy_from_slice(label.as_bytes());
        pos = end;
    }

    let term = out.get_mut(pos).ok_or(Errno::Enomem)?;
    *term = 0;
    Ok(pos.saturating_add(1))
}

/// Decode an RFC 1035 domain name from `packet` starting at `offset` into dotted ASCII `out`.
///
/// Supports `0xC0` compression pointers with backward-only, bounds, and max-hop loop checks.
/// Returns `Ok((bytes_written, next_offset))` where `next_offset` is immediately after the
/// encoded name (or after the first compression pointer encountered).
pub fn decode_name(packet: &[u8], offset: usize, out: &mut [u8]) -> Result<(usize, usize), Errno> {
    if offset >= packet.len() {
        return Err(Errno::Einval);
    }

    let mut cur = offset;
    let mut written: usize = 0;
    let mut next_offset: Option<usize> = None;
    let mut hops: usize = 0;
    let mut wire_len: usize = 0;

    loop {
        let len_byte = *packet.get(cur).ok_or(Errno::Einval)?;
        if len_byte == 0 {
            let final_next = next_offset.unwrap_or_else(|| cur.saturating_add(1));
            return Ok((written, final_next));
        }

        let tag = len_byte & 0xC0;
        if tag == 0xC0 {
            hops = hops.saturating_add(1);
            if hops > MAX_POINTER_HOPS {
                return Err(Errno::Einval);
            }
            let b2 = *packet.get(cur.saturating_add(1)).ok_or(Errno::Einval)?;
            let hi = usize::from(len_byte & 0x3F).wrapping_shl(8);
            let ptr = hi | usize::from(b2);
            // Enforce backward-only pointers to eliminate self-loops and forward cycles.
            if ptr >= cur || ptr >= packet.len() {
                return Err(Errno::Einval);
            }
            if next_offset.is_none() {
                next_offset = Some(cur.saturating_add(2));
            }
            cur = ptr;
        } else if tag != 0 {
            return Err(Errno::Einval);
        } else {
            let label_len = usize::from(len_byte);
            wire_len = wire_len
                .checked_add(1)
                .and_then(|v| v.checked_add(label_len))
                .ok_or(Errno::Einval)?;
            if wire_len >= MAX_NAME_WIRE_LEN {
                return Err(Errno::Einval);
            }
            let label_start = cur.saturating_add(1);
            let label_end = label_start.checked_add(label_len).ok_or(Errno::Einval)?;
            let label = packet.get(label_start..label_end).ok_or(Errno::Einval)?;

            if written > 0 {
                let dot = out.get_mut(written).ok_or(Errno::Enomem)?;
                *dot = b'.';
                written = written.saturating_add(1);
            }
            let dst_end = written.checked_add(label_len).ok_or(Errno::Enomem)?;
            let dst = out.get_mut(written..dst_end).ok_or(Errno::Enomem)?;
            dst.copy_from_slice(label);
            written = dst_end;
            cur = label_end;
        }
    }
}

/// Encode a single-question standard DNS query (RD=1) into `out`.
pub fn encode_query(
    id: u16,
    name: &str,
    qtype: u16,
    qclass: u16,
    out: &mut [u8],
) -> Result<usize, Errno> {
    if out.len() < HEADER_LEN {
        return Err(Errno::Enomem);
    }
    let header = DnsHeader {
        id,
        flags: 0x0100, // RD = 1
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    };
    let mut hdr_bytes = [0u8; HEADER_LEN];
    header.encode(&mut hdr_bytes);
    if let Some(dst) = out.get_mut(0..HEADER_LEN) {
        dst.copy_from_slice(&hdr_bytes);
    }

    let name_len = encode_name(name, out.get_mut(HEADER_LEN..).ok_or(Errno::Enomem)?)?;
    let tail_start = HEADER_LEN.checked_add(name_len).ok_or(Errno::Einval)?;
    let tail_end = tail_start.checked_add(4).ok_or(Errno::Einval)?;
    let tail = out.get_mut(tail_start..tail_end).ok_or(Errno::Enomem)?;
    let qt = qtype.to_be_bytes();
    let qc = qclass.to_be_bytes();
    tail.copy_from_slice(&[qt[0], qt[1], qc[0], qc[1]]);
    Ok(tail_end)
}
