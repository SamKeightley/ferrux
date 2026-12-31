//! Deterministic, zero-allocation CRDT (Lamport clock, vector clock entry,
//! and LWW-Register) wire codec (big-endian network order).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Protocol magic bytes (`b"CRDT"`).
pub const CRDT_MAGIC: u32 = 0x4352_4454;
/// Fixed header length: 4-byte magic + 1-byte tag + 4-byte BE body length.
pub const CRDT_HEADER_LEN: usize = 9;

/// Lamport logical clock message tag.
pub const CRDT_TAG_LAMPORT: u8 = 1;
/// Vector clock entry message tag.
pub const CRDT_TAG_VCLOCK: u8 = 2;
/// Last-Write-Wins Register message tag.
pub const CRDT_TAG_LWW: u8 = 3;

/// Lamport logical clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LamportClock {
    /// Logical timestamp counter.
    pub ticks: u64,
    /// Local node identifier.
    pub node_id: u32,
}

impl LamportClock {
    /// Advances the local clock by 1 (saturating) and returns the new value.
    pub fn tick(&mut self) -> u64 {
        self.ticks = self.ticks.saturating_add(1);
        self.ticks
    }

    /// Merges a remote timestamp `max(self.ticks, remote) + 1` (saturating).
    pub fn observe(&mut self, remote: u64) -> u64 {
        let base = if remote > self.ticks {
            remote
        } else {
            self.ticks
        };
        self.ticks = base.saturating_add(1);
        self.ticks
    }
}

/// Single vector clock entry mapping a node to its counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VClockEntry {
    /// Node identifier.
    pub node_id: u32,
    /// Monotonic event counter for `node_id`.
    pub counter: u64,
}

/// Last-Write-Wins Register borrowing its opaque value slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LwwRegister<'a> {
    /// Logical or physical write timestamp.
    pub timestamp: u64,
    /// Writer node identifier used to break timestamp ties.
    pub node_id: u32,
    /// Opaque register value bytes.
    pub value: &'a [u8],
}

impl<'a> LwwRegister<'a> {
    /// Merges two LWW registers; higher `timestamp` wins, tie-broken by higher `node_id`.
    pub fn merge(self, other: LwwRegister<'a>) -> LwwRegister<'a> {
        if other.timestamp > self.timestamp
            || (other.timestamp == self.timestamp && other.node_id > self.node_id)
        {
            other
        } else {
            self
        }
    }
}

/// Parsed CRDT wire message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrdtMsg<'a> {
    /// Lamport logical clock (`CRDT_TAG_LAMPORT`).
    Lamport(LamportClock),
    /// Vector clock entry (`CRDT_TAG_VCLOCK`).
    VClock(VClockEntry),
    /// Last-Write-Wins register (`CRDT_TAG_LWW`).
    Lww(LwwRegister<'a>),
}

/// Encodes `msg` into `out` as `magic (4B) + tag (1B) + body_len (4B) + body`.
///
/// Returns [`Errno::Enomem`] if `out` is too short.
pub fn encode_msg(msg: &CrdtMsg<'_>, out: &mut [u8]) -> Result<usize, Errno> {
    let (tag, body_len) = match msg {
        CrdtMsg::Lamport(_) => (CRDT_TAG_LAMPORT, 12usize),
        CrdtMsg::VClock(_) => (CRDT_TAG_VCLOCK, 12usize),
        CrdtMsg::Lww(reg) => (
            CRDT_TAG_LWW,
            12usize.checked_add(reg.value.len()).ok_or(Errno::Einval)?,
        ),
    };

    let body_len_u32 = u32::try_from(body_len).map_err(|_| Errno::Einval)?;
    let total = CRDT_HEADER_LEN
        .checked_add(body_len)
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    write_u32_be(dst, 0, CRDT_MAGIC)?;
    if let Some(t) = dst.get_mut(4) {
        *t = tag;
    }
    write_u32_be(dst, 5, body_len_u32)?;

    match msg {
        CrdtMsg::Lamport(clk) => {
            write_u64_be(dst, 9, clk.ticks)?;
            write_u32_be(dst, 17, clk.node_id)?;
        }
        CrdtMsg::VClock(entry) => {
            write_u32_be(dst, 9, entry.node_id)?;
            write_u64_be(dst, 13, entry.counter)?;
        }
        CrdtMsg::Lww(reg) => {
            write_u64_be(dst, 9, reg.timestamp)?;
            write_u32_be(dst, 17, reg.node_id)?;
            if let Some(val_dst) = dst.get_mut(21..total) {
                val_dst.copy_from_slice(reg.value);
            }
        }
    }

    Ok(total)
}

/// Parses a single CRDT wire message from `buf` and returns `(msg, remainder)`.
///
/// Validates magic, tag, body length, and truncation with [`Errno::Einval`].
pub fn parse_msg(buf: &[u8]) -> Result<(CrdtMsg<'_>, &[u8]), Errno> {
    let hdr = buf.get(..CRDT_HEADER_LEN).ok_or(Errno::Einval)?;
    if read_u32_be(hdr, 0)? != CRDT_MAGIC {
        return Err(Errno::Einval);
    }
    let tag = hdr.get(4).copied().ok_or(Errno::Einval)?;
    let body_len = usize::try_from(read_u32_be(hdr, 5)?).map_err(|_| Errno::Einval)?;
    let rest = buf.get(CRDT_HEADER_LEN..).ok_or(Errno::Einval)?;
    let body = rest.get(..body_len).ok_or(Errno::Einval)?;
    let remainder = rest.get(body_len..).ok_or(Errno::Einval)?;

    let msg = match tag {
        CRDT_TAG_LAMPORT => {
            if body.len() != 12 {
                return Err(Errno::Einval);
            }
            CrdtMsg::Lamport(LamportClock {
                ticks: read_u64_be(body, 0)?,
                node_id: read_u32_be(body, 8)?,
            })
        }
        CRDT_TAG_VCLOCK => {
            if body.len() != 12 {
                return Err(Errno::Einval);
            }
            CrdtMsg::VClock(VClockEntry {
                node_id: read_u32_be(body, 0)?,
                counter: read_u64_be(body, 4)?,
            })
        }
        CRDT_TAG_LWW => {
            if body.len() < 12 {
                return Err(Errno::Einval);
            }
            CrdtMsg::Lww(LwwRegister {
                timestamp: read_u64_be(body, 0)?,
                node_id: read_u32_be(body, 8)?,
                value: body.get(12..).ok_or(Errno::Einval)?,
            })
        }
        _ => return Err(Errno::Einval),
    };

    Ok((msg, remainder))
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let mut b = [0u8; 4];
    b.copy_from_slice(s);
    Ok(u32::from_be_bytes(b))
}

fn read_u64_be(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(s);
    Ok(u64::from_be_bytes(b))
}

fn write_u32_be(out: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    s.copy_from_slice(&val.to_be_bytes());
    Ok(())
}

fn write_u64_be(out: &mut [u8], offset: usize, val: u64) -> Result<(), Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let s = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    s.copy_from_slice(&val.to_be_bytes());
    Ok(())
}