#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation MQTT v3.1.1 wire framing codec.

use ferrux_types::Errno;

/// Maximum representable MQTT variable-byte Remaining Length (`2^28 - 1`).
pub const MAX_REMAINING_LEN: usize = 268_435_455;

/// MQTT v3.1.1 control packet type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Client request to connect to Server (`1`).
    Connect = 1,
    /// Connect acknowledgment (`2`).
    ConnAck = 2,
    /// Publish message (`3`).
    Publish = 3,
    /// Publish acknowledgment (`4`).
    PubAck = 4,
    /// Client subscribe request (`8`).
    Subscribe = 8,
    /// Subscribe acknowledgment (`9`).
    SubAck = 9,
    /// Unsubscribe request (`10`).
    Unsubscribe = 10,
    /// Unsubscribe acknowledgment (`11`).
    UnsubAck = 11,
    /// PING request (`12`).
    PingReq = 12,
    /// PING response (`13`).
    PingResp = 13,
    /// Client is disconnecting (`14`).
    Disconnect = 14,
}

impl PacketType {
    /// Converts a 4-bit MQTT packet type tag into a [`PacketType`].
    #[inline]
    pub const fn from_byte_tag(tag: u8) -> Result<Self, Errno> {
        match tag {
            1 => Ok(Self::Connect),
            2 => Ok(Self::ConnAck),
            3 => Ok(Self::Publish),
            4 => Ok(Self::PubAck),
            8 => Ok(Self::Subscribe),
            9 => Ok(Self::SubAck),
            10 => Ok(Self::Unsubscribe),
            11 => Ok(Self::UnsubAck),
            12 => Ok(Self::PingReq),
            13 => Ok(Self::PingResp),
            14 => Ok(Self::Disconnect),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the 4-bit MQTT packet type tag.
    #[inline]
    pub const fn to_byte_tag(self) -> u8 {
        self as u8
    }
}

/// Decoded MQTT fixed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FixedHeader {
    /// Control packet type.
    pub packet_type: PacketType,
    /// Low 4 flag bits from the first header byte.
    pub flags: u8,
    /// Remaining variable-header + payload byte count.
    pub remaining_len: usize,
}

/// Encodes an MQTT Remaining Length as 1..=4 variable-length bytes into `out`.
///
/// Returns [`Errno::Einval`] if `len > 268_435_455`, or [`Errno::Enomem`] if
/// `out` is too short.
pub fn encode_remaining_len(mut len: usize, out: &mut [u8]) -> Result<usize, Errno> {
    if len > MAX_REMAINING_LEN {
        return Err(Errno::Einval);
    }
    let mut written = 0_usize;
    loop {
        let mut encoded = u8::try_from(len & 0x7F).unwrap_or(0);
        len >>= 7;
        if len > 0 {
            encoded |= 0x80;
        }
        let slot = out.get_mut(written).ok_or(Errno::Enomem)?;
        *slot = encoded;
        written = written.saturating_add(1);
        if len == 0 {
            return Ok(written);
        }
    }
}

/// Decodes an MQTT variable-byte Remaining Length from the start of `buf`.
///
/// Returns `Ok(None)` if `buf` is incomplete, or `Err(Errno::Einval)` if the
/// encoding exceeds 4 bytes.
pub fn decode_remaining_len(buf: &[u8]) -> Result<Option<(usize, usize)>, Errno> {
    let mut value = 0_usize;
    let mut shift = 0_u32;
    let mut idx = 0_usize;

    while idx < 4 {
        let Some(&byte) = buf.get(idx) else {
            return Ok(None);
        };
        value |= usize::from(byte & 0x7F) << shift;
        idx = idx.saturating_add(1);
        if (byte & 0x80) == 0 {
            return Ok(Some((value, idx)));
        }
        shift = shift.saturating_add(7);
    }

    Err(Errno::Einval)
}

/// Parses an MQTT fixed header from the start of `buf`.
///
/// Returns `Ok(None)` if `buf` does not yet contain the complete fixed header.
pub fn parse_fixed_header(buf: &[u8]) -> Result<Option<(FixedHeader, usize)>, Errno> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    let packet_type = PacketType::from_byte_tag(first >> 4)?;
    let flags = first & 0x0F;
    let rest = buf.get(1..).ok_or(Errno::Einval)?;
    let Some((remaining_len, len_bytes)) = decode_remaining_len(rest)? else {
        return Ok(None);
    };
    let header_len = 1_usize.checked_add(len_bytes).ok_or(Errno::Einval)?;
    Ok(Some((
        FixedHeader {
            packet_type,
            flags,
            remaining_len,
        },
        header_len,
    )))
}

/// Borrowed MQTT v3.1.1 PUBLISH packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Publish<'a> {
    /// Duplicate delivery flag.
    pub dup: bool,
    /// Quality of Service (`0`, `1`, or `2`).
    pub qos: u8,
    /// Retain flag.
    pub retain: bool,
    /// UTF-8 topic name borrowed from the packet buffer.
    pub topic: &'a str,
    /// Packet identifier (required when `qos > 0`, `None` when `qos == 0`).
    pub packet_id: Option<u16>,
    /// Application payload borrowed from the packet buffer.
    pub payload: &'a [u8],
}

impl<'a> Publish<'a> {
    /// Parses a PUBLISH packet body given its fixed-header `flags`.
    ///
    /// Rejects `qos == 3`, invalid UTF-8 topics, and truncated topic/packet-id
    /// fields with [`Errno::Einval`].
    pub fn parse_publish(flags: u8, body: &'a [u8]) -> Result<Self, Errno> {
        let dup = (flags & 0x08) != 0;
        let qos = (flags >> 1) & 0x03;
        let retain = (flags & 0x01) != 0;
        if qos == 3 {
            return Err(Errno::Einval);
        }

        let len_bytes = body.get(..2).ok_or(Errno::Einval)?;
        let topic_len = usize::from(u16::from_be_bytes([
            *len_bytes.first().ok_or(Errno::Einval)?,
            *len_bytes.get(1).ok_or(Errno::Einval)?,
        ]));
        let topic_end = 2_usize.checked_add(topic_len).ok_or(Errno::Einval)?;
        let topic_bytes = body.get(2..topic_end).ok_or(Errno::Einval)?;
        let topic = core::str::from_utf8(topic_bytes).map_err(|_| Errno::Einval)?;

        let (packet_id, payload_start) = if qos > 0 {
            let pid_end = topic_end.checked_add(2).ok_or(Errno::Einval)?;
            let pid_bytes = body.get(topic_end..pid_end).ok_or(Errno::Einval)?;
            let pid = u16::from_be_bytes([
                *pid_bytes.first().ok_or(Errno::Einval)?,
                *pid_bytes.get(1).ok_or(Errno::Einval)?,
            ]);
            (Some(pid), pid_end)
        } else {
            (None, topic_end)
        };

        let payload = body.get(payload_start..).ok_or(Errno::Einval)?;
        Ok(Self {
            dup,
            qos,
            retain,
            topic,
            packet_id,
            payload,
        })
    }

    /// Encodes the full MQTT PUBLISH packet (fixed header + variable header +
    /// payload) into `out`.
    pub fn encode_publish(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.qos > 2 {
            return Err(Errno::Einval);
        }
        if (self.qos > 0) != self.packet_id.is_some() {
            return Err(Errno::Einval);
        }
        let topic_bytes = self.topic.as_bytes();
        let topic_len_u16 = u16::try_from(topic_bytes.len()).map_err(|_| Errno::Einval)?;

        let pid_len = if self.qos > 0 { 2_usize } else { 0_usize };
        let remaining_len = 2_usize
            .checked_add(topic_bytes.len())
            .and_then(|v| v.checked_add(pid_len))
            .and_then(|v| v.checked_add(self.payload.len()))
            .ok_or(Errno::Einval)?;

        let flags = (u8::from(self.dup) << 3) | ((self.qos & 0x03) << 1) | u8::from(self.retain);
        let first_byte = (PacketType::Publish.to_byte_tag() << 4) | flags;

        let slot0 = out.get_mut(0).ok_or(Errno::Enomem)?;
        *slot0 = first_byte;
        let len_bytes = encode_remaining_len(remaining_len, out.get_mut(1..).ok_or(Errno::Enomem)?)?;
        let mut pos = 1_usize.checked_add(len_bytes).ok_or(Errno::Enomem)?;

        pos = write_slice(out, pos, &topic_len_u16.to_be_bytes())?;
        pos = write_slice(out, pos, topic_bytes)?;
        if let Some(pid) = self.packet_id {
            pos = write_slice(out, pos, &pid.to_be_bytes())?;
        }
        pos = write_slice(out, pos, self.payload)?;
        Ok(pos)
    }
}

fn write_slice(out: &mut [u8], pos: usize, src: &[u8]) -> Result<usize, Errno> {
    let end = pos.checked_add(src.len()).ok_or(Errno::Enomem)?;
    let dest = out.get_mut(pos..end).ok_or(Errno::Enomem)?;
    dest.copy_from_slice(src);
    Ok(end)
}
