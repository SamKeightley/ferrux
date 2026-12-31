//! Deterministic, zero-allocation PCAPNG block framing codec (SHB, IDB, EPB)
//! supporting both little-endian and big-endian sections.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Section Header Block type identifier.
pub const BLOCK_TYPE_SHB: u32 = 0x0A0D_0D0A;
/// Interface Description Block type identifier.
pub const BLOCK_TYPE_IDB: u32 = 0x0000_0001;
/// Enhanced Packet Block type identifier.
pub const BLOCK_TYPE_EPB: u32 = 0x0000_0006;
/// Byte-order magic value (`0x1A2B3C4D`).
pub const BYTE_ORDER_MAGIC_LE: u32 = 0x1A2B_3C4D;
/// Byte-swapped byte-order magic value (`0x4D3C2B1A`).
pub const BYTE_ORDER_MAGIC_BE: u32 = 0x4D3C_2B1A;
/// Minimum total length of a Section Header Block in bytes.
pub const SHB_MIN_LEN: usize = 28;
/// Minimum total length of an Interface Description Block in bytes.
pub const IDB_MIN_LEN: usize = 20;
/// Minimum total length of an Enhanced Packet Block in bytes.
pub const EPB_MIN_LEN: usize = 32;

const BLOCK_MIN_LEN: usize = 12;
const EPB_BODY_HDR_LEN: usize = 20;

/// Byte order of a PCAPNG section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    /// Little-endian multi-byte integers.
    Little,
    /// Big-endian multi-byte integers.
    Big,
}

fn read_u16(buf: &[u8], offset: usize, byte_order: ByteOrder) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let &[b0, b1] = slice else {
        return Err(Errno::Einval);
    };
    Ok(match byte_order {
        ByteOrder::Little => u16::from_le_bytes([b0, b1]),
        ByteOrder::Big => u16::from_be_bytes([b0, b1]),
    })
}

fn read_u32(buf: &[u8], offset: usize, byte_order: ByteOrder) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let &[b0, b1, b2, b3] = slice else {
        return Err(Errno::Einval);
    };
    Ok(match byte_order {
        ByteOrder::Little => u32::from_le_bytes([b0, b1, b2, b3]),
        ByteOrder::Big => u32::from_be_bytes([b0, b1, b2, b3]),
    })
}

fn read_i64(buf: &[u8], offset: usize, byte_order: ByteOrder) -> Result<i64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let &[b0, b1, b2, b3, b4, b5, b6, b7] = slice else {
        return Err(Errno::Einval);
    };
    Ok(match byte_order {
        ByteOrder::Little => i64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        ByteOrder::Big => i64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
    })
}

fn write_u32(out: &mut [u8], offset: usize, val: u32, byte_order: ByteOrder) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    let bytes = match byte_order {
        ByteOrder::Little => val.to_le_bytes(),
        ByteOrder::Big => val.to_be_bytes(),
    };
    dst.copy_from_slice(&bytes);
    Ok(())
}

/// Align `n` up to the next multiple of 4 using checked arithmetic.
fn align4(n: usize) -> Result<usize, Errno> {
    let rem = n % 4;
    if rem == 0 {
        Ok(n)
    } else {
        n.checked_add(4usize.checked_sub(rem).ok_or(Errno::Einval)?)
            .ok_or(Errno::Einval)
    }
}

/// Borrowed generic PCAPNG block envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeader<'a> {
    /// Block type identifier.
    pub block_type: u32,
    /// Total length of the block including header, body, and trailing length.
    pub total_length: u32,
    /// Borrowed block body bytes (excluding the 8-byte header and 4-byte trailing length).
    pub body: &'a [u8],
}

impl<'a> BlockHeader<'a> {
    /// Parse a generic PCAPNG block from `buf` using `byte_order`.
    ///
    /// Validates `total_length >= 12`, `total_length % 4 == 0`, and that the
    /// trailing `total_length` matches the leading `total_length`.
    pub fn parse_block(buf: &'a [u8], byte_order: ByteOrder) -> Result<(Self, &'a [u8]), Errno> {
        let block_type = read_u32(buf, 0, byte_order)?;
        let total_length = read_u32(buf, 4, byte_order)?;
        let total_usize = usize::try_from(total_length).map_err(|_| Errno::Einval)?;

        if total_usize < BLOCK_MIN_LEN || !total_usize.is_multiple_of(4) {
            return Err(Errno::Einval);
        }

        let trailer_off = total_usize.checked_sub(4).ok_or(Errno::Einval)?;
        let trailing_len = read_u32(buf, trailer_off, byte_order)?;
        if trailing_len != total_length {
            return Err(Errno::Einval);
        }

        let body = buf.get(8..trailer_off).ok_or(Errno::Einval)?;
        let remainder = buf.get(total_usize..).ok_or(Errno::Einval)?;

        Ok((
            Self {
                block_type,
                total_length,
                body,
            },
            remainder,
        ))
    }
}

/// Parsed PCAPNG Section Header Block (SHB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShbHeader {
    /// Detected byte order for subsequent blocks in this section.
    pub byte_order: ByteOrder,
    /// Major format version (must be `1`).
    pub major_version: u16,
    /// Minor format version.
    pub minor_version: u16,
    /// Length of the following section in bytes (`-1` if unspecified).
    pub section_length: i64,
}

impl ShbHeader {
    /// Parse a Section Header Block from the start of `buf`, detecting byte order
    /// from the magic bytes at offset `8..12`, validating leading/trailing lengths
    /// and `major_version == 1`.
    pub fn parse_shb(buf: &[u8]) -> Result<(Self, &[u8]), Errno> {
        if buf.len() < SHB_MIN_LEN {
            return Err(Errno::Einval);
        }

        let magic_be = read_u32(buf, 8, ByteOrder::Big)?;
        let byte_order = match magic_be {
            BYTE_ORDER_MAGIC_BE => ByteOrder::Little,
            BYTE_ORDER_MAGIC_LE => ByteOrder::Big,
            _ => return Err(Errno::Einval),
        };

        let (blk, remainder) = BlockHeader::parse_block(buf, byte_order)?;
        if blk.block_type != BLOCK_TYPE_SHB {
            return Err(Errno::Einval);
        }
        let total_usize = usize::try_from(blk.total_length).map_err(|_| Errno::Einval)?;
        if total_usize < SHB_MIN_LEN {
            return Err(Errno::Einval);
        }

        let major_version = read_u16(buf, 12, byte_order)?;
        if major_version != 1 {
            return Err(Errno::Einval);
        }
        let minor_version = read_u16(buf, 14, byte_order)?;
        let section_length = read_i64(buf, 16, byte_order)?;

        Ok((
            Self {
                byte_order,
                major_version,
                minor_version,
                section_length,
            },
            remainder,
        ))
    }
}

/// Parsed PCAPNG Enhanced Packet Block (EPB) body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpbHeader<'a> {
    /// Interface ID referencing a prior Interface Description Block.
    pub interface_id: u32,
    /// Upper 32 bits of the packet timestamp.
    pub timestamp_high: u32,
    /// Lower 32 bits of the packet timestamp.
    pub timestamp_low: u32,
    /// Number of captured packet bytes stored in this block.
    pub captured_len: u32,
    /// Original wire length of the packet.
    pub original_len: u32,
    /// Borrowed unpadded captured packet bytes (`len == captured_len`).
    pub packet_data: &'a [u8],
}

impl<'a> EpbHeader<'a> {
    /// Parse an EPB from a block `body` slice using `byte_order`.
    ///
    /// Validates `captured_len <= original_len` and that the 4-byte padded
    /// packet data fits within `body`.
    pub fn parse_epb(body: &'a [u8], byte_order: ByteOrder) -> Result<Self, Errno> {
        if body.len() < EPB_BODY_HDR_LEN {
            return Err(Errno::Einval);
        }

        let interface_id = read_u32(body, 0, byte_order)?;
        let timestamp_high = read_u32(body, 4, byte_order)?;
        let timestamp_low = read_u32(body, 8, byte_order)?;
        let captured_len = read_u32(body, 12, byte_order)?;
        let original_len = read_u32(body, 16, byte_order)?;

        if captured_len > original_len {
            return Err(Errno::Einval);
        }

        let cap_usize = usize::try_from(captured_len).map_err(|_| Errno::Einval)?;
        let padded_len = align4(cap_usize)?;
        let data_end = EPB_BODY_HDR_LEN
            .checked_add(cap_usize)
            .ok_or(Errno::Einval)?;
        let padded_end = EPB_BODY_HDR_LEN
            .checked_add(padded_len)
            .ok_or(Errno::Einval)?;

        if padded_end > body.len() {
            return Err(Errno::Einval);
        }

        let packet_data = body.get(EPB_BODY_HDR_LEN..data_end).ok_or(Errno::Einval)?;

        Ok(Self {
            interface_id,
            timestamp_high,
            timestamp_low,
            captured_len,
            original_len,
            packet_data,
        })
    }
}

/// Encode a full PCAPNG Enhanced Packet Block (EPB) into `out` with 4-byte
/// zero-padded packet data and matching leading/trailing `total_length`.
///
/// Returns [`Errno::Einval`] if `packet_data.len() > original_len` and
/// [`Errno::Enomem`] if `out` is too short.
pub fn encode_epb_block(
    byte_order: ByteOrder,
    interface_id: u32,
    ts_high: u32,
    ts_low: u32,
    original_len: u32,
    packet_data: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let cap_u32 = u32::try_from(packet_data.len()).map_err(|_| Errno::Einval)?;
    if cap_u32 > original_len {
        return Err(Errno::Einval);
    }

    let padded_len = align4(packet_data.len())?;
    let total_len = EPB_MIN_LEN.checked_add(padded_len).ok_or(Errno::Einval)?;
    let total_u32 = u32::try_from(total_len).map_err(|_| Errno::Einval)?;

    let dst = out.get_mut(..total_len).ok_or(Errno::Enomem)?;
    write_u32(dst, 0, BLOCK_TYPE_EPB, byte_order)?;
    write_u32(dst, 4, total_u32, byte_order)?;
    write_u32(dst, 8, interface_id, byte_order)?;
    write_u32(dst, 12, ts_high, byte_order)?;
    write_u32(dst, 16, ts_low, byte_order)?;
    write_u32(dst, 20, cap_u32, byte_order)?;
    write_u32(dst, 24, original_len, byte_order)?;

    let data_end = 28usize
        .checked_add(packet_data.len())
        .ok_or(Errno::Einval)?;
    let pad_end = 28usize.checked_add(padded_len).ok_or(Errno::Einval)?;
    if let Some(d) = dst.get_mut(28..data_end) {
        d.copy_from_slice(packet_data);
    }
    if let Some(p) = dst.get_mut(data_end..pad_end) {
        p.fill(0);
    }
    write_u32(dst, pad_end, total_u32, byte_order)?;

    Ok(total_len)
}
