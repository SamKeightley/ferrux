//! Deterministic, zero-allocation ONC/Sun RPC (RFC 5531) record-marking
//! fragment and call header codec (big-endian network order).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// ONC/Sun RPC protocol version (`2`).
pub const RPC_VERSION: u32 = 2;
/// Message type constant for RPC Call (`0`).
pub const MSG_CALL: u32 = 0;
/// Message type constant for RPC Reply (`1`).
pub const MSG_REPLY: u32 = 1;
/// Record-marking header bit indicating the last fragment of a record.
pub const RPC_LAST_FRAG_MASK: u32 = 0x8000_0000;
/// Record-marking header mask for the 31-bit fragment byte length.
pub const RPC_FRAG_LEN_MASK: u32 = 0x7FFF_FFFF;
/// Fixed size of the encoded RPC call header (`24` bytes).
pub const RPC_CALL_HEADER_LEN: usize = 24;

/// Parsed ONC/Sun RPC record-marking fragment borrowing its payload slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFrag<'a> {
    /// `true` if this is the final fragment of the record.
    pub last: bool,
    /// Raw fragment payload bytes.
    pub data: &'a [u8],
}

/// Parses a 4-byte BE record-marking header and payload slice from `buf`.
///
/// Rejects truncated headers or payloads with [`Errno::Einval`] and returns
/// `(frag, remainder)`.
pub fn parse_frag(buf: &[u8]) -> Result<(RecordFrag<'_>, &[u8]), Errno> {
    let word = read_u32_be(buf, 0)?;
    let last = (word & RPC_LAST_FRAG_MASK) != 0;
    let len = usize::try_from(word & RPC_FRAG_LEN_MASK).map_err(|_| Errno::Einval)?;
    let rest = buf.get(4..).ok_or(Errno::Einval)?;
    let data = rest.get(..len).ok_or(Errno::Einval)?;
    let remainder = rest.get(len..).ok_or(Errno::Einval)?;
    Ok((RecordFrag { last, data }, remainder))
}

/// Encodes `last` and `data` as a 4-byte BE record-marking fragment into `out`.
///
/// Rejects `data.len() > 0x7FFF_FFFF` with [`Errno::Einval`] and short buffers
/// with [`Errno::Enomem`].
pub fn encode_frag(last: bool, data: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let max_len = usize::try_from(RPC_FRAG_LEN_MASK).map_err(|_| Errno::Einval)?;
    if data.len() > max_len {
        return Err(Errno::Einval);
    }
    let total = 4usize.checked_add(data.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;
    let mut word = u32::try_from(data.len()).map_err(|_| Errno::Einval)?;
    if last {
        word |= RPC_LAST_FRAG_MASK;
    }
    write_u32_be(dst, 0, word)?;
    if let Some(body) = dst.get_mut(4..total) {
        body.copy_from_slice(data);
    }
    Ok(total)
}

/// Parsed 24-byte ONC/Sun RPC Call header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallHeader {
    /// Transaction identifier.
    pub xid: u32,
    /// RPC protocol version (must be [`RPC_VERSION`]).
    pub rpcvers: u32,
    /// Program number.
    pub prog: u32,
    /// Program version number.
    pub vers: u32,
    /// Procedure number.
    pub proc_num: u32,
}

/// Parses a 24-byte RPC Call header (`xid`, `MSG_CALL`, `rpcvers`, `prog`,
/// `vers`, `proc_num`) from `buf`.
///
/// Rejects truncated input, non-`MSG_CALL` message type, or `rpcvers != 2`
/// with [`Errno::Einval`].
pub fn parse_call_header(buf: &[u8]) -> Result<(CallHeader, &[u8]), Errno> {
    let hdr = buf.get(..RPC_CALL_HEADER_LEN).ok_or(Errno::Einval)?;
    let xid = read_u32_be(hdr, 0)?;
    let msg_type = read_u32_be(hdr, 4)?;
    let rpcvers = read_u32_be(hdr, 8)?;
    let prog = read_u32_be(hdr, 12)?;
    let vers = read_u32_be(hdr, 16)?;
    let proc_num = read_u32_be(hdr, 20)?;

    if msg_type != MSG_CALL || rpcvers != RPC_VERSION {
        return Err(Errno::Einval);
    }

    let rem = buf.get(RPC_CALL_HEADER_LEN..).ok_or(Errno::Einval)?;
    Ok((
        CallHeader {
            xid,
            rpcvers,
            prog,
            vers,
            proc_num,
        },
        rem,
    ))
}

/// Encodes `hdr` as a 24-byte RPC Call header into `out`.
///
/// Rejects `hdr.rpcvers != 2` with [`Errno::Einval`] and short buffers with
/// [`Errno::Enomem`].
pub fn encode_call_header(hdr: &CallHeader, out: &mut [u8]) -> Result<usize, Errno> {
    if hdr.rpcvers != RPC_VERSION {
        return Err(Errno::Einval);
    }
    let dst = out.get_mut(..RPC_CALL_HEADER_LEN).ok_or(Errno::Enomem)?;
    write_u32_be(dst, 0, hdr.xid)?;
    write_u32_be(dst, 4, MSG_CALL)?;
    write_u32_be(dst, 8, hdr.rpcvers)?;
    write_u32_be(dst, 12, hdr.prog)?;
    write_u32_be(dst, 16, hdr.vers)?;
    write_u32_be(dst, 20, hdr.proc_num)?;
    Ok(RPC_CALL_HEADER_LEN)
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let mut b = [0u8; 4];
    b.copy_from_slice(s);
    Ok(u32::from_be_bytes(b))
}

fn write_u32_be(out: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    s.copy_from_slice(&val.to_be_bytes());
    Ok(())
}
