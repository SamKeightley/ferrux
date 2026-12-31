//! Deterministic, zero-allocation LIN 2.x (Local Interconnect Network)
//! Protected Identifier (PID) parity and classic/enhanced checksum frame codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// LIN synchronization byte (`0x55`).
pub const LIN_SYNC_BYTE: u8 = 0x55;
/// Maximum 6-bit LIN frame identifier (`0x3F`).
pub const LIN_MAX_ID: u8 = 0x3F;
/// Maximum LIN frame payload length in bytes.
pub const LIN_MAX_DATA_LEN: usize = 8;
/// Diagnostic master request frame ID (always uses classic checksum).
pub const LIN_DIAG_MASTER_REQ_ID: u8 = 0x3C;
/// Diagnostic slave response frame ID (always uses classic checksum).
pub const LIN_DIAG_SLAVE_RESP_ID: u8 = 0x3D;

/// Computes the 8-bit Protected Identifier (PID) for a 6-bit LIN frame ID
/// per LIN 2.x §2.3.1.3.
///
/// Validates `id <= 0x3F`, returning [`Errno::Einval`] otherwise.
pub fn compute_pid(id: u8) -> Result<u8, Errno> {
    if id > LIN_MAX_ID {
        return Err(Errno::Einval);
    }
    let id0 = id & 1;
    let id1 = (id >> 1) & 1;
    let id2 = (id >> 2) & 1;
    let id3 = (id >> 3) & 1;
    let id4 = (id >> 4) & 1;
    let id5 = (id >> 5) & 1;

    let p0 = id0 ^ id1 ^ id2 ^ id4;
    let p1 = (id1 ^ id3 ^ id4 ^ id5) ^ 1;
    Ok(id | (p0 << 6) | (p1 << 7))
}

/// Verifies the P0/P1 parity bits of `pid` and returns the 6-bit frame ID.
///
/// Returns [`Errno::Einval`] if parity verification fails.
pub fn verify_pid(pid: u8) -> Result<u8, Errno> {
    let id = pid & LIN_MAX_ID;
    let expected = compute_pid(id)?;
    if pid != expected {
        return Err(Errno::Einval);
    }
    Ok(id)
}

/// Computes the LIN classic (data-only) inverted carry-folding 8-bit checksum.
pub fn classic_checksum(data: &[u8]) -> u8 {
    let mut sum = 0u16;
    for b in data {
        sum = fold_byte(sum, *b);
    }
    !(sum as u8)
}

/// Computes the LIN enhanced (PID + data) inverted carry-folding 8-bit checksum.
pub fn enhanced_checksum(pid: u8, data: &[u8]) -> u8 {
    let mut sum = fold_byte(0, pid);
    for b in data {
        sum = fold_byte(sum, *b);
    }
    !(sum as u8)
}

fn fold_byte(sum: u16, byte: u8) -> u16 {
    let next = sum.wrapping_add(u16::from(byte));
    if next >= 256 {
        next.wrapping_sub(255)
    } else {
        next
    }
}

const fn use_enhanced(id: u8, enhanced: bool) -> bool {
    enhanced && id != LIN_DIAG_MASTER_REQ_ID && id != LIN_DIAG_SLAVE_RESP_ID
}

/// Parsed LIN 2.x frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinFrame {
    /// 6-bit frame identifier (`0..=0x3F`).
    pub id: u8,
    /// Payload length (`1..=8`).
    pub len: u8,
    /// Payload bytes (`[..len as usize]` valid; remaining bytes zeroed).
    pub data: [u8; 8],
    /// Frame checksum byte.
    pub checksum: u8,
}

/// Encodes a LIN frame `[0x55, pid, data..., checksum]` into `out`, returning
/// total bytes written.
///
/// Validates `id <= 0x3F` and `1 <= data.len() <= 8` (returning
/// [`Errno::Einval`] on violation). Diagnostic IDs `0x3C` and `0x3D` always use
/// classic checksum regardless of `enhanced`. Returns [`Errno::Enomem`] if
/// `out` is too small.
pub fn encode(id: u8, data: &[u8], enhanced: bool, out: &mut [u8]) -> Result<usize, Errno> {
    if data.is_empty() || data.len() > LIN_MAX_DATA_LEN {
        return Err(Errno::Einval);
    }
    let pid = compute_pid(id)?;
    let checksum = if use_enhanced(id, enhanced) {
        enhanced_checksum(pid, data)
    } else {
        classic_checksum(data)
    };
    let total = 3usize.checked_add(data.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(b0) = dst.first_mut() {
        *b0 = LIN_SYNC_BYTE;
    }
    if let Some(b1) = dst.get_mut(1) {
        *b1 = pid;
    }
    let data_end = 2usize.checked_add(data.len()).ok_or(Errno::Enomem)?;
    if let Some(d_dst) = dst.get_mut(2..data_end) {
        d_dst.copy_from_slice(data);
    }
    if let Some(c_dst) = dst.get_mut(data_end) {
        *c_dst = checksum;
    }
    Ok(total)
}

/// Parses a LIN frame `[0x55, pid, data..., checksum]` from `buf`.
///
/// Validates sync byte (`0x55`), PID parity, data length (`1..=8`), and
/// checksum (enforcing classic checksum for diagnostic IDs `0x3C`/`0x3D`).
pub fn parse(buf: &[u8], enhanced: bool) -> Result<LinFrame, Errno> {
    // Minimum: sync + pid + 1 data byte + checksum = 4 bytes
    // Maximum: sync + pid + 8 data bytes + checksum = 11 bytes
    if !(4..=11).contains(&buf.len()) {
        return Err(Errno::Einval);
    }
    if buf.first().copied() != Some(LIN_SYNC_BYTE) {
        return Err(Errno::Einval);
    }
    let pid = buf.get(1).copied().ok_or(Errno::Einval)?;
    let id = verify_pid(pid)?;

    let data_end = buf.len().checked_sub(1).ok_or(Errno::Einval)?;
    let payload = buf.get(2..data_end).ok_or(Errno::Einval)?;
    let checksum = buf.get(data_end).copied().ok_or(Errno::Einval)?;

    let expected = if use_enhanced(id, enhanced) {
        enhanced_checksum(pid, payload)
    } else {
        classic_checksum(payload)
    };
    if checksum != expected {
        return Err(Errno::Einval);
    }

    let mut data = [0u8; LIN_MAX_DATA_LEN];
    if let Some(dst) = data.get_mut(..payload.len()) {
        dst.copy_from_slice(payload);
    }
    let len = u8::try_from(payload.len()).map_err(|_| Errno::Einval)?;

    Ok(LinFrame {
        id,
        len,
        data,
        checksum,
    })
}
