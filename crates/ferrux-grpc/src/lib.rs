#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation gRPC over HTTP/2 length-prefixed message
//! framing codec and status code enum.

use ferrux_types::Errno;

/// Length of the gRPC length-prefixed message header in bytes.
pub const GRPC_FRAME_HEADER_LEN: usize = 5;

/// Default maximum gRPC message payload size (4 MiB).
pub const MAX_DEFAULT_MSG_LEN: u32 = 4 * 1024 * 1024;

/// Canonical gRPC status codes (0..=16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GrpcStatus {
    /// Not an error; returned on success.
    Ok = 0,
    /// Operation was cancelled.
    Cancelled = 1,
    /// Unknown error.
    Unknown = 2,
    /// Client specified an invalid argument.
    InvalidArgument = 3,
    /// Deadline expired before operation could complete.
    DeadlineExceeded = 4,
    /// Some requested entity was not found.
    NotFound = 5,
    /// Entity already exists.
    AlreadyExists = 6,
    /// Caller does not have permission.
    PermissionDenied = 7,
    /// Some resource has been exhausted.
    ResourceExhausted = 8,
    /// System is not in a state required for execution.
    FailedPrecondition = 9,
    /// Operation was aborted.
    Aborted = 10,
    /// Operation was attempted past valid range.
    OutOfRange = 11,
    /// Operation is not implemented or supported.
    Unimplemented = 12,
    /// Internal error.
    Internal = 13,
    /// Service is currently unavailable.
    Unavailable = 14,
    /// Unrecoverable data loss or corruption.
    DataLoss = 15,
    /// Request does not have valid authentication credentials.
    Unauthenticated = 16,
}

impl GrpcStatus {
    /// Converts a raw numeric gRPC status code (`0..=16`) into `GrpcStatus`.
    ///
    /// Returns `Err(Errno::Einval)` for out-of-range values.
    pub const fn from_u8(code: u8) -> Result<Self, Errno> {
        match code {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Cancelled),
            2 => Ok(Self::Unknown),
            3 => Ok(Self::InvalidArgument),
            4 => Ok(Self::DeadlineExceeded),
            5 => Ok(Self::NotFound),
            6 => Ok(Self::AlreadyExists),
            7 => Ok(Self::PermissionDenied),
            8 => Ok(Self::ResourceExhausted),
            9 => Ok(Self::FailedPrecondition),
            10 => Ok(Self::Aborted),
            11 => Ok(Self::OutOfRange),
            12 => Ok(Self::Unimplemented),
            13 => Ok(Self::Internal),
            14 => Ok(Self::Unavailable),
            15 => Ok(Self::DataLoss),
            16 => Ok(Self::Unauthenticated),
            _ => Err(Errno::Einval),
        }
    }
}

/// A parsed gRPC length-prefixed message frame borrowing its payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrpcFrame<'a> {
    /// Whether the message payload is compressed (`compressed_flag == 1`).
    pub compressed: bool,
    /// Borrowed message payload bytes.
    pub payload: &'a [u8],
}

/// Parses a single gRPC length-prefixed message frame from the start of `buf`.
///
/// Validates `buf.len() >= 5`, `compressed_flag` is `0` or `1`,
/// `len <= max_msg_len`, and `5 + len <= buf.len()`. Returns
/// `(frame, remaining)` or `Err(Errno::Einval)`.
pub fn parse_frame(buf: &[u8], max_msg_len: u32) -> Result<(GrpcFrame<'_>, &[u8]), Errno> {
    let hdr = buf.get(..GRPC_FRAME_HEADER_LEN).ok_or(Errno::Einval)?;
    let after_hdr = buf.get(GRPC_FRAME_HEADER_LEN..).ok_or(Errno::Einval)?;

    let flag = *hdr.first().ok_or(Errno::Einval)?;
    let compressed = match flag {
        0 => false,
        1 => true,
        _ => return Err(Errno::Einval),
    };

    let len_u32 = u32::from_be_bytes([
        *hdr.get(1).ok_or(Errno::Einval)?,
        *hdr.get(2).ok_or(Errno::Einval)?,
        *hdr.get(3).ok_or(Errno::Einval)?,
        *hdr.get(4).ok_or(Errno::Einval)?,
    ]);
    if len_u32 > max_msg_len {
        return Err(Errno::Einval);
    }

    let len = usize::try_from(len_u32).map_err(|_| Errno::Einval)?;
    let payload = after_hdr.get(..len).ok_or(Errno::Einval)?;
    let remaining = after_hdr.get(len..).ok_or(Errno::Einval)?;

    Ok((
        GrpcFrame {
            compressed,
            payload,
        },
        remaining,
    ))
}

/// Encodes a single gRPC length-prefixed message frame into `out`.
///
/// Validates `payload.len() <= max_msg_len`. Writes the 1-byte compressed flag,
/// 4-byte big-endian payload length, and payload bytes. Returns total bytes
/// written, or `Err(Errno::Enomem)` if `out` is too small.
pub fn encode_frame(
    compressed: bool,
    payload: &[u8],
    max_msg_len: u32,
    out: &mut [u8],
) -> Result<usize, Errno> {
    let len_u32 = u32::try_from(payload.len()).map_err(|_| Errno::Einval)?;
    if len_u32 > max_msg_len {
        return Err(Errno::Einval);
    }

    let total = GRPC_FRAME_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(hdr_dst) = dst.get_mut(..GRPC_FRAME_HEADER_LEN) {
        let len_be = len_u32.to_be_bytes();
        let (Some(&l0), Some(&l1), Some(&l2), Some(&l3)) =
            (len_be.first(), len_be.get(1), len_be.get(2), len_be.get(3))
        else {
            return Err(Errno::Einval);
        };
        let flag = u8::from(compressed);
        hdr_dst.copy_from_slice(&[flag, l0, l1, l2, l3]);
    }

    if let Some(body_dst) = dst.get_mut(GRPC_FRAME_HEADER_LEN..total) {
        body_dst.copy_from_slice(payload);
    }

    Ok(total)
}
