//! Deterministic, zero-allocation RFC 8446 TLS record layer and handshake
//! header codec (big-endian wire format).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed size of the TLS record header in bytes.
pub const RECORD_HEADER_LEN: usize = 5;
/// Maximum TLS plaintext fragment length in bytes (`2^14`).
pub const MAX_PLAINTEXT_LEN: usize = 16384;
/// Maximum TLS 1.3 ciphertext fragment length in bytes (`2^14 + 256`).
pub const MAX_CIPHERTEXT_LEN: usize = 16640;

/// Record content type: ChangeCipherSpec.
pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
/// Record content type: Alert.
pub const CT_ALERT: u8 = 21;
/// Record content type: Handshake.
pub const CT_HANDSHAKE: u8 = 22;
/// Record content type: Application Data.
pub const CT_APPLICATION_DATA: u8 = 23;

/// Legacy record version for TLS 1.0 (`0x0301`).
pub const VERSION_TLS_1_0: u16 = 0x0301;
/// Legacy record version for TLS 1.2 (`0x0303`).
pub const VERSION_TLS_1_2: u16 = 0x0303;

/// Handshake message type: ClientHello.
pub const HS_CLIENT_HELLO: u8 = 1;
/// Handshake message type: ServerHello.
pub const HS_SERVER_HELLO: u8 = 2;
/// Handshake message type: NewSessionTicket.
pub const HS_NEW_SESSION_TICKET: u8 = 4;
/// Handshake message type: EncryptedExtensions.
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
/// Handshake message type: Certificate.
pub const HS_CERTIFICATE: u8 = 11;
/// Handshake message type: Finished.
pub const HS_FINISHED: u8 = 20;

/// Fixed size of the TLS handshake message header in bytes (1B type + 3B length).
const HANDSHAKE_HEADER_LEN: usize = 4;

/// Parsed TLS record with borrowed fragment slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecord<'a> {
    /// Content type (`CT_*`, `20..=23`).
    pub content_type: u8,
    /// Legacy record version (`0x03xx`).
    pub legacy_version: u16,
    /// Borrowed record fragment slice.
    pub fragment: &'a [u8],
}

/// Parses a single TLS record from the front of `buf`.
///
/// Requires `buf.len() >= 5`, `content_type` in `20..=23`, `legacy_version`
/// major byte `0x03`, `fragment_len <= MAX_CIPHERTEXT_LEN`, and
/// `5 + fragment_len <= buf.len()`. Returns `(record, remaining)` on success.
pub fn parse_record(buf: &[u8]) -> Result<(TlsRecord<'_>, &[u8]), Errno> {
    if buf.len() < RECORD_HEADER_LEN {
        return Err(Errno::Einval);
    }
    let content_type = buf.first().copied().ok_or(Errno::Einval)?;
    if !(CT_CHANGE_CIPHER_SPEC..=CT_APPLICATION_DATA).contains(&content_type) {
        return Err(Errno::Einval);
    }
    let ver_hi = buf.get(1).copied().ok_or(Errno::Einval)?;
    let ver_lo = buf.get(2).copied().ok_or(Errno::Einval)?;
    if ver_hi != 0x03 {
        return Err(Errno::Einval);
    }
    let legacy_version = u16::from_be_bytes([ver_hi, ver_lo]);

    let len_hi = buf.get(3).copied().ok_or(Errno::Einval)?;
    let len_lo = buf.get(4).copied().ok_or(Errno::Einval)?;
    let frag_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if frag_len > MAX_CIPHERTEXT_LEN {
        return Err(Errno::Einval);
    }
    let end = RECORD_HEADER_LEN
        .checked_add(frag_len)
        .ok_or(Errno::Einval)?;
    let fragment = buf.get(RECORD_HEADER_LEN..end).ok_or(Errno::Einval)?;
    let remaining = buf.get(end..).unwrap_or(&[]);

    Ok((
        TlsRecord {
            content_type,
            legacy_version,
            fragment,
        },
        remaining,
    ))
}

/// Encodes a 5-byte TLS record header followed by `fragment` into `out`,
/// returning total bytes written.
///
/// Validates `fragment.len() <= MAX_CIPHERTEXT_LEN` (returning [`Errno::Einval`]
/// otherwise) and returns [`Errno::Enomem`] if `out` is too small.
pub fn encode_record(
    content_type: u8,
    legacy_version: u16,
    fragment: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    if fragment.len() > MAX_CIPHERTEXT_LEN {
        return Err(Errno::Einval);
    }
    let len_u16 = u16::try_from(fragment.len()).map_err(|_| Errno::Einval)?;
    let total = RECORD_HEADER_LEN
        .checked_add(fragment.len())
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(b0) = dst.first_mut() {
        *b0 = content_type;
    }
    if let Some(ver_dst) = dst.get_mut(1..3) {
        ver_dst.copy_from_slice(&legacy_version.to_be_bytes());
    }
    if let Some(len_dst) = dst.get_mut(3..5) {
        len_dst.copy_from_slice(&len_u16.to_be_bytes());
    }
    if let Some(frag_dst) = dst.get_mut(RECORD_HEADER_LEN..total) {
        frag_dst.copy_from_slice(fragment);
    }
    Ok(total)
}

/// Parsed TLS handshake message header with borrowed body slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeMsg<'a> {
    /// Handshake message type (`HS_*`).
    pub msg_type: u8,
    /// Borrowed handshake body slice.
    pub body: &'a [u8],
}

/// Parses a TLS handshake message header (1-byte type + 3-byte big-endian
/// length) from the front of `buf`.
///
/// Returns `(message, remaining)` or [`Errno::Einval`] if truncated.
pub fn parse_handshake(buf: &[u8]) -> Result<(HandshakeMsg<'_>, &[u8]), Errno> {
    if buf.len() < HANDSHAKE_HEADER_LEN {
        return Err(Errno::Einval);
    }
    let msg_type = buf.first().copied().ok_or(Errno::Einval)?;
    let b0 = buf.get(1).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(2).copied().ok_or(Errno::Einval)?;
    let b2 = buf.get(3).copied().ok_or(Errno::Einval)?;
    let body_len_u32 = u32::from_be_bytes([0, b0, b1, b2]);
    let body_len = usize::try_from(body_len_u32).map_err(|_| Errno::Einval)?;
    let end = HANDSHAKE_HEADER_LEN
        .checked_add(body_len)
        .ok_or(Errno::Einval)?;
    let body = buf.get(HANDSHAKE_HEADER_LEN..end).ok_or(Errno::Einval)?;
    let remaining = buf.get(end..).unwrap_or(&[]);

    Ok((HandshakeMsg { msg_type, body }, remaining))
}
