//! Deterministic, zero-allocation IPsec ESP (RFC 4303) and AH (RFC 4302)
//! header framing codec (big-endian network order).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// IP protocol number for Encapsulating Security Payload (ESP).
pub const PROTO_ESP: u8 = 50;
/// IP protocol number for Authentication Header (AH).
pub const PROTO_AH: u8 = 51;
/// Fixed size of the RFC 4303 ESP header in bytes (SPI + Seq).
pub const ESP_HEADER_LEN: usize = 8;
/// Minimum size of the RFC 4302 AH header in bytes (without ICV).
pub const AH_MIN_HEADER_LEN: usize = 12;

/// Parsed RFC 4303 ESP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EspHeader {
    /// Security Parameters Index (BE `u32`).
    pub spi: u32,
    /// Sequence Number (BE `u32`).
    pub seq: u32,
}

/// Parses an RFC 4303 ESP packet from `packet`.
///
/// Requires `packet.len() >= 8 + icv_len`, returning
/// `(header, ciphertext, icv)` or [`Errno::Einval`].
pub fn parse_esp(packet: &[u8], icv_len: usize) -> Result<(EspHeader, &[u8], &[u8]), Errno> {
    let min_len = ESP_HEADER_LEN.checked_add(icv_len).ok_or(Errno::Einval)?;
    if packet.len() < min_len {
        return Err(Errno::Einval);
    }
    let spi = read_u32_be(packet, 0)?;
    let seq = read_u32_be(packet, 4)?;
    let ct_end = packet.len().checked_sub(icv_len).ok_or(Errno::Einval)?;
    let ciphertext = packet.get(ESP_HEADER_LEN..ct_end).ok_or(Errno::Einval)?;
    let icv = packet.get(ct_end..).ok_or(Errno::Einval)?;

    Ok((EspHeader { spi, seq }, ciphertext, icv))
}

/// Encodes an RFC 4303 ESP header, `ciphertext`, and `icv` into `out`,
/// returning total bytes written.
///
/// Returns [`Errno::Enomem`] if `out` is too small.
pub fn encode_esp(
    hdr: &EspHeader,
    ciphertext: &[u8],
    icv: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let ct_end = ESP_HEADER_LEN
        .checked_add(ciphertext.len())
        .ok_or(Errno::Enomem)?;
    let total = ct_end.checked_add(icv.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(s) = dst.get_mut(0..4) {
        s.copy_from_slice(&hdr.spi.to_be_bytes());
    }
    if let Some(s) = dst.get_mut(4..8) {
        s.copy_from_slice(&hdr.seq.to_be_bytes());
    }
    if let Some(s) = dst.get_mut(ESP_HEADER_LEN..ct_end) {
        s.copy_from_slice(ciphertext);
    }
    if let Some(s) = dst.get_mut(ct_end..total) {
        s.copy_from_slice(icv);
    }
    Ok(total)
}

/// Parsed RFC 4302 Authentication Header with borrowed ICV slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AhHeader<'a> {
    /// IP protocol number of the next header.
    pub next_header: u8,
    /// AH length in 32-bit words minus 2.
    pub payload_len_words: u8,
    /// Security Parameters Index (BE `u32`).
    pub spi: u32,
    /// Sequence Number (BE `u32`).
    pub seq: u32,
    /// Borrowed Integrity Check Value slice.
    pub icv: &'a [u8],
}

/// Parses an RFC 4302 AH header and slices the inner payload from `packet`.
///
/// Validates `packet.len() >= 12`, reserved bytes `[2..4] == [0, 0]`, and
/// `12 <= (payload_len_words + 2) * 4 <= packet.len()`. Returns
/// `(header, inner_payload)` or [`Errno::Einval`].
pub fn parse_ah(packet: &[u8]) -> Result<(AhHeader<'_>, &[u8]), Errno> {
    if packet.len() < AH_MIN_HEADER_LEN {
        return Err(Errno::Einval);
    }
    let next_header = packet.first().copied().ok_or(Errno::Einval)?;
    let payload_len_words = packet.get(1).copied().ok_or(Errno::Einval)?;
    if packet.get(2..4) != Some(&[0, 0]) {
        return Err(Errno::Einval);
    }
    let total_hdr_bytes = usize::from(payload_len_words)
        .checked_add(2)
        .and_then(|w| w.checked_mul(4))
        .ok_or(Errno::Einval)?;
    if total_hdr_bytes < AH_MIN_HEADER_LEN || total_hdr_bytes > packet.len() {
        return Err(Errno::Einval);
    }
    let spi = read_u32_be(packet, 4)?;
    let seq = read_u32_be(packet, 8)?;
    let icv = packet.get(AH_MIN_HEADER_LEN..total_hdr_bytes).ok_or(Errno::Einval)?;
    let inner_payload = packet.get(total_hdr_bytes..).ok_or(Errno::Einval)?;

    Ok((
        AhHeader {
            next_header,
            payload_len_words,
            spi,
            seq,
            icv,
        },
        inner_payload,
    ))
}

/// Encodes an RFC 4302 AH header (with zeroed reserved bytes), ICV, and
/// `inner_payload` into `out`, returning total bytes written.
///
/// Validates `hdr.icv.len() % 4 == 0` and computes `payload_len_words` from
/// `hdr.icv.len()` (returning [`Errno::Einval`] on misalignment or overflow).
/// Returns [`Errno::Enomem`] if `out` is too small.
pub fn encode_ah(
    hdr: &AhHeader<'_>,
    inner_payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    if (hdr.icv.len() & 3) != 0 {
        return Err(Errno::Einval);
    }
    let icv_words = hdr.icv.len() >> 2;
    let plen_words_usize = 1usize.checked_add(icv_words).ok_or(Errno::Einval)?;
    let payload_len_words = u8::try_from(plen_words_usize).map_err(|_| Errno::Einval)?;

    let hdr_len = AH_MIN_HEADER_LEN
        .checked_add(hdr.icv.len())
        .ok_or(Errno::Enomem)?;
    let total = hdr_len
        .checked_add(inner_payload.len())
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(b0) = dst.first_mut() {
        *b0 = hdr.next_header;
    }
    if let Some(b1) = dst.get_mut(1) {
        *b1 = payload_len_words;
    }
    if let Some(res) = dst.get_mut(2..4) {
        res.copy_from_slice(&[0, 0]);
    }
    if let Some(s) = dst.get_mut(4..8) {
        s.copy_from_slice(&hdr.spi.to_be_bytes());
    }
    if let Some(s) = dst.get_mut(8..12) {
        s.copy_from_slice(&hdr.seq.to_be_bytes());
    }
    if let Some(s) = dst.get_mut(AH_MIN_HEADER_LEN..hdr_len) {
        s.copy_from_slice(hdr.icv);
    }
    if let Some(s) = dst.get_mut(hdr_len..total) {
        s.copy_from_slice(inner_payload);
    }
    Ok(total)
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = s.first().copied().ok_or(Errno::Einval)?;
    let b1 = s.get(1).copied().ok_or(Errno::Einval)?;
    let b2 = s.get(2).copied().ok_or(Errno::Einval)?;
    let b3 = s.get(3).copied().ok_or(Errno::Einval)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}
