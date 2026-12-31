#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation RFC 8926 Geneve header and option TLV codec.

use ferrux_types::Errno;

/// Length of the fixed Geneve header in bytes.
pub const GENEVE_HEADER_LEN: usize = 8;

/// Default UDP destination port for Geneve (RFC 8926).
pub const GENEVE_DEFAULT_PORT: u16 = 6081;

/// OAM control packet flag (byte 1, bit 0x80).
pub const FLAG_OAM: u8 = 0x80;

/// Critical options present flag (byte 1, bit 0x40).
pub const FLAG_CRITICAL: u8 = 0x40;

/// Maximum valid 24-bit Virtual Network Identifier (VNI).
pub const MAX_VNI: u32 = 0x00FF_FFFF;

/// EtherType protocol value for Transparent Ethernet Bridging (TEB).
pub const PROTO_TEB: u16 = 0x6558;

/// Mask of valid flag bits in byte 1 (OAM and Critical).
const FLAGS_MASK: u8 = FLAG_OAM | FLAG_CRITICAL;

/// Maximum total length of Geneve options in bytes (`63 * 4`).
const MAX_OPTIONS_LEN: usize = 252;

/// Parsed RFC 8926 Geneve header borrowing its raw option TLV slice from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneveHeader<'a> {
    /// Protocol version (always `0` for valid Geneve packets).
    pub version: u8,
    /// Total option length in bytes (multiple of 4, `0..=252`).
    pub opt_len_bytes: u8,
    /// Header flags (`FLAG_OAM` and/or `FLAG_CRITICAL`).
    pub flags: u8,
    /// Inner protocol type (EtherType, big-endian).
    pub protocol_type: u16,
    /// 24-bit Virtual Network Identifier (`0..=MAX_VNI`).
    pub vni: u32,
    /// Borrowed raw option TLV bytes (`opt_len_bytes` long).
    pub options: &'a [u8],
}

/// Parsed RFC 8926 Geneve option TLV borrowing its data slice from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneveOption<'a> {
    /// 16-bit option class namespace (big-endian).
    pub class: u16,
    /// 8-bit option type (bit `0x80` indicates critical option).
    pub opt_type: u8,
    /// Whether the critical bit (`opt_type & 0x80 != 0`) is set.
    pub critical: bool,
    /// Borrowed option data bytes (length is a multiple of 4, `0..=124`).
    pub data: &'a [u8],
}

/// Zero-allocation iterator over Geneve option TLVs.
#[derive(Clone, Debug)]
pub struct OptionIter<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> OptionIter<'a> {
    /// Creates a new iterator over a Geneve header's `options` byte slice.
    #[must_use]
    pub const fn new(options: &'a [u8]) -> Self {
        Self {
            rest: options,
            done: false,
        }
    }
}

impl<'a> Iterator for OptionIter<'a> {
    type Item = Result<GeneveOption<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.rest.is_empty() {
            return None;
        }

        let hdr = match self.rest.get(..4) {
            Some(h) => h,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };

        let (Some(&c0), Some(&c1), Some(&opt_type), Some(&flags_len)) =
            (hdr.first(), hdr.get(1), hdr.get(2), hdr.get(3))
        else {
            self.done = true;
            return Some(Err(Errno::Einval));
        };

        let class = u16::from_be_bytes([c0, c1]);
        let critical = (opt_type & 0x80) != 0;
        let len_bytes = match usize::from(flags_len & 0x1F).checked_mul(4) {
            Some(v) => v,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };

        let after_hdr = match self.rest.get(4..) {
            Some(s) => s,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let data = match after_hdr.get(..len_bytes) {
            Some(d) => d,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        self.rest = match after_hdr.get(len_bytes..) {
            Some(r) => r,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };

        Some(Ok(GeneveOption {
            class,
            opt_type,
            critical,
            data,
        }))
    }
}

/// Parses an RFC 8926 Geneve header and returns `(header, payload)`.
///
/// Validates `packet.len() >= 8`, `version == 0`, reserved bits in byte 1 and
/// byte 7 are zero, and `8 + opt_len_bytes <= packet.len()`.
pub fn parse(packet: &[u8]) -> Result<(GeneveHeader<'_>, &[u8]), Errno> {
    let hdr_bytes = packet.get(..GENEVE_HEADER_LEN).ok_or(Errno::Einval)?;
    let rest = packet.get(GENEVE_HEADER_LEN..).ok_or(Errno::Einval)?;

    let b0 = *hdr_bytes.first().ok_or(Errno::Einval)?;
    let b1 = *hdr_bytes.get(1).ok_or(Errno::Einval)?;
    let b2 = *hdr_bytes.get(2).ok_or(Errno::Einval)?;
    let b3 = *hdr_bytes.get(3).ok_or(Errno::Einval)?;
    let b4 = *hdr_bytes.get(4).ok_or(Errno::Einval)?;
    let b5 = *hdr_bytes.get(5).ok_or(Errno::Einval)?;
    let b6 = *hdr_bytes.get(6).ok_or(Errno::Einval)?;
    let b7 = *hdr_bytes.get(7).ok_or(Errno::Einval)?;

    let version = b0 >> 6;
    if version != 0 {
        return Err(Errno::Einval);
    }
    if (b1 & !FLAGS_MASK) != 0 || b7 != 0 {
        return Err(Errno::Einval);
    }

    let opt_words = b0 & 0x3F;
    let opt_len_bytes = opt_words.checked_mul(4).ok_or(Errno::Einval)?;
    let opt_len_usize = usize::from(opt_len_bytes);

    let options = rest.get(..opt_len_usize).ok_or(Errno::Einval)?;
    let payload = rest.get(opt_len_usize..).ok_or(Errno::Einval)?;

    let protocol_type = u16::from_be_bytes([b2, b3]);
    let vni = u32::from_be_bytes([0, b4, b5, b6]);

    Ok((
        GeneveHeader {
            version,
            opt_len_bytes,
            flags: b1,
            protocol_type,
            vni,
            options,
        },
        payload,
    ))
}

/// Encodes an RFC 8926 Geneve header, its option TLV slice, and `payload`
/// into `out`.
///
/// Validates `version == 0`, `flags` contains only valid flag bits,
/// `vni <= MAX_VNI`, `options.len() % 4 == 0`, and `options.len() <= 252`.
/// Returns total bytes written, or `Err(Errno::Enomem)` if `out` is too small.
pub fn encode(hdr: &GeneveHeader<'_>, payload: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if hdr.version != 0 || (hdr.flags & !FLAGS_MASK) != 0 || hdr.vni > MAX_VNI {
        return Err(Errno::Einval);
    }
    if hdr.options.len() > MAX_OPTIONS_LEN || (hdr.options.len() & 3) != 0 {
        return Err(Errno::Einval);
    }

    let opt_words = u8::try_from(hdr.options.len() >> 2).map_err(|_| Errno::Einval)?;
    let hdr_and_opts = GENEVE_HEADER_LEN
        .checked_add(hdr.options.len())
        .ok_or(Errno::Enomem)?;
    let total = hdr_and_opts
        .checked_add(payload.len())
        .ok_or(Errno::Enomem)?;

    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(hdr_dst) = dst.get_mut(..GENEVE_HEADER_LEN) {
        let proto = hdr.protocol_type.to_be_bytes();
        let vni = hdr.vni.to_be_bytes();
        let (Some(&p0), Some(&p1)) = (proto.first(), proto.get(1)) else {
            return Err(Errno::Einval);
        };
        let (Some(&v1), Some(&v2), Some(&v3)) = (vni.get(1), vni.get(2), vni.get(3)) else {
            return Err(Errno::Einval);
        };
        hdr_dst.copy_from_slice(&[opt_words & 0x3F, hdr.flags, p0, p1, v1, v2, v3, 0]);
    }

    if let Some(opt_dst) = dst.get_mut(GENEVE_HEADER_LEN..hdr_and_opts) {
        opt_dst.copy_from_slice(hdr.options);
    }

    if let Some(payload_dst) = dst.get_mut(hdr_and_opts..total) {
        payload_dst.copy_from_slice(payload);
    }

    Ok(total)
}
