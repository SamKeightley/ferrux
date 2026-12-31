//! Deterministic, zero-allocation X.509 DER certificate envelope parser
//! (RFC 5280, self-contained minimal DER reader).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CONTEXT_0_CONSTRUCTED: u8 = 0xA0;

/// Parsed X.509 `AlgorithmIdentifier` borrowing `oid` and `params` from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlgId<'a> {
    /// Borrowed OBJECT IDENTIFIER content bytes.
    pub oid: &'a [u8],
    /// Borrowed optional parameters raw bytes following the OID TLV.
    pub params: &'a [u8],
}

/// Parsed X.509 certificate envelope (RFC 5280) borrowing slices from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertEnvelope<'a> {
    /// Raw DER-encoded `TBSCertificate` TLV slice.
    pub tbs_raw: &'a [u8],
    /// Certificate version number (`0` = v1, `1` = v2, `2` = v3).
    pub version: u8,
    /// Borrowed serial number INTEGER content bytes.
    pub serial: &'a [u8],
    /// Inner `signature` AlgorithmIdentifier inside `TBSCertificate`.
    pub sig_alg: AlgId<'a>,
    /// Raw DER-encoded `issuer` TLV slice.
    pub issuer_raw: &'a [u8],
    /// Raw DER-encoded `validity` TLV slice.
    pub validity_raw: &'a [u8],
    /// Raw DER-encoded `subject` TLV slice.
    pub subject_raw: &'a [u8],
    /// Raw DER-encoded `subjectPublicKeyInfo` TLV slice.
    pub spki_raw: &'a [u8],
    /// Outer `signatureAlgorithm` AlgorithmIdentifier.
    pub outer_sig_alg: AlgId<'a>,
    /// Borrowed `signatureValue` BIT STRING content bytes.
    pub signature_bits: &'a [u8],
}

struct DerElem<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
}

fn read_der(buf: &[u8]) -> Result<(DerElem<'_>, &[u8]), Errno> {
    let tag = *buf.first().ok_or(Errno::Einval)?;
    let len_byte = *buf.get(1).ok_or(Errno::Einval)?;

    let (hdr_len, value_len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else if len_byte == 0x80 {
        return Err(Errno::Einval);
    } else {
        let num_bytes = usize::from(len_byte & 0x7F);
        if num_bytes == 0 || num_bytes > 4 {
            return Err(Errno::Einval);
        }
        let hdr_len = 2usize.checked_add(num_bytes).ok_or(Errno::Einval)?;
        let len_slice = buf.get(2..hdr_len).ok_or(Errno::Einval)?;
        if *len_slice.first().ok_or(Errno::Einval)? == 0 {
            return Err(Errno::Einval);
        }
        let mut val: u32 = 0;
        for &b in len_slice {
            val = val
                .checked_mul(256)
                .and_then(|v| v.checked_add(u32::from(b)))
                .ok_or(Errno::Einval)?;
        }
        if val < 0x80 {
            return Err(Errno::Einval);
        }
        (hdr_len, usize::try_from(val).map_err(|_| Errno::Einval)?)
    };

    let end = hdr_len.checked_add(value_len).ok_or(Errno::Einval)?;
    if end > buf.len() {
        return Err(Errno::Einval);
    }

    let raw = buf.get(..end).ok_or(Errno::Einval)?;
    let value = buf.get(hdr_len..end).ok_or(Errno::Einval)?;
    let remainder = buf.get(end..).ok_or(Errno::Einval)?;
    Ok((DerElem { tag, raw, value }, remainder))
}

fn expect_tag(buf: &[u8], expected: u8) -> Result<(DerElem<'_>, &[u8]), Errno> {
    let (elem, rem) = read_der(buf)?;
    if elem.tag != expected {
        return Err(Errno::Einval);
    }
    Ok((elem, rem))
}

fn parse_alg_id(buf: &[u8]) -> Result<(AlgId<'_>, &[u8]), Errno> {
    let (seq, rem) = expect_tag(buf, TAG_SEQUENCE)?;
    let (oid_elem, params) = expect_tag(seq.value, TAG_OID)?;
    if oid_elem.value.is_empty() {
        return Err(Errno::Einval);
    }
    Ok((
        AlgId {
            oid: oid_elem.value,
            params,
        },
        rem,
    ))
}

/// Parses an RFC 5280 X.509 DER-encoded certificate envelope.
///
/// Validates minimal DER definite lengths, outer `SEQUENCE` structure, no
/// trailing garbage, optional explicit `[0]` version (defaulting to `0` for v1),
/// algorithm identifiers, and signature `BIT STRING`.
pub fn parse_certificate(der: &[u8]) -> Result<CertEnvelope<'_>, Errno> {
    let (outer, trailing) = expect_tag(der, TAG_SEQUENCE)?;
    if !trailing.is_empty() {
        return Err(Errno::Einval);
    }

    let (tbs_elem, after_tbs) = expect_tag(outer.value, TAG_SEQUENCE)?;
    let (outer_sig_alg, after_outer_alg) = parse_alg_id(after_tbs)?;
    let (sig_val, after_sig) = expect_tag(after_outer_alg, TAG_BIT_STRING)?;
    if sig_val.value.is_empty() || !after_sig.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cur = tbs_elem.value;
    let version = if cur.first() == Some(&TAG_CONTEXT_0_CONSTRUCTED) {
        let (ver_wrap, rest) = expect_tag(cur, TAG_CONTEXT_0_CONSTRUCTED)?;
        let (ver_int, ver_rest) = expect_tag(ver_wrap.value, TAG_INTEGER)?;
        if !ver_rest.is_empty() || ver_int.value.len() != 1 {
            return Err(Errno::Einval);
        }
        cur = rest;
        *ver_int.value.first().ok_or(Errno::Einval)?
    } else {
        0
    };

    let (serial_elem, after_serial) = expect_tag(cur, TAG_INTEGER)?;
    if serial_elem.value.is_empty() {
        return Err(Errno::Einval);
    }
    let (sig_alg, after_sig_alg) = parse_alg_id(after_serial)?;
    let (issuer_elem, after_issuer) = expect_tag(after_sig_alg, TAG_SEQUENCE)?;
    let (validity_elem, after_validity) = expect_tag(after_issuer, TAG_SEQUENCE)?;
    let (subject_elem, after_subject) = expect_tag(after_validity, TAG_SEQUENCE)?;
    let (spki_elem, _after_spki) = expect_tag(after_subject, TAG_SEQUENCE)?;

    Ok(CertEnvelope {
        tbs_raw: tbs_elem.raw,
        version,
        serial: serial_elem.value,
        sig_alg,
        issuer_raw: issuer_elem.raw,
        validity_raw: validity_elem.raw,
        subject_raw: subject_elem.raw,
        spki_raw: spki_elem.raw,
        outer_sig_alg,
        signature_bits: sig_val.value,
    })
}
