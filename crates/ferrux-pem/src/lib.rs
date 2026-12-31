//! Deterministic, zero-allocation PEM armor framing and label parser codec
//! (RFC 7468, borrowing label and body slices directly from input).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// PEM encapsulation boundary begin prefix.
pub const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
/// PEM encapsulation boundary end prefix.
pub const PEM_END_PREFIX: &[u8] = b"-----END ";
/// PEM encapsulation boundary trailing suffix.
pub const PEM_SUFFIX: &[u8] = b"-----";

const WRAP_WIDTH: usize = 64;

/// Parsed PEM encapsulation block borrowing `label` and raw base64 `body` from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PemBlock<'a> {
    /// Encapsulation label (e.g., `b"CERTIFICATE"`).
    pub label: &'a [u8],
    /// Raw base64 text slice between the header EOL and the footer line.
    pub body: &'a [u8],
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn is_valid_label(label: &[u8]) -> bool {
    if label.is_empty() {
        return false;
    }
    for &b in label {
        if !(0x20..=0x7E).contains(&b) || b == b'-' {
            return false;
        }
    }
    true
}

fn write_slice(out: &mut [u8], pos: &mut usize, data: &[u8]) -> Result<(), Errno> {
    let end = pos.checked_add(data.len()).ok_or(Errno::Enomem)?;
    out.get_mut(*pos..end)
        .ok_or(Errno::Enomem)?
        .copy_from_slice(data);
    *pos = end;
    Ok(())
}

/// Finds and parses the first PEM encapsulation block in `buf`.
///
/// Matches `-----BEGIN <LABEL>-----` with `-----END <LABEL>-----`, supporting
/// both `\n` and `\r\n` line endings. Returns `(block, remainder)` where
/// `remainder` starts immediately after the END line (including its EOL if present).
/// Rejects empty or mismatched labels and missing footers/newlines with `Errno::Einval`.
pub fn find_block(buf: &[u8]) -> Result<(PemBlock<'_>, &[u8]), Errno> {
    let begin_pos = find_subslice(buf, PEM_BEGIN_PREFIX).ok_or(Errno::Einval)?;
    let after_begin = buf.get(begin_pos..).ok_or(Errno::Einval)?;
    let begin_eol_rel = after_begin
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(Errno::Einval)?;
    let begin_line = strip_cr(after_begin.get(..begin_eol_rel).ok_or(Errno::Einval)?);
    let label = begin_line
        .strip_prefix(PEM_BEGIN_PREFIX)
        .and_then(|s| s.strip_suffix(PEM_SUFFIX))
        .ok_or(Errno::Einval)?;

    if !is_valid_label(label) {
        return Err(Errno::Einval);
    }

    let body_start_rel = begin_eol_rel.checked_add(1).ok_or(Errno::Einval)?;
    let after_header = after_begin.get(body_start_rel..).ok_or(Errno::Einval)?;

    let mut scan: usize = 0;
    while scan < after_header.len() {
        let rest = after_header.get(scan..).ok_or(Errno::Einval)?;
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let line_raw = rest.get(..line_len).ok_or(Errno::Einval)?;
        let line = strip_cr(line_raw);

        if let Some(end_inner) = line
            .strip_prefix(PEM_END_PREFIX)
            .and_then(|s| s.strip_suffix(PEM_SUFFIX))
        {
            if end_inner != label {
                return Err(Errno::Einval);
            }
            let body = after_header.get(..scan).ok_or(Errno::Einval)?;
            let has_nl = rest.get(line_len) == Some(&b'\n');
            let rem_start = scan
                .checked_add(line_len)
                .and_then(|n| n.checked_add(usize::from(has_nl)))
                .ok_or(Errno::Einval)?;
            let remainder = after_header.get(rem_start..).ok_or(Errno::Einval)?;
            return Ok((PemBlock { label, body }, remainder));
        }

        let has_nl = rest.get(line_len) == Some(&b'\n');
        if !has_nl {
            break;
        }
        scan = scan
            .checked_add(line_len)
            .and_then(|n| n.checked_add(1))
            .ok_or(Errno::Einval)?;
    }

    Err(Errno::Einval)
}

/// Encodes `label` and `body_b64` into `out` with 64-byte wrapped base64 lines and `\n` EOLs.
///
/// Rejects empty, non-printable-ASCII, or dash-containing labels with `Errno::Einval`
/// and returns `Errno::Enomem` if `out` is too short.
pub fn encode_block(label: &[u8], body_b64: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if !is_valid_label(label) {
        return Err(Errno::Einval);
    }

    let mut pos: usize = 0;
    write_slice(out, &mut pos, PEM_BEGIN_PREFIX)?;
    write_slice(out, &mut pos, label)?;
    write_slice(out, &mut pos, PEM_SUFFIX)?;
    write_slice(out, &mut pos, b"\n")?;

    let mut offset: usize = 0;
    while offset < body_b64.len() {
        let remaining = body_b64.len().saturating_sub(offset);
        let chunk_len = remaining.min(WRAP_WIDTH);
        let end = offset.checked_add(chunk_len).ok_or(Errno::Einval)?;
        let chunk = body_b64.get(offset..end).ok_or(Errno::Einval)?;
        write_slice(out, &mut pos, chunk)?;
        write_slice(out, &mut pos, b"\n")?;
        offset = end;
    }

    write_slice(out, &mut pos, PEM_END_PREFIX)?;
    write_slice(out, &mut pos, label)?;
    write_slice(out, &mut pos, PEM_SUFFIX)?;
    write_slice(out, &mut pos, b"\n")?;

    Ok(pos)
}
