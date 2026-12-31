//! Deterministic, zero-allocation Gopher (RFC 1436) menu directory line and
//! selector codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard Gopher TCP port (`70`).
pub const GOPHER_PORT: u16 = 70;

/// Borrowed Gopher menu line entry (`<type><display>\t<selector>\t<host>\t<port>\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GopherItem<'a> {
    /// Single-byte RFC 1436 item type (e.g., `b'0'`, `b'1'`, `b'7'`, `b'i'`).
    pub item_type: u8,
    /// Borrowed display string bytes.
    pub display: &'a [u8],
    /// Borrowed selector string bytes.
    pub selector: &'a [u8],
    /// Borrowed host string bytes.
    pub host: &'a [u8],
    /// TCP port number.
    pub port: u16,
}

/// Parses a Gopher menu directory line, stripping an optional trailing `\r\n`.
///
/// Requires a 1-byte `item_type` followed by 3 tab-separated fields
/// (`display\tselector\thost\tport`). Rejects missing/extra tabs, invalid
/// port numbers, or embedded control characters with [`Errno::Einval`].
pub fn parse_menu_line(line: &[u8]) -> Result<GopherItem<'_>, Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    let &item_type = trimmed.first().ok_or(Errno::Einval)?;
    if item_type == b'\t' || item_type == b'\r' || item_type == b'\n' || item_type == 0 {
        return Err(Errno::Einval);
    }
    let rest = trimmed.get(1..).ok_or(Errno::Einval)?;
    let (display, rest) = split_tab(rest)?;
    let (selector, rest) = split_tab(rest)?;
    let (host, port_bytes) = split_tab(rest)?;
    if port_bytes.contains(&b'\t')
        || has_bad_ctl(display)
        || has_bad_ctl(selector)
        || has_bad_ctl(host)
    {
        return Err(Errno::Einval);
    }
    let port = parse_u16_ascii(port_bytes)?;
    Ok(GopherItem {
        item_type,
        display,
        selector,
        host,
        port,
    })
}

/// Encodes a [`GopherItem`] into `out` as `<type><display>\t<selector>\t<host>\t<port>\r\n`.
///
/// Rejects embedded `\t`, `\r`, `\n`, or `\0` in text fields with
/// [`Errno::Einval`], and returns [`Errno::Enomem`] if `out` is too short.
pub fn encode_menu_line(item: &GopherItem<'_>, out: &mut [u8]) -> Result<usize, Errno> {
    if has_bad_field_byte(&[item.item_type])
        || has_bad_field_byte(item.display)
        || has_bad_field_byte(item.selector)
        || has_bad_field_byte(item.host)
    {
        return Err(Errno::Einval);
    }
    let mut port_buf = [0u8; 5];
    let port_bytes = format_u16_ascii(item.port, &mut port_buf);

    let total = 1usize
        .checked_add(item.display.len())
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(item.selector.len()))
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(item.host.len()))
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(port_bytes.len()))
        .and_then(|v| v.checked_add(2))
        .ok_or(Errno::Einval)?;

    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;
    let mut off = 0usize;
    if let Some(b) = dst.get_mut(off) {
        *b = item.item_type;
    }
    off = off.saturating_add(1);
    off = copy_and_tab(dst, off, item.display)?;
    off = copy_and_tab(dst, off, item.selector)?;
    off = copy_and_tab(dst, off, item.host)?;
    let port_end = off.checked_add(port_bytes.len()).ok_or(Errno::Einval)?;
    if let Some(p) = dst.get_mut(off..port_end) {
        p.copy_from_slice(port_bytes);
    }
    if let Some(crlf) = dst.get_mut(port_end..total) {
        crlf.copy_from_slice(b"\r\n");
    }
    Ok(total)
}

/// Parses a Gopher selector request line, stripping an optional trailing `\r\n`.
///
/// Splits an optional `\t<search>` suffix for type-7 search queries. Rejects
/// embedded `\r`, `\n`, or `\0` bytes with [`Errno::Einval`].
pub fn parse_selector(line: &[u8]) -> Result<(&[u8], Option<&[u8]>), Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    if has_bad_ctl(trimmed) {
        return Err(Errno::Einval);
    }
    match trimmed.iter().position(|&b| b == b'\t') {
        Some(pos) => {
            let sel = trimmed.get(..pos).ok_or(Errno::Einval)?;
            let search = trimmed.get(pos.saturating_add(1)..).ok_or(Errno::Einval)?;
            Ok((sel, Some(search)))
        }
        None => Ok((trimmed, None)),
    }
}

fn copy_and_tab(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<usize, Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    if let Some(s) = dst.get_mut(offset..end) {
        s.copy_from_slice(src);
    } else {
        return Err(Errno::Enomem);
    }
    if let Some(t) = dst.get_mut(end) {
        *t = b'\t';
    } else {
        return Err(Errno::Enomem);
    }
    end.checked_add(1).ok_or(Errno::Einval)
}

fn split_tab(input: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let pos = input.iter().position(|&b| b == b'\t').ok_or(Errno::Einval)?;
    let left = input.get(..pos).ok_or(Errno::Einval)?;
    let right = input.get(pos.saturating_add(1)..).ok_or(Errno::Einval)?;
    Ok((left, right))
}

fn has_bad_ctl(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0)
}

fn has_bad_field_byte(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| b == b'\t' || b == b'\r' || b == b'\n' || b == 0)
}

fn parse_u16_ascii(bytes: &[u8]) -> Result<u16, Errno> {
    if bytes.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b.saturating_sub(b'0'))))
            .ok_or(Errno::Einval)?;
        if acc > u32::from(u16::MAX) {
            return Err(Errno::Einval);
        }
    }
    u16::try_from(acc).map_err(|_| Errno::Einval)
}

fn format_u16_ascii(mut val: u16, buf: &mut [u8; 5]) -> &[u8] {
    if val == 0 {
        buf[4] = b'0';
        return &buf[4..5];
    }
    let mut idx = 5usize;
    while val > 0 && idx > 0 {
        idx = idx.saturating_sub(1);
        let digit = u8::try_from(val % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(idx) {
            *slot = b'0'.saturating_add(digit);
        }
        val /= 10;
    }
    buf.get(idx..5).unwrap_or(&buf[4..5])
}
