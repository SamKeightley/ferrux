// SPDX-License-Identifier: GPL-2.0-only
//! `%p4cc`, `%p4ch`, `%p4chR`, `%p4cl`, and `%p4cb` FourCC conversions.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};
use crate::ctype::{isascii, isprint};

const PIXEL_BIT: u32 = 1 << 31;

pub(super) fn write_fourcc(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    if *i >= fmt.len() || fmt[*i] != b'c' {
        skip_alnum(fmt, i);
        return write_fallback(out, args, arg, spec);
    }
    *i += 1;
    let kind = fmt.get(*i).copied().unwrap_or(0);
    let reverse = kind == b'h' && fmt.get(*i + 1).copied() == Some(b'R');
    if matches!(kind, b'c' | b'h' | b'l' | b'b') {
        *i += 1;
        if reverse {
            *i += 1;
        }
    } else {
        skip_alnum(fmt, i);
        return write_fallback(out, args, arg, spec);
    }
    skip_alnum(fmt, i);
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Int(value)) => {
            *arg += 1;
            let mut text = [0u8; 40];
            let len = format_fourcc(*value as u32, kind, reverse, &mut text);
            write_str(out, &text[..len], spec);
            Ok(())
        }
        Some(PrintfArg::Str(bytes)) if bytes.len() >= 4 => {
            *arg += 1;
            let value = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let mut text = [0u8; 40];
            let len = format_fourcc(value, kind, reverse, &mut text);
            write_str(out, &text[..len], spec);
            Ok(())
        }
        _ => Err(b'4'),
    }
}

fn write_fallback(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(_)) | Some(PrintfArg::Int(_)) | Some(PrintfArg::Str(_)) => {
            *arg += 1;
            write_str(out, b"(%p4?)", spec);
            Ok(())
        }
        _ => Err(b'4'),
    }
}

fn format_fourcc(mut orig: u32, kind: u8, reverse: bool, out: &mut [u8]) -> usize {
    let pixel = kind == b'c';
    match kind {
        b'h' if reverse => orig = orig.swap_bytes(),
        b'l' => orig = u32::from_le(orig),
        b'b' => orig = u32::from_be(orig),
        _ => {}
    }
    let val = if pixel {
        (orig & !PIXEL_BIT).swap_bytes()
    } else {
        orig
    };
    let mut at = 0usize;
    for shift in [24u32, 16, 8, 0] {
        let byte = (val >> shift) as u8;
        out[at] = if isascii(byte) && isprint(byte) {
            byte
        } else {
            b'.'
        };
        at += 1;
    }
    if pixel {
        at = push(out, at, b" ");
        at = push(
            out,
            at,
            if orig & PIXEL_BIT != 0 {
                b"big-endian"
            } else {
                b"little-endian"
            },
        );
    }
    at = push(out, at, b" (0x");
    for shift in [28u32, 24, 20, 16, 12, 8, 4, 0] {
        out[at] = hex_nibble(((orig >> shift) & 0xf) as u8);
        at += 1;
    }
    out[at] = b')';
    at + 1
}

fn push(out: &mut [u8], mut at: usize, text: &[u8]) -> usize {
    for byte in text {
        out[at] = *byte;
        at += 1;
    }
    at
}

fn hex_nibble(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + (nibble - 10)
    }
}

fn skip_alnum(fmt: &[u8], i: &mut usize) {
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
}
