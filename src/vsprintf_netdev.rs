// SPDX-License-Identifier: GPL-2.0-only
//! `%pNF` netdev feature-bit conversion for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};

const FEATURE_DIGITS: usize = 16;

pub(super) fn write_netdev(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) => {
            *arg += 1;
            skip_alnum(fmt, i);
            write_str(out, b"(null)", spec_without_width(spec));
            return Ok(());
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            skip_alnum(fmt, i);
            write_str(out, b"(efault)", spec_without_width(spec));
            return Ok(());
        }
        _ => {}
    }
    if *i >= fmt.len() || fmt[*i] != b'F' {
        skip_alnum(fmt, i);
        return write_fallback(out, args, arg, spec);
    }
    *i += 1;
    skip_alnum(fmt, i);
    match args.get(*arg) {
        Some(PrintfArg::Int(value)) => {
            *arg += 1;
            write_hex_features(out, *value as u64);
            Ok(())
        }
        Some(PrintfArg::Str(bytes)) if bytes.len() >= 8 => {
            *arg += 1;
            let value = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            write_hex_features(out, value);
            Ok(())
        }
        _ => Err(b'N'),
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
            let mut err = spec;
            if err.precision < 0 {
                err.precision = 16;
            }
            write_str(out, b"(%pN?)", err);
            Ok(())
        }
        _ => Err(b'N'),
    }
}

fn write_hex_features(out: &mut Writer<'_>, value: u64) {
    out.push(b'0');
    out.push(b'x');
    for shift in (0..FEATURE_DIGITS).rev() {
        let nibble = ((value >> (shift * 4)) & 0xf) as u8;
        out.push(if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        });
    }
}

fn skip_alnum(fmt: &[u8], i: &mut usize) {
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
}
