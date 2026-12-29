// SPDX-License-Identifier: GPL-2.0-only
//! `%pS`, `%ps`, and `%pB` symbol-name conversions for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, write_str};

pub(super) fn write_sym(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    kind: u8,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
    match args.get(*arg) {
        Some(PrintfArg::Str(text)) => {
            *arg += 1;
            let shown = if kind == b's' {
                symbol_name(text)
            } else {
                cstr(text)
            };
            write_str(out, shown, spec);
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) => {
            *arg += 1;
            write_hex_ptr(out, *ptr);
            Ok(())
        }
        Some(PrintfArg::Int(value)) => {
            *arg += 1;
            write_hex_ptr(out, *value as u64);
            Ok(())
        }
        _ => Err(b'S'),
    }
}

fn cstr(text: &[u8]) -> &[u8] {
    let mut end = 0usize;
    while end < text.len() && text[end] != 0 {
        end += 1;
    }
    &text[..end]
}

fn symbol_name(text: &[u8]) -> &[u8] {
    let text = cstr(text);
    let mut end = 0usize;
    while end < text.len() && text[end] != b'+' && text[end] != b' ' && text[end] != b'[' {
        end += 1;
    }
    &text[..end]
}

fn write_hex_ptr(out: &mut Writer<'_>, value: u64) {
    out.push(b'0');
    out.push(b'x');
    for shift in (0..16).rev() {
        let nibble = ((value >> (shift * 4)) & 0xf) as u8;
        out.push(if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        });
    }
}
