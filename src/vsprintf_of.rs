// SPDX-License-Identifier: GPL-2.0-only
//! `%pOF` device-node conversions for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};

const OF_DYNAMIC: u32 = 1;
const OF_DETACHED: u32 = 2;
const OF_POPULATED: u32 = 3;
const OF_POPULATED_BUS: u32 = 4;

pub(super) fn write_of(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    if *i >= fmt.len() || fmt[*i] != b'F' {
        skip_alnum(fmt, i);
        return write_fallback(out, args, arg, spec, b"(%pO?)");
    }
    *i += 1;
    let mut mods = [b'f'; 8];
    let mut nmods = 0usize;
    if *i >= fmt.len() || fmt[*i] == 0 || !is_of_mod(fmt[*i]) {
        mods[0] = b'f';
        nmods = 1;
    } else {
        while *i < fmt.len() && is_of_mod(fmt[*i]) && nmods < mods.len() {
            mods[nmods] = fmt[*i];
            nmods += 1;
            *i += 1;
        }
    }
    skip_alnum(fmt, i);
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            return Ok(());
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            return Ok(());
        }
        Some(PrintfArg::Str(_)) => {}
        _ => return Err(b'O'),
    }
    let name = match args.get(*arg) {
        Some(PrintfArg::Str(path)) => cstr(path),
        _ => return Err(b'O'),
    };
    *arg += 1;
    let mut text = [0u8; 256];
    let mut at = 0usize;
    for (pass, modifier) in mods.iter().take(nmods).enumerate() {
        if pass > 0 {
            at = push(&mut text, at, b":");
        }
        match *modifier {
            b'f' => at = push(&mut text, at, name),
            b'n' => at = push(&mut text, at, node_name(name, false)),
            b'P' => at = push(&mut text, at, path_spec(name)),
            b'p' => {
                let phandle = next_u32(args, arg)?;
                at = push_dec(&mut text, at, phandle);
            }
            b'F' => {
                let flags = next_u32(args, arg)?;
                at = push_flags(&mut text, at, flags);
            }
            b'c' => {
                let compat = next_bytes(args, arg)?;
                at = push(&mut text, at, first_cstr(compat));
            }
            b'C' => {
                let compat = next_bytes(args, arg)?;
                at = push_compat_all(&mut text, at, compat);
            }
            _ => {}
        }
    }
    write_str(out, &text[..at], spec);
    Ok(())
}

fn write_fallback(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fallback: &[u8],
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(_)) | Some(PrintfArg::Int(_)) | Some(PrintfArg::Str(_)) => {
            *arg += 1;
            write_str(out, fallback, spec);
            Ok(())
        }
        _ => Err(b'O'),
    }
}

fn is_of_mod(byte: u8) -> bool {
    matches!(byte, b'f' | b'n' | b'p' | b'P' | b'F' | b'c' | b'C')
}

fn cstr(path: &[u8]) -> &[u8] {
    let mut end = 0usize;
    while end < path.len() && path[end] != 0 {
        end += 1;
    }
    &path[..end]
}

fn node_name(full: &[u8], keep_unit: bool) -> &[u8] {
    let start = full
        .iter()
        .rposition(|byte| *byte == b'/')
        .map(|at| at + 1)
        .unwrap_or(0);
    let name = &full[start..];
    if keep_unit {
        return name;
    }
    match name.iter().position(|byte| *byte == b'@') {
        Some(at) => &name[..at],
        None => name,
    }
}

fn path_spec(full: &[u8]) -> &[u8] {
    let name = node_name(full, true);
    if name.len() < 2 { b"/" } else { name }
}

fn next_u32(args: &[PrintfArg<'_>], arg: &mut usize) -> Result<u32, u8> {
    let value = match args.get(*arg) {
        Some(PrintfArg::Int(value)) => *value as u32,
        _ => return Err(b'O'),
    };
    *arg += 1;
    Ok(value)
}

fn next_bytes<'a>(args: &[PrintfArg<'a>], arg: &mut usize) -> Result<&'a [u8], u8> {
    let value = match args.get(*arg) {
        Some(PrintfArg::Str(value)) => *value,
        _ => return Err(b'O'),
    };
    *arg += 1;
    Ok(value)
}

fn first_cstr(bytes: &[u8]) -> &[u8] {
    cstr(bytes)
}

fn push_compat_all(out: &mut [u8], mut at: usize, bytes: &[u8]) -> usize {
    let mut i = 0usize;
    let mut first = true;
    while i < bytes.len() && bytes[i] != 0 {
        if !first {
            at = push(out, at, b",");
        }
        first = false;
        at = push(out, at, b"\"");
        let start = i;
        while i < bytes.len() && bytes[i] != 0 {
            i += 1;
        }
        at = push(out, at, &bytes[start..i]);
        at = push(out, at, b"\"");
        if i < bytes.len() {
            i += 1;
        }
    }
    at
}

fn push_flags(out: &mut [u8], at: usize, flags: u32) -> usize {
    let bytes = [
        if flags & (1 << OF_DYNAMIC) != 0 {
            b'D'
        } else {
            b'-'
        },
        if flags & (1 << OF_DETACHED) != 0 {
            b'd'
        } else {
            b'-'
        },
        if flags & (1 << OF_POPULATED) != 0 {
            b'P'
        } else {
            b'-'
        },
        if flags & (1 << OF_POPULATED_BUS) != 0 {
            b'B'
        } else {
            b'-'
        },
    ];
    push(out, at, &bytes)
}

fn push_dec(out: &mut [u8], mut at: usize, mut value: u32) -> usize {
    let mut digits = [0u8; 10];
    let mut n = 0usize;
    loop {
        digits[n] = b'0' + (value % 10) as u8;
        n += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        if at < out.len() {
            out[at] = digits[n];
            at += 1;
        }
    }
    at
}

fn push(out: &mut [u8], mut at: usize, text: &[u8]) -> usize {
    for byte in text {
        if at < out.len() {
            out[at] = *byte;
            at += 1;
        }
    }
    at
}

fn skip_alnum(fmt: &[u8], i: &mut usize) {
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
}
