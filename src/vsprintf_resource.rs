// SPDX-License-Identifier: GPL-2.0-only
//! `%pr`, `%pR`, and `%pra` resource and range conversions.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};

const IORESOURCE_IO: u64 = 0x0000_0100;
const IORESOURCE_MEM: u64 = 0x0000_0200;
const IORESOURCE_IRQ: u64 = 0x0000_0400;
const IORESOURCE_DMA: u64 = 0x0000_0800;
const IORESOURCE_BUS: u64 = 0x0000_1000;
const IORESOURCE_PREFETCH: u64 = 0x0000_2000;
const IORESOURCE_MEM_64: u64 = 0x0010_0000;
const IORESOURCE_WINDOW: u64 = 0x0020_0000;
const IORESOURCE_DISABLED: u64 = 0x1000_0000;
const IORESOURCE_UNSET: u64 = 0x2000_0000;

pub(super) fn write_resource(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    decode: bool,
) -> Result<(), u8> {
    if write_bad_ptr(out, args, arg, spec)? {
        return Ok(());
    }
    let start = next_u64(args, arg)?;
    let end = next_u64(args, arg)?;
    let flags = next_u64(args, arg)?;
    let mut text = [0u8; 96];
    let len = format_resource(start, end, flags, decode, &mut text);
    write_str(out, &text[..len], spec);
    Ok(())
}

pub(super) fn write_range(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
) -> Result<(), u8> {
    if write_bad_ptr(out, args, arg, spec)? {
        return Ok(());
    }
    let start = next_u64(args, arg)?;
    let end = next_u64(args, arg)?;
    let mut text = [0u8; 64];
    let mut at = push(&mut text, 0, b"[range ");
    at = push_hex_range(&mut text, at, start, end, 16);
    at = push_byte(&mut text, at, b']');
    write_str(out, &text[..at], spec);
    Ok(())
}

fn write_bad_ptr(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
) -> Result<bool, u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(true)
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn next_u64(args: &[PrintfArg<'_>], arg: &mut usize) -> Result<u64, u8> {
    let value = match args.get(*arg) {
        Some(PrintfArg::Int(value)) => *value as u64,
        _ => return Err(b'r'),
    };
    *arg += 1;
    Ok(value)
}

fn format_resource(start: u64, end: u64, flags: u64, mut decode: bool, out: &mut [u8]) -> usize {
    let mut at = push_byte(out, 0, b'[');
    let kind = if flags & IORESOURCE_IO != 0 {
        at = push(out, at, b"io  ");
        HexKind::Io
    } else if flags & IORESOURCE_MEM != 0 {
        at = push(out, at, b"mem ");
        HexKind::Mem
    } else if flags & IORESOURCE_IRQ != 0 {
        at = push(out, at, b"irq ");
        HexKind::Dec
    } else if flags & IORESOURCE_DMA != 0 {
        at = push(out, at, b"dma ");
        HexKind::Dec
    } else if flags & IORESOURCE_BUS != 0 {
        at = push(out, at, b"bus ");
        HexKind::Bus
    } else {
        at = push(out, at, b"??? ");
        decode = false;
        HexKind::Mem
    };
    if decode && flags & IORESOURCE_UNSET != 0 {
        at = push(out, at, b"size ");
        at = push_kind(out, at, end.wrapping_sub(start).wrapping_add(1), kind);
    } else {
        at = push_range_kind(out, at, start, end, kind);
    }
    if decode {
        if flags & IORESOURCE_MEM_64 != 0 {
            at = push(out, at, b" 64bit");
        }
        if flags & IORESOURCE_PREFETCH != 0 {
            at = push(out, at, b" pref");
        }
        if flags & IORESOURCE_WINDOW != 0 {
            at = push(out, at, b" window");
        }
        if flags & IORESOURCE_DISABLED != 0 {
            at = push(out, at, b" disabled");
        }
    } else {
        at = push(out, at, b" flags ");
        at = push_hex_unpadded(out, at, flags);
    }
    push_byte(out, at, b']')
}

#[derive(Clone, Copy)]
enum HexKind {
    Io,
    Mem,
    Bus,
    Dec,
}

fn push_range_kind(out: &mut [u8], at: usize, start: u64, end: u64, kind: HexKind) -> usize {
    let at = push_kind(out, at, start, kind);
    if start == end {
        return at;
    }
    let at = push(out, at, b"-");
    push_kind(out, at, end, kind)
}

fn push_kind(out: &mut [u8], at: usize, value: u64, kind: HexKind) -> usize {
    match kind {
        HexKind::Io => push_hex_padded(out, at, value, 4),
        HexKind::Mem => push_hex_padded(out, at, value, 8),
        HexKind::Bus => push_hex_digits(out, at, value, 2),
        HexKind::Dec => push_dec(out, at, value),
    }
}

fn push_hex_range(out: &mut [u8], at: usize, start: u64, end: u64, digits: usize) -> usize {
    let at = push_hex_padded(out, at, start, digits);
    if start == end {
        return at;
    }
    let at = push(out, at, b"-");
    push_hex_padded(out, at, end, digits)
}

fn push_hex_padded(out: &mut [u8], at: usize, value: u64, digits: usize) -> usize {
    let at = push(out, at, b"0x");
    push_hex_digits(out, at, value, digits)
}

fn push_hex_unpadded(out: &mut [u8], mut at: usize, value: u64) -> usize {
    at = push(out, at, b"0x");
    let mut started = false;
    for shift in (0..16).rev() {
        let nibble = ((value >> (shift * 4)) & 0xf) as u8;
        if nibble != 0 || started || shift == 0 {
            started = true;
            at = push_byte(out, at, hex_nibble(nibble));
        }
    }
    at
}

fn push_hex_digits(out: &mut [u8], mut at: usize, value: u64, min_digits: usize) -> usize {
    let needed = if value == 0 {
        1
    } else {
        (64 - value.leading_zeros() as usize).div_ceil(4)
    };
    let digits = needed.max(min_digits);
    for i in (0..digits).rev() {
        let byte = hex_nibble(((value >> (i * 4)) & 0xf) as u8);
        at = push_byte(out, at, byte);
    }
    at
}

fn push_dec(out: &mut [u8], mut at: usize, mut value: u64) -> usize {
    let mut digits = [0u8; 20];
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
        at = push_byte(out, at, digits[n]);
    }
    at
}

fn push_byte(out: &mut [u8], at: usize, byte: u8) -> usize {
    if at < out.len() {
        out[at] = byte;
        at + 1
    } else {
        at
    }
}

fn push(out: &mut [u8], mut at: usize, text: &[u8]) -> usize {
    for byte in text {
        at = push_byte(out, at, *byte);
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
