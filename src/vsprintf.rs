// SPDX-License-Identifier: GPL-2.0-only
//! Kernel `vsnprintf` matching Linux `lib/vsprintf.c`.
//!
//! Formats `%%`, `%c`, `%s`, integers including `%L` and `%H`, and `%p` extensions.
use crate::siphash::SiphashKey;
use crate::string::{
    ESCAPE_ANY, ESCAPE_ANY_NP, ESCAPE_HEX, ESCAPE_NP, ESCAPE_NULL, ESCAPE_OCTAL, ESCAPE_SPACE,
    ESCAPE_SPECIAL, string_escape_mem,
};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[path = "vsprintf_addr.rs"]
mod addr;
#[path = "vsprintf_bdev.rs"]
mod bdev;
#[path = "vsprintf_clk.rs"]
mod clk;
#[path = "vsprintf_dentry.rs"]
mod dentry;
#[path = "vsprintf_err.rs"]
mod err;
#[path = "vsprintf_flags.rs"]
mod flags;
#[path = "vsprintf_fourcc.rs"]
mod fourcc;
#[path = "vsprintf_kptr.rs"]
mod kptr;
#[path = "vsprintf_len.rs"]
mod len;
#[path = "vsprintf_netdev.rs"]
mod netdev;
pub use kptr::{set_in_irq, set_kptr_capable, set_kptr_restrict};
#[path = "vsprintf_fwnode.rs"]
mod fwnode;
#[path = "vsprintf_of.rs"]
mod of;
#[path = "vsprintf_probe.rs"]
mod probe;
#[path = "vsprintf_ptr.rs"]
mod ptr;
use ptr::{hash_pointer, write_pointer};
#[path = "vsprintf_resource.rs"]
mod resource;
#[path = "vsprintf_sym.rs"]
mod sym;
#[path = "vsprintf_time.rs"]
mod time;
#[path = "vsprintf_va.rs"]
mod va;
/// One `vsnprintf` argument.
#[derive(Clone, Copy, Debug)]
pub enum PrintfArg<'a> {
    Int(i64),
    Char(u8),
    Str(&'a [u8]),
    Ptr(u64),
    /// Nested format and arguments, matching `struct va_format`.
    Nested {
        fmt: &'a [u8],
        args: &'a [PrintfArg<'a>],
    },
}

const PTR_WIDTH: i32 = 16;
const FIELD_WIDTH_MAX: i32 = (1 << 23) - 1;
const PRECISION_MAX: i32 = (1 << 15) - 1;
const MAX_ERRNO: u64 = 4095;
const DEFAULT_PTR_KEY: SiphashKey = SiphashKey::new(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);

pub(crate) static PTR_KEY0: AtomicU64 = AtomicU64::new(DEFAULT_PTR_KEY.key[0]);
pub(crate) static PTR_KEY1: AtomicU64 = AtomicU64::new(DEFAULT_PTR_KEY.key[1]);
static NO_HASH_POINTERS: AtomicBool = AtomicBool::new(false);

/// Replace the SipHash key used by plain `%p`.
pub fn set_ptr_hash_key(key: SiphashKey) {
    PTR_KEY0.store(key.key[0], Ordering::Relaxed);
    PTR_KEY1.store(key.key[1], Ordering::Relaxed);
}
/// Linux `no_hash_pointers`. When set, plain `%p` prints the raw address.
pub fn set_no_hash_pointers(disabled: bool) {
    NO_HASH_POINTERS.store(disabled, Ordering::Relaxed);
}
const LEFT: u8 = 1;
const PLUS: u8 = 2;
const SPACE: u8 = 4;
const SPECIAL: u8 = 8;
const ZEROPAD: u8 = 16;
const SIGN: u8 = 32;
const SMALL: u8 = 64;
/// Linux `vscnprintf`. Returns the written length, not counting the NUL.
pub fn vscnprintf(buf: &mut [u8], fmt: &[u8], args: &[PrintfArg<'_>]) -> Result<usize, u8> {
    if buf.is_empty() {
        return Ok(0);
    }
    let n = vsnprintf(buf, fmt, args)?;
    if n < buf.len() {
        Ok(n)
    } else {
        Ok(buf.len() - 1)
    }
}

/// Linux `vsnprintf`. Returns the would-be length, not counting the NUL.
pub fn vsnprintf(buf: &mut [u8], fmt: &[u8], args: &[PrintfArg<'_>]) -> Result<usize, u8> {
    let mut out = Writer { buf, written: 0 };
    let mut arg = 0usize;
    let mut i = 0usize;
    while i < fmt.len() && fmt[i] != 0 {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        if fmt[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }
        let mut spec = Spec::default();
        while i < fmt.len() {
            match fmt[i] {
                b'-' => spec.flags |= LEFT,
                b'+' => spec.flags |= PLUS,
                b' ' => spec.flags |= SPACE,
                b'#' => spec.flags |= SPECIAL,
                b'0' => spec.flags |= ZEROPAD,
                _ => break,
            }
            i += 1;
        }
        if i < fmt.len() && fmt[i] == b'*' {
            let width = (next_int(args, &mut arg)? as i32).clamp(-FIELD_WIDTH_MAX, FIELD_WIDTH_MAX);
            if width < 0 {
                spec.width = -width;
                spec.flags |= LEFT;
            } else {
                spec.width = width;
            }
            i += 1;
        } else if i < fmt.len() && fmt[i].is_ascii_digit() {
            spec.width = 0;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                spec.width = spec
                    .width
                    .saturating_mul(10)
                    .saturating_add(i32::from(fmt[i] - b'0'))
                    .min(FIELD_WIDTH_MAX);
                i += 1;
            }
        }
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                spec.precision = (next_int(args, &mut arg)? as i32).clamp(0, PRECISION_MAX);
                i += 1;
            } else if i < fmt.len() && fmt[i].is_ascii_digit() {
                spec.precision = 0;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    spec.precision = spec
                        .precision
                        .saturating_mul(10)
                        .saturating_add(i32::from(fmt[i] - b'0'))
                        .min(PRECISION_MAX);
                    i += 1;
                }
            }
        }
        let size = len::take_length(fmt, &mut i);
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        let conv = fmt[i];
        i += 1;
        match conv {
            b'c' => {
                let ch = next_char(args, &mut arg)?;
                write_char(&mut out, ch, spec);
            }
            b's' => {
                let text = next_str(args, &mut arg)?;
                write_str(&mut out, text, spec);
            }
            b'd' | b'i' => {
                spec.flags |= SIGN;
                spec.base = 10;
                let num = convert_num(next_int(args, &mut arg)?, size, true);
                write_number(&mut out, num, spec);
            }
            b'u' => {
                spec.base = 10;
                let num = convert_num(next_int(args, &mut arg)?, size, false);
                write_number(&mut out, num, spec);
            }
            b'o' => {
                spec.base = 8;
                let num = convert_num(next_int(args, &mut arg)?, size, false);
                write_number(&mut out, num, spec);
            }
            b'x' => {
                spec.flags |= SMALL;
                spec.base = 16;
                let num = convert_num(next_int(args, &mut arg)?, size, false);
                write_number(&mut out, num, spec);
            }
            b'X' => {
                spec.base = 16;
                let num = convert_num(next_int(args, &mut arg)?, size, false);
                write_number(&mut out, num, spec);
            }
            b'p' => {
                if i < fmt.len() && (fmt[i] == b'i' || fmt[i] == b'I') {
                    let kind = fmt[i];
                    i += 1;
                    write_ip(&mut out, args, &mut arg, spec, fmt, &mut i, kind)?;
                    continue;
                }
                if i < fmt.len() && (fmt[i] == b'M' || fmt[i] == b'm') {
                    let colon = fmt[i] == b'M';
                    i += 1;
                    let mut separator = b':';
                    let mut reversed = false;
                    let mut upper = false;
                    if i < fmt.len() && fmt[i] == b'F' {
                        separator = b'-';
                        i += 1;
                        if i < fmt.len() && fmt[i] == b'U' {
                            upper = true;
                            i += 1;
                        }
                    } else if i < fmt.len() && fmt[i] == b'R' {
                        reversed = true;
                        i += 1;
                        if i < fmt.len() && fmt[i] == b'U' {
                            upper = true;
                            i += 1;
                        }
                    } else if i < fmt.len() && fmt[i] == b'U' {
                        upper = true;
                        i += 1;
                    }
                    write_mac(
                        &mut out,
                        args,
                        &mut arg,
                        spec,
                        MacFmt {
                            colon,
                            separator,
                            reversed,
                            upper,
                        },
                    )?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'h' {
                    i += 1;
                    let separator = match fmt.get(i).copied() {
                        Some(b'C') => {
                            i += 1;
                            Some(b':')
                        }
                        Some(b'D') => {
                            i += 1;
                            Some(b'-')
                        }
                        Some(b'N') => {
                            i += 1;
                            None
                        }
                        _ => Some(b' '),
                    };
                    write_hex_string(&mut out, args, &mut arg, spec, separator)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'U' {
                    i += 1;
                    let mut little = false;
                    let mut upper = false;
                    if i < fmt.len() {
                        match fmt[i] {
                            b'L' => {
                                little = true;
                                upper = true;
                                i += 1;
                            }
                            b'l' => {
                                little = true;
                                i += 1;
                            }
                            b'B' => {
                                upper = true;
                                i += 1;
                            }
                            b'b' => {
                                i += 1;
                            }
                            _ => {}
                        }
                    }
                    write_uuid(&mut out, args, &mut arg, spec, little, upper)?;
                    continue;
                }
                if i < fmt.len() && (fmt[i] == b'd' || fmt[i] == b'D') {
                    i += 1;
                    let mut depth = 1usize;
                    if i < fmt.len() && matches!(fmt[i], b'2'..=b'4') {
                        depth = (fmt[i] - b'0') as usize;
                        i += 1;
                    }
                    while i < fmt.len() && fmt[i].is_ascii_digit() {
                        i += 1;
                    }
                    dentry::write_dentry(&mut out, args, &mut arg, spec, depth)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'G' {
                    i += 1;
                    flags::write_flags(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'b' {
                    i += 1;
                    let list = i < fmt.len() && fmt[i] == b'l';
                    if list {
                        i += 1;
                    }
                    write_bitmap(&mut out, args, &mut arg, spec, list)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b't' {
                    i += 1;
                    time::write_time(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && (fmt[i] == b'r' || fmt[i] == b'R') {
                    let decode = fmt[i] == b'R';
                    i += 1;
                    if !decode && i < fmt.len() && fmt[i] == b'a' {
                        i += 1;
                        resource::write_range(&mut out, args, &mut arg, spec)?;
                    } else {
                        resource::write_resource(&mut out, args, &mut arg, spec, decode)?;
                    }
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'4' {
                    i += 1;
                    fourcc::write_fourcc(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'f' {
                    i += 1;
                    fwnode::write_fwnode(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'O' {
                    i += 1;
                    of::write_of(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'a' {
                    i += 1;
                    addr::write_addr(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && (fmt[i] == b'u' || fmt[i] == b'k') {
                    i += 1;
                    probe::write_probe(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && matches!(fmt[i], b'S' | b's' | b'B') {
                    let kind = fmt[i];
                    i += 1;
                    sym::write_sym(&mut out, args, &mut arg, spec, kind, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'C' {
                    i += 1;
                    clk::write_clk(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'N' {
                    i += 1;
                    netdev::write_netdev(&mut out, args, &mut arg, spec, fmt, &mut i)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'g' {
                    i += 1;
                    bdev::write_bdev(&mut out, args, &mut arg, spec)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'V' {
                    i += 1;
                    va::write_va(&mut out, args, &mut arg, spec)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'A' {
                    i += 1;
                    va::write_args(&mut out, args, &mut arg)?;
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'K' {
                    i += 1;
                    let ptr = next_ptr(args, &mut arg)?;
                    kptr::write_kptr(&mut out, ptr, spec);
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'e' {
                    i += 1;
                    let ptr = next_ptr(args, &mut arg)?;
                    err::write_err_ptr(&mut out, ptr, spec);
                    continue;
                }
                if i < fmt.len() && fmt[i] == b'E' {
                    i += 1;
                    let flags = escape_flags(fmt, &mut i);
                    write_escaped(&mut out, args, &mut arg, spec, flags)?;
                    continue;
                }
                let ptr = next_ptr(args, &mut arg)?;
                if i < fmt.len() && fmt[i] == b'x' {
                    i += 1;
                    write_pointer(&mut out, ptr, spec);
                } else {
                    while i < fmt.len() && fmt[i].is_ascii_alphanumeric() {
                        i += 1;
                    }
                    if is_err_or_null(ptr) || NO_HASH_POINTERS.load(Ordering::Relaxed) {
                        write_pointer(&mut out, ptr, spec);
                    } else {
                        write_pointer(&mut out, hash_pointer(ptr), spec);
                    }
                }
            }
            other => {
                out.finish();
                return Err(other);
            }
        }
    }
    let total = out.written;
    out.finish();
    Ok(total)
}

pub(crate) struct Writer<'a> {
    buf: &'a mut [u8],
    written: usize,
}

impl Writer<'_> {
    pub(crate) fn push(&mut self, byte: u8) {
        if !self.buf.is_empty() && self.written.saturating_add(1) < self.buf.len() {
            self.buf[self.written] = byte;
        }
        self.written = self.written.saturating_add(1);
    }

    fn finish(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let end = self.written.min(self.buf.len() - 1);
        self.buf[end] = 0;
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Spec {
    flags: u8,
    base: u32,
    precision: i32,
    width: i32,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            flags: 0,
            base: 10,
            precision: -1,
            width: -1,
        }
    }
}

fn next_int(args: &[PrintfArg<'_>], arg: &mut usize) -> Result<i64, u8> {
    let value = match args.get(*arg) {
        Some(PrintfArg::Int(value)) => *value,
        _ => return Err(b'?'),
    };
    *arg += 1;
    Ok(value)
}

fn next_char(args: &[PrintfArg<'_>], arg: &mut usize) -> Result<u8, u8> {
    let value = match args.get(*arg) {
        Some(PrintfArg::Char(value)) => *value,
        Some(PrintfArg::Int(value)) => *value as u8,
        _ => return Err(b'?'),
    };
    *arg += 1;
    Ok(value)
}

fn next_ptr(args: &[PrintfArg<'_>], arg: &mut usize) -> Result<u64, u8> {
    let value = match args.get(*arg) {
        Some(PrintfArg::Ptr(value)) => *value,
        Some(PrintfArg::Int(value)) => *value as u64,
        _ => return Err(b'?'),
    };
    *arg += 1;
    Ok(value)
}

pub(crate) fn is_err_or_null(ptr: u64) -> bool {
    ptr == 0 || ptr > u64::MAX - MAX_ERRNO
}

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

struct IpFmt {
    leading: bool,
    sockaddr: bool,
    port: bool,
    endian: u8,
    ipv6: bool,
    compressed: bool,
    flow: bool,
    scope: bool,
}

fn write_ip(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
    kind: u8,
) -> Result<(), u8> {
    let leading = kind == b'i';
    if *i >= fmt.len() || fmt[*i] == 0 {
        return write_ip_arg(out, args, arg, spec, kind, None);
    }
    match fmt[*i] {
        b'4' => {
            *i += 1;
            let endian = take_ip_endian(fmt, i);
            write_ip_arg(
                out,
                args,
                arg,
                spec,
                kind,
                Some(IpFmt {
                    leading,
                    sockaddr: false,
                    port: false,
                    endian,
                    ipv6: false,
                    compressed: false,
                    flow: false,
                    scope: false,
                }),
            )
        }
        b'S' => {
            *i += 1;
            let mut port = false;
            let mut endian = 0u8;
            let mut compressed = false;
            let mut flow = false;
            let mut scope = false;
            while *i < fmt.len() && fmt[*i].is_ascii_alphabetic() {
                match fmt[*i] {
                    b'p' => port = true,
                    b'c' => compressed = true,
                    b'f' => flow = true,
                    b's' => scope = true,
                    b'h' | b'l' | b'n' | b'b' => endian = fmt[*i],
                    _ => {}
                }
                *i += 1;
            }
            write_ip_arg(
                out,
                args,
                arg,
                spec,
                kind,
                Some(IpFmt {
                    leading,
                    sockaddr: true,
                    port,
                    endian,
                    ipv6: false,
                    compressed: compressed && kind == b'I',
                    flow,
                    scope,
                }),
            )
        }
        b'6' => {
            *i += 1;
            let compressed = kind == b'I' && *i < fmt.len() && fmt[*i] == b'c';
            if compressed {
                *i += 1;
            }
            write_ip_arg(
                out,
                args,
                arg,
                spec,
                kind,
                Some(IpFmt {
                    leading,
                    sockaddr: false,
                    port: false,
                    endian: 0,
                    ipv6: true,
                    compressed,
                    flow: false,
                    scope: false,
                }),
            )
        }
        _ => write_ip_arg(out, args, arg, spec, kind, None),
    }
}

fn take_ip_endian(fmt: &[u8], i: &mut usize) -> u8 {
    if *i < fmt.len() && matches!(fmt[*i], b'h' | b'l' | b'n' | b'b') {
        let endian = fmt[*i];
        *i += 1;
        endian
    } else {
        0
    }
}

fn write_ip_arg(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    kind: u8,
    fmt: Option<IpFmt>,
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) | Some(PrintfArg::Int(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Str(bytes)) => {
            *arg += 1;
            let Some(fmt) = fmt else {
                let msg = if kind == b'i' { b"(%pi?)" } else { b"(%pI?)" };
                write_str(out, msg, spec);
                return Ok(());
            };
            let mut text = [0u8; 80];
            let len = format_ip(bytes, fmt, &mut text)?;
            write_str(out, &text[..len], spec);
            Ok(())
        }
        _ => Err(b'i'),
    }
}

fn format_ip(bytes: &[u8], fmt: IpFmt, out: &mut [u8]) -> Result<usize, u8> {
    if fmt.sockaddr {
        if bytes.len() < 2 {
            return Err(b'S');
        }
        let family = u16::from_le_bytes([bytes[0], bytes[1]]);
        if family == AF_INET6 {
            return format_ip6_sa(bytes, fmt, out);
        }
        if family != AF_INET {
            out[..8].copy_from_slice(b"(einval)");
            return Ok(8);
        }
        if bytes.len() < 8 {
            return Err(b'S');
        }
        let mut len = format_ip4(&bytes[4..8], fmt.leading, fmt.endian, out);
        if fmt.port {
            out[len] = b':';
            len += 1;
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            len += write_u16_dec(&mut out[len..], port);
        }
        Ok(len)
    } else if fmt.ipv6 {
        if bytes.len() < 16 {
            return Err(b'6');
        }
        if fmt.compressed {
            Ok(format_ip6_compressed(&bytes[..16], out))
        } else {
            Ok(format_ip6(&bytes[..16], !fmt.leading, out))
        }
    } else if bytes.len() >= 4 {
        Ok(format_ip4(&bytes[..4], fmt.leading, fmt.endian, out))
    } else {
        Err(b'4')
    }
}

fn format_ip6_sa(bytes: &[u8], fmt: IpFmt, out: &mut [u8]) -> Result<usize, u8> {
    if bytes.len() < 24 {
        return Err(b'S');
    }
    let wrap = fmt.port || fmt.flow || fmt.scope;
    let mut len = 0usize;
    if wrap {
        out[len] = b'[';
        len += 1;
    }
    if fmt.compressed {
        len += format_ip6_compressed(&bytes[8..24], &mut out[len..]);
    } else {
        len += format_ip6(&bytes[8..24], !fmt.leading, &mut out[len..]);
    }
    if wrap {
        out[len] = b']';
        len += 1;
    }
    if fmt.port {
        out[len] = b':';
        len += 1;
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        len += write_u16_dec(&mut out[len..], port);
    }
    if fmt.flow {
        if bytes.len() < 8 {
            return Err(b'S');
        }
        out[len] = b'/';
        len += 1;
        let flow = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) & 0x0fff_ffff;
        len += write_u32_dec(&mut out[len..], flow);
    }
    if fmt.scope {
        if bytes.len() < 28 {
            return Err(b'S');
        }
        out[len] = b'%';
        len += 1;
        let scope = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        len += write_u32_dec(&mut out[len..], scope);
    }
    Ok(len)
}

fn format_ip6(addr: &[u8], colon: bool, out: &mut [u8]) -> usize {
    let mut at = 0usize;
    for i in 0..8 {
        out[at] = hex_nibble(addr[i * 2] >> 4);
        out[at + 1] = hex_nibble(addr[i * 2] & 0xf);
        out[at + 2] = hex_nibble(addr[i * 2 + 1] >> 4);
        out[at + 3] = hex_nibble(addr[i * 2 + 1] & 0xf);
        at += 4;
        if colon && i != 7 {
            out[at] = b':';
            at += 1;
        }
    }
    at
}

fn format_ip6_compressed(addr: &[u8], out: &mut [u8]) -> usize {
    let use_ipv4 = ipv6_v4mapped(addr) || ipv6_isatap(addr);
    let range = if use_ipv4 { 6 } else { 8 };
    let mut zero_len = [0u8; 8];
    for (i, slot) in zero_len.iter_mut().enumerate().take(range) {
        for j in i..range {
            if ip6_word(addr, j) != 0 {
                break;
            }
            *slot += 1;
        }
    }
    let mut longest = 1u8;
    let mut colonpos = None;
    for (i, len) in zero_len.iter().copied().enumerate().take(range) {
        if len > longest {
            longest = len;
            colonpos = Some(i);
        }
    }
    let mut at = 0usize;
    let mut need_colon = false;
    let mut i = 0usize;
    while i < range {
        if colonpos == Some(i) {
            if need_colon || i == 0 {
                out[at] = b':';
                at += 1;
            }
            out[at] = b':';
            at += 1;
            need_colon = false;
            i += longest as usize;
            continue;
        }
        if need_colon {
            out[at] = b':';
            at += 1;
        }
        at += write_hex_u16(&mut out[at..], ip6_word(addr, i));
        need_colon = true;
        i += 1;
    }
    if use_ipv4 {
        if need_colon {
            out[at] = b':';
            at += 1;
        }
        at += format_ip4(&addr[12..16], false, 0, &mut out[at..]);
    }
    at
}

fn ip6_word(addr: &[u8], index: usize) -> u16 {
    u16::from_be_bytes([addr[index * 2], addr[index * 2 + 1]])
}

fn ipv6_v4mapped(addr: &[u8]) -> bool {
    addr[..10].iter().all(|&byte| byte == 0) && addr[10] == 0xff && addr[11] == 0xff
}

fn ipv6_isatap(addr: &[u8]) -> bool {
    (addr[8] | 0x02) == 0x02 && addr[9] == 0 && addr[10] == 0x5e && addr[11] == 0xfe
}

fn write_hex_u16(out: &mut [u8], word: u16) -> usize {
    let hi = (word >> 8) as u8;
    let lo = (word & 0xff) as u8;
    let mut at = 0usize;
    if hi != 0 {
        if hi > 0x0f {
            out[at] = hex_nibble(hi >> 4);
            at += 1;
        }
        out[at] = hex_nibble(hi & 0xf);
        at += 1;
        out[at] = hex_nibble(lo >> 4);
        at += 1;
        out[at] = hex_nibble(lo & 0xf);
        at += 1;
    } else if lo > 0x0f {
        out[at] = hex_nibble(lo >> 4);
        at += 1;
        out[at] = hex_nibble(lo & 0xf);
        at += 1;
    } else {
        out[at] = hex_nibble(lo);
        at += 1;
    }
    at
}

fn format_ip4(addr: &[u8], leading: bool, endian: u8, out: &mut [u8]) -> usize {
    let (mut index, step) = if endian == b'h' || endian == b'l' {
        (3isize, -1isize)
    } else {
        (0, 1)
    };
    let mut at = 0usize;
    for quad in 0..4 {
        at += write_octet(&mut out[at..], addr[index as usize], leading);
        if quad != 3 {
            out[at] = b'.';
            at += 1;
        }
        index += step;
    }
    at
}

fn write_octet(out: &mut [u8], value: u8, leading: bool) -> usize {
    if leading || value >= 100 {
        out[0] = b'0' + value / 100;
        out[1] = b'0' + (value / 10) % 10;
        out[2] = b'0' + value % 10;
        3
    } else if value >= 10 {
        out[0] = b'0' + value / 10;
        out[1] = b'0' + value % 10;
        2
    } else {
        out[0] = b'0' + value;
        1
    }
}

fn write_u32_dec(out: &mut [u8], mut value: u32) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    while value > 0 {
        tmp[n] = b'0' + (value % 10) as u8;
        value /= 10;
        n += 1;
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    n
}

fn write_u16_dec(out: &mut [u8], mut value: u16) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 5];
    let mut n = 0usize;
    while value > 0 {
        tmp[n] = b'0' + (value % 10) as u8;
        value /= 10;
        n += 1;
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    n
}

fn write_bitmap(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    list: bool,
) -> Result<(), u8> {
    let nbits = spec.width.max(0) as usize;
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) | Some(PrintfArg::Int(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Str(bytes)) => {
            let words = nbits.div_ceil(64);
            if bytes.len() < words.saturating_mul(8) {
                return Err(b'b');
            }
            *arg += 1;
            if list {
                write_bitmap_list(out, bytes, nbits);
            } else {
                write_bitmap_hex(out, bytes, nbits);
            }
            Ok(())
        }
        _ => Err(b'b'),
    }
}

fn bitmap_word(bytes: &[u8], index: usize) -> u64 {
    let at = index * 8;
    u64::from_le_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ])
}

fn write_bitmap_hex(out: &mut Writer<'_>, bytes: &[u8], nbits: usize) {
    if nbits == 0 {
        return;
    }
    let mut chunksz = nbits & 31;
    if chunksz == 0 {
        chunksz = 32;
    }
    let mut i = nbits.div_ceil(32) * 32 - 32;
    let mut first = true;
    loop {
        let mask = if chunksz == 32 {
            u32::MAX
        } else {
            (1u32 << chunksz) - 1
        };
        let word = i / 64;
        let bit = i % 64;
        let val = ((bitmap_word(bytes, word) >> bit) as u32) & mask;
        if !first {
            out.push(b',');
        }
        first = false;
        let width = chunksz.div_ceil(4);
        write_hex_pad(out, val, width);
        if i == 0 {
            break;
        }
        i -= 32;
        chunksz = 32;
    }
}

fn write_bitmap_list(out: &mut Writer<'_>, bytes: &[u8], nbits: usize) {
    let mut first = true;
    let mut bit = 0usize;
    while bit < nbits {
        if !bitmap_bit(bytes, bit) {
            bit += 1;
            continue;
        }
        let start = bit;
        bit += 1;
        while bit < nbits && bitmap_bit(bytes, bit) {
            bit += 1;
        }
        if !first {
            out.push(b',');
        }
        first = false;
        write_usize_dec(out, start);
        if bit != start + 1 {
            out.push(b'-');
            write_usize_dec(out, bit - 1);
        }
    }
}

fn bitmap_bit(bytes: &[u8], bit: usize) -> bool {
    let word = bitmap_word(bytes, bit / 64);
    (word >> (bit % 64)) & 1 != 0
}

fn write_hex_pad(out: &mut Writer<'_>, mut value: u32, width: usize) {
    let mut digits = [b'0'; 8];
    let mut n = 0usize;
    if value == 0 {
        n = 1;
    } else {
        while value > 0 {
            let nibble = (value & 0xf) as u8;
            digits[n] = if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' + (nibble - 10)
            };
            value >>= 4;
            n += 1;
        }
    }
    for _ in n..width {
        out.push(b'0');
    }
    while n > 0 {
        n -= 1;
        out.push(digits[n]);
    }
}

fn write_usize_dec(out: &mut Writer<'_>, mut value: usize) {
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    if value == 0 {
        out.push(b'0');
        return;
    }
    while value > 0 {
        digits[n] = b'0' + (value % 10) as u8;
        value /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(digits[n]);
    }
}

struct MacFmt {
    colon: bool,
    separator: u8,
    reversed: bool,
    upper: bool,
}

const UUID_INDEX: [usize; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const GUID_INDEX: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];

fn write_uuid(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    little: bool,
    upper: bool,
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) | Some(PrintfArg::Int(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Str(bytes)) if bytes.len() >= 16 => {
            *arg += 1;
            let index = if little { &GUID_INDEX } else { &UUID_INDEX };
            let mut uuid = [0u8; 36];
            let mut at = 0usize;
            for (i, slot) in index.iter().enumerate() {
                let byte = bytes[*slot];
                uuid[at] = hex_nibble_case(byte >> 4, upper);
                uuid[at + 1] = hex_nibble_case(byte & 0xf, upper);
                at += 2;
                if matches!(i, 3 | 5 | 7 | 9) {
                    uuid[at] = b'-';
                    at += 1;
                }
            }
            write_str(out, &uuid[..at], spec);
            Ok(())
        }
        _ => Err(b'U'),
    }
}

fn write_mac(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: MacFmt,
) -> Result<(), u8> {
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) | Some(PrintfArg::Int(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Str(bytes)) if bytes.len() >= 6 => {
            *arg += 1;
            let mut mac = [0u8; 17];
            let mut at = 0usize;
            for index in 0..6 {
                let byte = if fmt.reversed {
                    bytes[5 - index]
                } else {
                    bytes[index]
                };
                mac[at] = hex_nibble_case(byte >> 4, fmt.upper);
                mac[at + 1] = hex_nibble_case(byte & 0xf, fmt.upper);
                at += 2;
                if fmt.colon && index != 5 {
                    mac[at] = fmt.separator;
                    at += 1;
                }
            }
            write_str(out, &mac[..at], spec);
            Ok(())
        }
        _ => Err(b'M'),
    }
}

fn hex_nibble_case(nibble: u8, upper: bool) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else if upper {
        b'A' + (nibble - 10)
    } else {
        b'a' + (nibble - 10)
    }
}

fn write_hex_string(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    separator: Option<u8>,
) -> Result<(), u8> {
    if spec.width == 0 {
        let _ = args.get(*arg);
        *arg += 1;
        return Ok(());
    }
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) | Some(PrintfArg::Int(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Str(bytes)) => {
            *arg += 1;
            let mut len = 1usize;
            if spec.width > 0 {
                len = (spec.width as usize).min(64);
            }
            let len = len.min(bytes.len());
            for (index, byte) in bytes.iter().take(len).enumerate() {
                out.push(hex_nibble(byte >> 4));
                out.push(hex_nibble(byte & 0xf));
                if let Some(sep) = separator
                    && index + 1 != len
                {
                    out.push(sep);
                }
            }
            Ok(())
        }
        _ => Err(b'h'),
    }
}

fn escape_flags(fmt: &[u8], i: &mut usize) -> u32 {
    let mut flags = 0u32;
    while *i < fmt.len() {
        match fmt[*i] {
            b'a' => flags |= ESCAPE_ANY,
            b'c' => flags |= ESCAPE_SPECIAL,
            b'h' => flags |= ESCAPE_HEX,
            b'n' => flags |= ESCAPE_NULL,
            b'o' => flags |= ESCAPE_OCTAL,
            b'p' => flags |= ESCAPE_NP,
            b's' => flags |= ESCAPE_SPACE,
            _ => break,
        }
        *i += 1;
    }
    if flags == 0 { ESCAPE_ANY_NP } else { flags }
}

fn write_escaped(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    flags: u32,
) -> Result<(), u8> {
    if spec.width == 0 {
        let _ = args.get(*arg);
        *arg += 1;
        return Ok(());
    }
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) | Some(PrintfArg::Int(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Str(text)) => {
            *arg += 1;
            let len = if spec.width < 0 {
                1
            } else {
                spec.width as usize
            };
            let src = &text[..len.min(text.len())];
            let mut escaped = [0u8; 1024];
            let n = string_escape_mem(src, &mut escaped, flags, None);
            for byte in escaped.iter().take(n.min(escaped.len())) {
                out.push(*byte);
            }
            Ok(())
        }
        _ => Err(b'E'),
    }
}

fn hex_nibble(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + (nibble - 10)
    }
}

pub(crate) fn spec_without_width(mut spec: Spec) -> Spec {
    spec.width = -1;
    spec.precision = -1;
    spec
}

fn next_str<'a>(args: &[PrintfArg<'a>], arg: &mut usize) -> Result<&'a [u8], u8> {
    let value = match args.get(*arg) {
        Some(PrintfArg::Str(value)) => *value,
        _ => return Err(b'?'),
    };
    *arg += 1;
    Ok(value)
}

fn convert_num(value: i64, size: i32, signed: bool) -> u64 {
    match size {
        1 => {
            let narrowed = value as u8;
            if signed {
                (narrowed as i8) as i64 as u64
            } else {
                u64::from(narrowed)
            }
        }
        2 => {
            let narrowed = value as u16;
            if signed {
                (narrowed as i16) as i64 as u64
            } else {
                u64::from(narrowed)
            }
        }
        4 => {
            let narrowed = value as u32;
            if signed {
                i64::from(narrowed as i32) as u64
            } else {
                u64::from(narrowed)
            }
        }
        _ => value as u64,
    }
}

fn write_char(out: &mut Writer<'_>, ch: u8, spec: Spec) {
    if spec.flags & LEFT == 0 {
        let mut pad = spec.width;
        while pad > 1 {
            out.push(b' ');
            pad -= 1;
        }
    }
    out.push(ch);
    if spec.flags & LEFT != 0 {
        let mut pad = spec.width;
        while pad > 1 {
            out.push(b' ');
            pad -= 1;
        }
    }
}

pub(crate) fn write_str(out: &mut Writer<'_>, text: &[u8], spec: Spec) {
    let mut len = 0usize;
    while len < text.len() && text[len] != 0 {
        if spec.precision >= 0 && len >= spec.precision as usize {
            break;
        }
        len += 1;
    }
    let width = spec.width.max(0) as usize;
    if spec.flags & LEFT == 0 && width > len {
        for _ in 0..(width - len) {
            out.push(b' ');
        }
    }
    for byte in text.iter().take(len) {
        out.push(*byte);
    }
    if spec.flags & LEFT != 0 && width > len {
        for _ in 0..(width - len) {
            out.push(b' ');
        }
    }
}

fn write_number(out: &mut Writer<'_>, mut num: u64, spec: Spec) {
    let mut flags = spec.flags;
    if flags & LEFT != 0 {
        flags &= !ZEROPAD;
    }
    let mut sign = 0u8;
    let mut width = spec.width;
    if flags & SIGN != 0 {
        let signed = num as i64;
        if signed < 0 {
            sign = b'-';
            num = signed.unsigned_abs();
            width = width.saturating_sub(1);
        } else if flags & PLUS != 0 {
            sign = b'+';
            width = width.saturating_sub(1);
        } else if flags & SPACE != 0 {
            sign = b' ';
            width = width.saturating_sub(1);
        }
    }
    let need_prefix = flags & SPECIAL != 0 && spec.base != 10;
    let is_zero = num == 0;
    if need_prefix {
        if spec.base == 16 {
            width = width.saturating_sub(2);
        } else if !is_zero {
            width = width.saturating_sub(1);
        }
    }
    let mut digits = [0u8; 32];
    let mut count = 0usize;
    if num == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while num > 0 {
            let digit = (num % u64::from(spec.base)) as u8;
            digits[count] = if digit < 10 {
                b'0' + digit
            } else if flags & SMALL != 0 {
                b'a' + (digit - 10)
            } else {
                b'A' + (digit - 10)
            };
            count += 1;
            num /= u64::from(spec.base);
        }
    }
    let mut precision = spec.precision;
    if count as i32 > precision {
        precision = count as i32;
    }
    width = width.saturating_sub(precision);
    if flags & (ZEROPAD | LEFT) == 0 {
        while width > 0 {
            out.push(b' ');
            width -= 1;
        }
    }
    if sign != 0 {
        out.push(sign);
    }
    if need_prefix && (spec.base == 16 || !is_zero) {
        out.push(b'0');
        if spec.base == 16 {
            out.push(if flags & SMALL != 0 { b'x' } else { b'X' });
        }
    }
    if flags & LEFT == 0 {
        let pad = if flags & ZEROPAD != 0 { b'0' } else { b' ' };
        while width > 0 {
            out.push(pad);
            width -= 1;
        }
    }
    while (count as i32) < precision {
        out.push(b'0');
        precision -= 1;
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
    while width > 0 {
        out.push(b' ');
        width -= 1;
    }
}
#[cfg(test)]
#[path = "vsprintf_tests.rs"]
mod tests;
