// SPDX-License-Identifier: GPL-2.0-only
//! `%pt` time and date conversions for kernel `vsnprintf`.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};
use crate::timeconv::{Tm, time64_to_tm};

struct TimeFmt {
    have_d: bool,
    have_t: bool,
    raw: bool,
    iso: bool,
    plain: bool,
}

pub(super) fn write_time(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    let kind = fmt.get(*i).copied().unwrap_or(0);
    if matches!(kind, b'R'..=b'T') {
        *i += 1;
    }
    let mut parsed = TimeFmt {
        have_d: true,
        have_t: true,
        raw: false,
        iso: true,
        plain: false,
    };
    if matches!(kind, b'R'..=b'T') {
        if *i < fmt.len() && fmt[*i] == b'd' {
            parsed.have_t = false;
            *i += 1;
        } else if *i < fmt.len() && fmt[*i] == b't' {
            parsed.have_d = false;
            *i += 1;
        }
        loop {
            if *i >= fmt.len() {
                break;
            }
            match fmt[*i] {
                b'r' => parsed.raw = true,
                b's' => parsed.iso = false,
                b'p' if kind == b'S' => parsed.plain = true,
                _ => break,
            }
            *i += 1;
        }
    }
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
    match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) | Some(PrintfArg::Int(0)) if kind != b'T' => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            Ok(())
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            Ok(())
        }
        _ => match kind {
            b'R' => write_rtc(out, args, arg, parsed),
            b'T' => write_time64(out, args, arg, parsed),
            b'S' => write_timespec(out, args, arg, parsed),
            _ => {
                *arg += 1;
                write_str(out, b"(%pt?)", spec);
                Ok(())
            }
        },
    }
}

fn write_rtc(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    fmt: TimeFmt,
) -> Result<(), u8> {
    let Some(PrintfArg::Str(bytes)) = args.get(*arg) else {
        return Err(b'R');
    };
    if bytes.len() < 24 {
        return Err(b'R');
    }
    *arg += 1;
    let tm = Tm {
        tm_sec: read_i32(bytes, 0),
        tm_min: read_i32(bytes, 4),
        tm_hour: read_i32(bytes, 8),
        tm_mday: read_i32(bytes, 12),
        tm_mon: read_i32(bytes, 16),
        tm_year: i64::from(read_i32(bytes, 20)),
        tm_wday: 0,
        tm_yday: 0,
    };
    write_rtc_str(out, tm, fmt);
    Ok(())
}

fn write_time64(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    fmt: TimeFmt,
) -> Result<(), u8> {
    let secs = match args.get(*arg) {
        Some(PrintfArg::Int(value)) => *value,
        _ => return Err(b'T'),
    };
    *arg += 1;
    write_rtc_str(out, time64_to_tm(secs, 0), fmt);
    Ok(())
}

fn write_timespec(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    fmt: TimeFmt,
) -> Result<(), u8> {
    let Some(PrintfArg::Str(bytes)) = args.get(*arg) else {
        return Err(b'S');
    };
    if bytes.len() < 16 {
        return Err(b'S');
    }
    *arg += 1;
    let secs = i64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
    let nsec = i64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
    if fmt.plain {
        write_i64_dec(out, secs);
    } else {
        write_rtc_str(out, time64_to_tm(secs, 0), fmt);
    }
    out.push(b'.');
    write_u32_pad(out, nsec as u32, 9);
    Ok(())
}

fn write_rtc_str(out: &mut Writer<'_>, tm: Tm, fmt: TimeFmt) {
    if fmt.have_d {
        let year = tm.tm_year.wrapping_add(if fmt.raw { 0 } else { 1900 });
        let mon = tm.tm_mon.wrapping_add(if fmt.raw { 0 } else { 1 });
        write_u32_pad(out, year as u32, 4);
        out.push(b'-');
        write_u32_pad(out, mon as u32, 2);
        out.push(b'-');
        write_u32_pad(out, tm.tm_mday as u32, 2);
    }
    if fmt.have_d && fmt.have_t {
        out.push(if fmt.iso { b'T' } else { b' ' });
    }
    if fmt.have_t {
        write_u32_pad(out, tm.tm_hour as u32, 2);
        out.push(b':');
        write_u32_pad(out, tm.tm_min as u32, 2);
        out.push(b':');
        write_u32_pad(out, tm.tm_sec as u32, 2);
    }
}

fn read_i32(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn write_u32_pad(out: &mut Writer<'_>, mut value: u32, width: usize) {
    let mut digits = [b'0'; 10];
    let mut n = 0usize;
    if value == 0 {
        digits[0] = b'0';
        n = 1;
    } else {
        while value > 0 {
            digits[n] = b'0' + (value % 10) as u8;
            value /= 10;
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

fn write_i64_dec(out: &mut Writer<'_>, value: i64) {
    if value < 0 {
        out.push(b'-');
        write_u64_dec(out, value.unsigned_abs());
    } else {
        write_u64_dec(out, value as u64);
    }
}

fn write_u64_dec(out: &mut Writer<'_>, mut value: u64) {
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
