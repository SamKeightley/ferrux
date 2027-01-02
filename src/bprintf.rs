// SPDX-License-Identifier: GPL-2.0-only
//! Linux `vbin_printf` and `bstr_printf`.

use crate::vsprintf::{PrintfArg, vsnprintf};

const FIELD_WIDTH_MAX: i32 = (1 << 23) - 1;
const PRECISION_MAX: i32 = (1 << 15) - 1;

/// Linux `vbin_printf`. Returns the word count that would be generated.
pub fn vbin_printf(bin_buf: &mut [u32], fmt: &[u8], args: &[PrintfArg<'_>]) -> usize {
    bin_buf.fill(0);
    let limit = bin_buf.len().saturating_mul(4);
    let mut pos = 0usize;
    let mut arg = 0usize;
    let mut i = 0usize;
    while i < fmt.len() && fmt[i] != 0 {
        if fmt[i] != b'%' {
            i += 1;
            continue;
        }
        let spec_start = i;
        i += 1;
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        if fmt[i] == b'%' {
            i += 1;
            continue;
        }
        while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            i += 1;
        }
        let mut star_width = None;
        if i < fmt.len() && fmt[i] == b'*' {
            let width = next_int(args, &mut arg) as i32;
            save_i32(bin_buf, limit, &mut pos, width);
            star_width = Some(width);
            i += 1;
        } else {
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                i += 1;
            }
        }
        let mut star_prec = None;
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                let prec = next_int(args, &mut arg) as i32;
                save_i32(bin_buf, limit, &mut pos, prec);
                star_prec = Some(prec);
                i += 1;
            } else {
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        let size = take_length(fmt, &mut i);
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        let conv = fmt[i];
        i += 1;
        match conv {
            b'c' => {
                save_char(bin_buf, limit, &mut pos, next_char(args, &mut arg));
            }
            b's' => {
                save_str(bin_buf, limit, &mut pos, next_str(args, &mut arg));
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                if size > 4 {
                    save_i64(bin_buf, limit, &mut pos, next_int(args, &mut arg));
                } else {
                    save_i32(bin_buf, limit, &mut pos, next_int(args, &mut arg) as i32);
                }
            }
            b'p' => {
                let deref = is_deref_ptr(fmt, i);
                while i < fmt.len() && fmt[i].is_ascii_alphanumeric() {
                    i += 1;
                }
                if deref {
                    let mut piece = [0u8; 32];
                    let n = core::cmp::min(i - spec_start, piece.len() - 1);
                    piece[..n].copy_from_slice(&fmt[spec_start..spec_start + n]);
                    piece[n] = 0;

                    let mut sub_args = [PrintfArg::Int(0); 3];
                    let mut sub_len = 0usize;
                    if let Some(width) = star_width {
                        sub_args[sub_len] = PrintfArg::Int(i64::from(width));
                        sub_len += 1;
                    }
                    if let Some(prec) = star_prec {
                        sub_args[sub_len] = PrintfArg::Int(i64::from(prec));
                        sub_len += 1;
                    }
                    let one = args.get(arg).copied();
                    arg += 1;
                    let mut text = [0u8; 512];
                    let formatted = match one {
                        Some(value) => {
                            sub_args[sub_len] = value;
                            sub_len += 1;
                            vsnprintf(&mut text, &piece[..=n], &sub_args[..sub_len]).ok()
                        }
                        None => None,
                    };
                    if formatted.is_some() {
                        save_str(bin_buf, limit, &mut pos, &text);
                    } else {
                        save_str(bin_buf, limit, &mut pos, b"");
                    }
                } else {
                    save_u64(bin_buf, limit, &mut pos, next_ptr(args, &mut arg));
                }
            }
            b'n' => return align4(pos) / 4,
            _ => return align4(pos) / 4,
        }
    }
    align4(pos) / 4
}

/// Linux `bstr_printf`. Returns the would-be length, not counting the NUL.
pub fn bstr_printf(buf: &mut [u8], fmt: &[u8], bin_buf: &[u32]) -> Result<usize, u8> {
    let limit = bin_buf.len().saturating_mul(4);
    let mut out = OutWriter { buf, written: 0 };
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < fmt.len() && fmt[i] != 0 {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        let spec_start = i;
        i += 1;
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        if fmt[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }
        let mut left = false;
        while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            if fmt[i] == b'-' {
                left = true;
            }
            i += 1;
        }
        let mut star_width = None;
        let mut width = -1i32;
        if i < fmt.len() && fmt[i] == b'*' {
            let w = load_i32(bin_buf, limit, &mut pos);
            star_width = Some(w);
            let clamped = w.clamp(-FIELD_WIDTH_MAX, FIELD_WIDTH_MAX);
            if clamped < 0 {
                width = -clamped;
                left = true;
            } else {
                width = clamped;
            }
            i += 1;
        } else if i < fmt.len() && fmt[i].is_ascii_digit() {
            width = 0;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                width = width
                    .saturating_mul(10)
                    .saturating_add(i32::from(fmt[i] - b'0'))
                    .min(FIELD_WIDTH_MAX);
                i += 1;
            }
        }
        let mut star_prec = None;
        let mut precision = -1i32;
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                let p = load_i32(bin_buf, limit, &mut pos);
                star_prec = Some(p);
                precision = p.clamp(0, PRECISION_MAX);
                i += 1;
            } else if i < fmt.len() && fmt[i].is_ascii_digit() {
                precision = 0;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    precision = precision
                        .saturating_mul(10)
                        .saturating_add(i32::from(fmt[i] - b'0'))
                        .min(PRECISION_MAX);
                    i += 1;
                }
            }
        }
        let size = take_length(fmt, &mut i);
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        let conv = fmt[i];
        i += 1;
        match conv {
            b'c' => {
                let ch = load_char(bin_buf, limit, &mut pos);
                format_single(
                    &mut out,
                    &fmt[spec_start..i],
                    star_width,
                    star_prec,
                    PrintfArg::Char(ch),
                )?;
            }
            b's' => {
                write_bin_str(&mut out, bin_buf, limit, &mut pos, left, width, precision);
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                let value = if size > 4 {
                    load_i64(bin_buf, limit, &mut pos)
                } else {
                    i64::from(load_i32(bin_buf, limit, &mut pos))
                };
                format_single(
                    &mut out,
                    &fmt[spec_start..i],
                    star_width,
                    star_prec,
                    PrintfArg::Int(value),
                )?;
            }
            b'p' => {
                let deref = is_deref_ptr(fmt, i);
                while i < fmt.len() && fmt[i].is_ascii_alphanumeric() {
                    i += 1;
                }
                if deref {
                    write_bin_str_raw(&mut out, bin_buf, limit, &mut pos);
                } else {
                    let ptr = load_u64(bin_buf, limit, &mut pos);
                    format_single(
                        &mut out,
                        &fmt[spec_start..i],
                        star_width,
                        star_prec,
                        PrintfArg::Ptr(ptr),
                    )?;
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

struct OutWriter<'a> {
    buf: &'a mut [u8],
    written: usize,
}

impl OutWriter<'_> {
    fn push(&mut self, byte: u8) {
        if !self.buf.is_empty() && self.written.saturating_add(1) < self.buf.len() {
            self.buf[self.written] = byte;
        }
        self.written = self.written.saturating_add(1);
    }

    fn write_vsnprintf(&mut self, fmt: &[u8], args: &[PrintfArg<'_>]) -> Result<(), u8> {
        let n = if self.buf.is_empty() || self.written.saturating_add(1) >= self.buf.len() {
            vsnprintf(&mut [], fmt, args)?
        } else {
            vsnprintf(&mut self.buf[self.written..], fmt, args)?
        };
        self.written = self.written.saturating_add(n);
        Ok(())
    }

    fn finish(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let end = self.written.min(self.buf.len() - 1);
        self.buf[end] = 0;
    }
}

fn format_single(
    out: &mut OutWriter<'_>,
    spec: &[u8],
    star_width: Option<i32>,
    star_prec: Option<i32>,
    value: PrintfArg<'_>,
) -> Result<(), u8> {
    let mut piece = [0u8; 32];
    if spec.len() >= piece.len() {
        return Err(b'?');
    }
    piece[..spec.len()].copy_from_slice(spec);
    piece[spec.len()] = 0;

    let mut sub_args = [PrintfArg::Int(0); 3];
    let mut sub_len = 0usize;
    if let Some(width) = star_width {
        sub_args[sub_len] = PrintfArg::Int(i64::from(width));
        sub_len += 1;
    }
    if let Some(prec) = star_prec {
        sub_args[sub_len] = PrintfArg::Int(i64::from(prec));
        sub_len += 1;
    }
    sub_args[sub_len] = value;
    sub_len += 1;
    out.write_vsnprintf(&piece[..=spec.len()], &sub_args[..sub_len])
}

fn is_deref_ptr(fmt: &[u8], i: usize) -> bool {
    i < fmt.len()
        && fmt[i].is_ascii_alphanumeric()
        && !matches!(fmt[i], b'S' | b's' | b'x' | b'K' | b'e')
}

fn take_length(fmt: &[u8], i: &mut usize) -> i32 {
    let mut size = 4i32;
    if *i < fmt.len() {
        match fmt[*i] {
            b'h' => {
                size = 2;
                *i += 1;
                if *i < fmt.len() && fmt[*i] == b'h' {
                    size = 1;
                    *i += 1;
                }
            }
            b'H' => {
                size = 1;
                *i += 1;
            }
            b'l' => {
                size = 8;
                *i += 1;
                if *i < fmt.len() && fmt[*i] == b'l' {
                    *i += 1;
                }
            }
            b'L' | b'z' | b't' => {
                size = 8;
                *i += 1;
            }
            _ => {}
        }
    }
    size
}

fn write_byte(bin_buf: &mut [u32], limit: usize, off: usize, byte: u8) {
    if off < limit {
        let word = &mut bin_buf[off / 4];
        let shift = (off % 4) * 8;
        *word = (*word & !(0xffu32 << shift)) | (u32::from(byte) << shift);
    }
}

fn read_byte(bin_buf: &[u32], limit: usize, off: usize) -> u8 {
    if off < limit {
        ((bin_buf[off / 4] >> ((off % 4) * 8)) & 0xff) as u8
    } else {
        0
    }
}

fn save_i32(bin_buf: &mut [u32], limit: usize, pos: &mut usize, value: i32) {
    *pos = align(*pos, 4);
    if pos.checked_add(4).is_some_and(|end| end <= limit) {
        let raw = value.to_le_bytes();
        for (k, &b) in raw.iter().enumerate() {
            write_byte(bin_buf, limit, *pos + k, b);
        }
    }
    *pos = pos.saturating_add(4);
}

fn save_i64(bin_buf: &mut [u32], limit: usize, pos: &mut usize, value: i64) {
    save_u64(bin_buf, limit, pos, value as u64);
}

fn save_u64(bin_buf: &mut [u32], limit: usize, pos: &mut usize, value: u64) {
    *pos = align(*pos, 4);
    if pos.checked_add(8).is_some_and(|end| end <= limit) {
        let raw = value.to_le_bytes();
        for (k, &b) in raw.iter().enumerate() {
            write_byte(bin_buf, limit, *pos + k, b);
        }
    }
    *pos = pos.saturating_add(8);
}

fn save_char(bin_buf: &mut [u32], limit: usize, pos: &mut usize, value: u8) {
    write_byte(bin_buf, limit, *pos, value);
    *pos = pos.saturating_add(1);
}

fn save_str(bin_buf: &mut [u32], limit: usize, pos: &mut usize, text: &[u8]) {
    let mut len = 0usize;
    while len < text.len() && text[len] != 0 {
        len += 1;
    }
    if pos.checked_add(len).is_some_and(|end| end < limit) {
        for (k, &b) in text[..len].iter().enumerate() {
            write_byte(bin_buf, limit, *pos + k, b);
        }
        write_byte(bin_buf, limit, *pos + len, 0);
    } else if limit > 0 && *pos < limit {
        write_byte(bin_buf, limit, limit - 1, 0);
    }
    *pos = pos.saturating_add(len).saturating_add(1);
}

fn load_i32(bin_buf: &[u32], limit: usize, pos: &mut usize) -> i32 {
    *pos = align(*pos, 4);
    let value = if pos.checked_add(4).is_some_and(|end| end <= limit) {
        let raw = [
            read_byte(bin_buf, limit, *pos),
            read_byte(bin_buf, limit, *pos + 1),
            read_byte(bin_buf, limit, *pos + 2),
            read_byte(bin_buf, limit, *pos + 3),
        ];
        i32::from_le_bytes(raw)
    } else {
        0
    };
    *pos = pos.saturating_add(4);
    value
}

fn load_i64(bin_buf: &[u32], limit: usize, pos: &mut usize) -> i64 {
    load_u64(bin_buf, limit, pos) as i64
}

fn load_u64(bin_buf: &[u32], limit: usize, pos: &mut usize) -> u64 {
    *pos = align(*pos, 4);
    let value = if pos.checked_add(8).is_some_and(|end| end <= limit) {
        let raw = [
            read_byte(bin_buf, limit, *pos),
            read_byte(bin_buf, limit, *pos + 1),
            read_byte(bin_buf, limit, *pos + 2),
            read_byte(bin_buf, limit, *pos + 3),
            read_byte(bin_buf, limit, *pos + 4),
            read_byte(bin_buf, limit, *pos + 5),
            read_byte(bin_buf, limit, *pos + 6),
            read_byte(bin_buf, limit, *pos + 7),
        ];
        u64::from_le_bytes(raw)
    } else {
        0
    };
    *pos = pos.saturating_add(8);
    value
}

fn load_char(bin_buf: &[u32], limit: usize, pos: &mut usize) -> u8 {
    let value = read_byte(bin_buf, limit, *pos);
    *pos = pos.saturating_add(1);
    value
}

fn write_bin_str_raw(out: &mut OutWriter<'_>, bin_buf: &[u32], limit: usize, pos: &mut usize) {
    while *pos < limit {
        let b = read_byte(bin_buf, limit, *pos);
        if b == 0 {
            *pos += 1;
            break;
        }
        out.push(b);
        *pos += 1;
    }
}

fn write_bin_str(
    out: &mut OutWriter<'_>,
    bin_buf: &[u32],
    limit: usize,
    pos: &mut usize,
    left: bool,
    width: i32,
    precision: i32,
) {
    let start = *pos;
    while *pos < limit && read_byte(bin_buf, limit, *pos) != 0 {
        *pos += 1;
    }
    let str_len = *pos - start;
    if *pos < limit {
        *pos += 1;
    }
    let out_len = if precision >= 0 {
        str_len.min(precision as usize)
    } else {
        str_len
    };
    let pad = (width.max(0) as usize).saturating_sub(out_len);
    if !left {
        for _ in 0..pad {
            out.push(b' ');
        }
    }
    for k in 0..out_len {
        out.push(read_byte(bin_buf, limit, start + k));
    }
    if left {
        for _ in 0..pad {
            out.push(b' ');
        }
    }
}

fn next_int(args: &[PrintfArg<'_>], arg: &mut usize) -> i64 {
    let value = match args.get(*arg) {
        Some(PrintfArg::Int(v)) => *v,
        Some(PrintfArg::Char(v)) => i64::from(*v),
        Some(PrintfArg::Ptr(v)) => *v as i64,
        _ => 0,
    };
    *arg += 1;
    value
}

fn next_char(args: &[PrintfArg<'_>], arg: &mut usize) -> u8 {
    let value = match args.get(*arg) {
        Some(PrintfArg::Char(v)) => *v,
        Some(PrintfArg::Int(v)) => *v as u8,
        _ => 0,
    };
    *arg += 1;
    value
}

fn next_str<'a>(args: &[PrintfArg<'a>], arg: &mut usize) -> &'a [u8] {
    let value = match args.get(*arg) {
        Some(PrintfArg::Str(v)) => *v,
        _ => b"",
    };
    *arg += 1;
    value
}

fn next_ptr(args: &[PrintfArg<'_>], arg: &mut usize) -> u64 {
    let value = match args.get(*arg) {
        Some(PrintfArg::Ptr(v)) => *v,
        Some(PrintfArg::Int(v)) => *v as u64,
        _ => 0,
    };
    *arg += 1;
    value
}

fn align(pos: usize, n: usize) -> usize {
    pos.saturating_add(n - 1) & !(n - 1)
}

fn align4(pos: usize) -> usize {
    align(pos, 4)
}

#[cfg(test)]
#[path = "bprintf_tests.rs"]
mod tests;
