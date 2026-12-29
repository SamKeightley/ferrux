// SPDX-License-Identifier: GPL-2.0-only
//! Linux `vbin_printf` and `bstr_printf`.

use crate::vsprintf::{PrintfArg, vsnprintf};

/// Linux `vbin_printf`. Returns the word count that would be generated.
pub fn vbin_printf(bin_buf: &mut [u32], fmt: &[u8], args: &[PrintfArg<'_>]) -> usize {
    let cap = bin_buf.len().saturating_mul(4);
    let mut bytes = [0u8; 1024];
    let limit = core::cmp::min(cap, bytes.len());
    let mut pos = 0usize;
    let mut arg = 0usize;
    let mut i = 0usize;
    while i < fmt.len() && fmt[i] != 0 {
        if fmt[i] != b'%' {
            i += 1;
            continue;
        }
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
        if i < fmt.len() && fmt[i] == b'*' {
            save_i32(&mut bytes, limit, &mut pos, next_int(args, &mut arg) as i32);
            i += 1;
        } else {
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                i += 1;
            }
        }
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                save_i32(&mut bytes, limit, &mut pos, next_int(args, &mut arg) as i32);
                i += 1;
            } else {
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        let mut size = 4i32;
        if i < fmt.len() {
            match fmt[i] {
                b'h' => {
                    size = 2;
                    i += 1;
                    if i < fmt.len() && fmt[i] == b'h' {
                        size = 1;
                        i += 1;
                    }
                }
                b'H' => {
                    size = 1;
                    i += 1;
                }
                b'l' => {
                    size = 8;
                    i += 1;
                    if i < fmt.len() && fmt[i] == b'l' {
                        i += 1;
                    }
                }
                b'L' | b'z' | b't' => {
                    size = 8;
                    i += 1;
                }
                _ => {}
            }
        }
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        let conv = fmt[i];
        i += 1;
        match conv {
            b'c' => {
                save_char(&mut bytes, limit, &mut pos, next_char(args, &mut arg));
            }
            b's' => {
                save_str(&mut bytes, limit, &mut pos, next_str(args, &mut arg));
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                if size > 4 {
                    save_i64(&mut bytes, limit, &mut pos, next_int(args, &mut arg));
                } else {
                    save_i32(&mut bytes, limit, &mut pos, next_int(args, &mut arg) as i32);
                }
            }
            b'p' => {
                let start = i.saturating_sub(1);
                let deref = i < fmt.len()
                    && fmt[i].is_ascii_alphanumeric()
                    && !matches!(fmt[i], b'S' | b's' | b'x' | b'K' | b'e');
                while i < fmt.len() && fmt[i].is_ascii_alphanumeric() {
                    i += 1;
                }
                if deref {
                    let mut piece = [0u8; 8];
                    piece[0] = b'%';
                    let n = core::cmp::min(i - start, piece.len() - 2);
                    piece[1..1 + n].copy_from_slice(&fmt[start..start + n]);
                    piece[1 + n] = 0;
                    let mut text = [0u8; 160];
                    let one = args.get(arg).copied();
                    arg += 1;
                    let formatted = match one {
                        Some(value) => vsnprintf(&mut text, &piece[..=1 + n], &[value]).ok(),
                        None => None,
                    };
                    if formatted.is_some() {
                        save_str(&mut bytes, limit, &mut pos, &text);
                    } else {
                        save_str(&mut bytes, limit, &mut pos, b"");
                    }
                } else {
                    save_u64(&mut bytes, limit, &mut pos, next_ptr(args, &mut arg));
                }
            }
            b'n' => return align4(pos) / 4,
            _ => return align4(pos) / 4,
        }
    }
    let words = align4(pos) / 4;
    let copy = core::cmp::min(words, bin_buf.len());
    for (idx, word) in bin_buf.iter_mut().enumerate().take(copy) {
        let off = idx * 4;
        *word = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
    }
    words
}

/// Linux `bstr_printf`. Returns the would-be length, not counting the NUL.
pub fn bstr_printf(buf: &mut [u8], fmt: &[u8], bin_buf: &[u32]) -> Result<usize, u8> {
    let mut bytes = [0u8; 1024];
    let n = core::cmp::min(bin_buf.len().saturating_mul(4), bytes.len());
    for (idx, word) in bin_buf.iter().enumerate() {
        let off = idx * 4;
        if off + 4 <= n {
            bytes[off..off + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    let mut rebuilt_fmt = [0u8; 256];
    let mut rebuilt_args: [PrintfArg<'_>; 32] = [PrintfArg::Int(0); 32];
    let mut fmt_len = 0usize;
    let mut arg_len = 0usize;
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < fmt.len() && fmt[i] != 0 {
        if fmt[i] != b'%' {
            push_fmt(&mut rebuilt_fmt, &mut fmt_len, fmt[i])?;
            i += 1;
            continue;
        }
        let spec_start = i;
        i += 1;
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        if fmt[i] == b'%' {
            push_fmt(&mut rebuilt_fmt, &mut fmt_len, b'%')?;
            push_fmt(&mut rebuilt_fmt, &mut fmt_len, b'%')?;
            i += 1;
            continue;
        }
        while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            i += 1;
        }
        if i < fmt.len() && fmt[i] == b'*' {
            let width = load_i32(&bytes, n, &mut pos);
            push_arg(
                &mut rebuilt_args,
                &mut arg_len,
                PrintfArg::Int(i64::from(width)),
            )?;
            i += 1;
        } else {
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                i += 1;
            }
        }
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                let precision = load_i32(&bytes, n, &mut pos);
                push_arg(
                    &mut rebuilt_args,
                    &mut arg_len,
                    PrintfArg::Int(i64::from(precision)),
                )?;
                i += 1;
            } else {
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        let mut size = 4i32;
        if i < fmt.len() {
            match fmt[i] {
                b'h' => {
                    size = 2;
                    i += 1;
                    if i < fmt.len() && fmt[i] == b'h' {
                        size = 1;
                        i += 1;
                    }
                }
                b'H' => {
                    size = 1;
                    i += 1;
                }
                b'l' => {
                    size = 8;
                    i += 1;
                    if i < fmt.len() && fmt[i] == b'l' {
                        i += 1;
                    }
                }
                b'L' | b'z' | b't' => {
                    size = 8;
                    i += 1;
                }
                _ => {}
            }
        }
        if i >= fmt.len() || fmt[i] == 0 {
            break;
        }
        let conv = fmt[i];
        i += 1;
        match conv {
            b'c' => {
                let ch = load_char(&bytes, n, &mut pos);
                copy_spec(&mut rebuilt_fmt, &mut fmt_len, fmt, spec_start, i)?;
                push_arg(&mut rebuilt_args, &mut arg_len, PrintfArg::Char(ch))?;
            }
            b's' => {
                let text = load_str(&bytes, n, &mut pos);
                copy_spec(&mut rebuilt_fmt, &mut fmt_len, fmt, spec_start, i)?;
                push_arg(&mut rebuilt_args, &mut arg_len, PrintfArg::Str(text))?;
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                let value = if size > 4 {
                    load_i64(&bytes, n, &mut pos)
                } else {
                    i64::from(load_i32(&bytes, n, &mut pos))
                };
                copy_spec(&mut rebuilt_fmt, &mut fmt_len, fmt, spec_start, i)?;
                push_arg(&mut rebuilt_args, &mut arg_len, PrintfArg::Int(value))?;
            }
            b'p' => {
                let deref = i < fmt.len()
                    && fmt[i].is_ascii_alphanumeric()
                    && !matches!(fmt[i], b'S' | b's' | b'x' | b'K' | b'e');
                while i < fmt.len() && fmt[i].is_ascii_alphanumeric() {
                    i += 1;
                }
                if deref {
                    let text = load_str(&bytes, n, &mut pos);
                    push_fmt(&mut rebuilt_fmt, &mut fmt_len, b'%')?;
                    push_fmt(&mut rebuilt_fmt, &mut fmt_len, b's')?;
                    push_arg(&mut rebuilt_args, &mut arg_len, PrintfArg::Str(text))?;
                } else {
                    let ptr = load_u64(&bytes, n, &mut pos);
                    copy_spec(&mut rebuilt_fmt, &mut fmt_len, fmt, spec_start, i)?;
                    push_arg(&mut rebuilt_args, &mut arg_len, PrintfArg::Ptr(ptr))?;
                }
            }
            other => return Err(other),
        }
    }
    push_fmt(&mut rebuilt_fmt, &mut fmt_len, 0)?;
    vsnprintf(buf, &rebuilt_fmt[..fmt_len], &rebuilt_args[..arg_len])
}

fn save_i32(bytes: &mut [u8], limit: usize, pos: &mut usize, value: i32) {
    *pos = align(*pos, 4);
    if *pos + 4 <= limit {
        bytes[*pos..*pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    *pos += 4;
}

fn save_i64(bytes: &mut [u8], limit: usize, pos: &mut usize, value: i64) {
    save_u64(bytes, limit, pos, value as u64);
}

fn save_u64(bytes: &mut [u8], limit: usize, pos: &mut usize, value: u64) {
    *pos = align(*pos, 4);
    if *pos + 8 <= limit {
        bytes[*pos..*pos + 8].copy_from_slice(&value.to_le_bytes());
    }
    *pos += 8;
}

fn save_char(bytes: &mut [u8], limit: usize, pos: &mut usize, value: u8) {
    if *pos < limit {
        bytes[*pos] = value;
    }
    *pos += 1;
}

fn save_str(bytes: &mut [u8], limit: usize, pos: &mut usize, text: &[u8]) {
    let mut len = 0usize;
    while len < text.len() && text[len] != 0 {
        len += 1;
    }
    if *pos + len < limit {
        bytes[*pos..*pos + len].copy_from_slice(&text[..len]);
        if *pos + len < bytes.len() {
            bytes[*pos + len] = 0;
        }
    }
    *pos += len + 1;
}

fn load_i32(bytes: &[u8], limit: usize, pos: &mut usize) -> i32 {
    *pos = align(*pos, 4);
    let value = if *pos + 4 <= limit {
        i32::from_le_bytes(bytes[*pos..*pos + 4].try_into().unwrap_or([0; 4]))
    } else {
        0
    };
    *pos += 4;
    value
}

fn load_i64(bytes: &[u8], limit: usize, pos: &mut usize) -> i64 {
    load_u64(bytes, limit, pos) as i64
}

fn load_u64(bytes: &[u8], limit: usize, pos: &mut usize) -> u64 {
    *pos = align(*pos, 4);
    let value = if *pos + 8 <= limit {
        u64::from_le_bytes(bytes[*pos..*pos + 8].try_into().unwrap_or([0; 8]))
    } else {
        0
    };
    *pos += 8;
    value
}

fn load_char(bytes: &[u8], limit: usize, pos: &mut usize) -> u8 {
    let value = if *pos < limit { bytes[*pos] } else { 0 };
    *pos += 1;
    value
}

fn load_str<'a>(bytes: &'a [u8], limit: usize, pos: &mut usize) -> &'a [u8] {
    let start = *pos;
    while *pos < limit && bytes[*pos] != 0 {
        *pos += 1;
    }
    let text = &bytes[start..*pos];
    if *pos < limit {
        *pos += 1;
    }
    text
}

fn copy_spec(
    out: &mut [u8],
    len: &mut usize,
    fmt: &[u8],
    start: usize,
    end: usize,
) -> Result<(), u8> {
    for byte in &fmt[start..end] {
        push_fmt(out, len, *byte)?;
    }
    Ok(())
}

fn push_fmt(out: &mut [u8], len: &mut usize, byte: u8) -> Result<(), u8> {
    if *len >= out.len() {
        return Err(b'?');
    }
    out[*len] = byte;
    *len += 1;
    Ok(())
}

fn push_arg<'a>(
    args: &mut [PrintfArg<'a>],
    len: &mut usize,
    value: PrintfArg<'a>,
) -> Result<(), u8> {
    if *len >= args.len() {
        return Err(b'?');
    }
    args[*len] = value;
    *len += 1;
    Ok(())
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
    (pos + n - 1) & !(n - 1)
}

fn align4(pos: usize) -> usize {
    align(pos, 4)
}

#[cfg(test)]
#[path = "bprintf_tests.rs"]
mod tests;
