// SPDX-License-Identifier: GPL-2.0
//! Sequence buffer matching Linux `lib/seq_buf.c`.
//!
//! `SeqBuf` appends bytes into a caller buffer. Overflow sets `len` to
//! `size + 1`. `printf` and `scnprintf` cover the conversions in this crate.
//! `path` writes a caller-supplied path. `print_seq` and `do_printk` write
//! into a caller-supplied sink.

use crate::bprintf::bstr_printf;
use crate::errno::Errno;
use crate::hex::{DUMP_PREFIX_ADDRESS, DUMP_PREFIX_OFFSET, hex_dump_to_buffer};
use crate::string::{sized_strscpy, strchr, strnlen};
use crate::vsprintf::{PrintfArg, vsnprintf};

const MAX_MEMHEX_BYTES: usize = 8;
const HEX_CHARS: usize = MAX_MEMHEX_BYTES * 2 + 1;

/// Linux `struct seq_buf`.
#[derive(Debug)]
pub struct SeqBuf<'a> {
    buffer: &'a mut [u8],
    len: usize,
}

impl<'a> SeqBuf<'a> {
    /// Linux `seq_buf_init`.
    pub fn init(buffer: &'a mut [u8]) -> Self {
        let mut seq = Self { buffer, len: 0 };
        seq.clear();
        seq
    }

    /// Linux `DECLARE_SEQ_BUF`.
    pub fn declare(buffer: &'a mut [u8]) -> Self {
        buffer.fill(0);
        Self { buffer, len: 0 }
    }

    /// Linux `seq_buf_init_append`.
    pub fn init_append(buffer: &'a mut [u8]) -> Self {
        let size = buffer.len();
        let len = strnlen(buffer, size);
        let mut seq = Self { buffer, len };
        if seq.len == size {
            seq.set_overflow();
        }
        seq
    }

    /// Buffer capacity.
    #[must_use]
    pub fn size(&self) -> usize {
        self.buffer.len()
    }

    /// Linux `s->len`, including the overflow sentinel.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no bytes have been written and the buffer has not overflowed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Linux `seq_buf_clear`.
    pub fn clear(&mut self) {
        self.len = 0;
        if let Some(first) = self.buffer.first_mut() {
            *first = 0;
        }
    }

    /// Linux `seq_buf_has_overflowed`.
    #[must_use]
    pub fn has_overflowed(&self) -> bool {
        self.len > self.size()
    }

    /// Linux `seq_buf_buffer_left`.
    #[must_use]
    pub fn buffer_left(&self) -> usize {
        if self.has_overflowed() {
            0
        } else {
            self.size() - self.len
        }
    }

    /// Linux `seq_buf_used`.
    #[must_use]
    pub fn used(&self) -> usize {
        self.len.min(self.size())
    }

    /// Linux `seq_buf_str`.
    pub fn str(&mut self) -> &[u8] {
        if self.size() == 0 {
            return &[];
        }
        let end = self.terminate_at();
        &self.buffer[..end]
    }

    /// Linux `seq_buf_strlen`.
    pub fn strlen(&mut self) -> usize {
        if self.size() == 0 {
            return 0;
        }
        self.terminate_at()
    }

    /// Linux `seq_buf_terminate`.
    pub fn terminate(&mut self) {
        if self.size() == 0 {
            return;
        }
        let _ = self.terminate_at();
    }

    /// Linux `seq_buf_path` from a caller-supplied path.
    ///
    /// The path is placed at the end of the remaining buffer, then
    /// [`seq_mangle_path`] copies it forward and octal-escapes bytes in `esc`.
    /// Returns the written length, or `-1` on overflow.
    pub fn path(&mut self, path: &[u8], esc: &[u8]) -> i32 {
        let mut res = -1;
        if self.len < self.size() {
            let start = self.len;
            let room = self.size() - start;
            let path_len = strnlen(path, path.len());
            if path_len < room {
                let path_off = room - path_len - 1;
                self.buffer[start + path_off..start + path_off + path_len]
                    .copy_from_slice(&path[..path_len]);
                self.buffer[start + path_off + path_len] = 0;
                if let Some(written) =
                    seq_mangle_path(&mut self.buffer[start..start + room], path_off, esc)
                {
                    res = written as i32;
                }
            }
        }
        self.commit(res);
        res
    }

    /// Linux `seq_buf_print_seq`, copying used bytes into a caller sink.
    ///
    /// Matches `seq_write`: the copy succeeds only when `used < sink.len()`.
    /// Returns `0` on success and `-1` when the sink cannot hold the bytes.
    pub fn print_seq(&self, sink: &mut [u8]) -> i32 {
        let len = self.used();
        if len < sink.len() {
            sink[..len].copy_from_slice(&self.buffer[..len]);
            0
        } else {
            -1
        }
    }

    /// Linux `seq_buf_do_printk`, writing each line to a caller-supplied sink.
    ///
    /// The buffer is NUL-terminated first. Each complete line, including its
    /// newline, is passed to `sink` after `lvl`. A final line without a
    /// newline is passed, then a newline. Empty buffers and a zero-size
    /// buffer write nothing.
    pub fn do_printk(&mut self, lvl: &[u8], sink: &mut impl FnMut(&[u8])) {
        if self.size() == 0 || self.len == 0 {
            return;
        }
        let end = self.terminate_at();
        let mut start = 0usize;
        while start < end {
            let mut nl = None;
            let mut i = start;
            while i < end {
                if self.buffer[i] == b'\n' {
                    nl = Some(i);
                    break;
                }
                i += 1;
            }
            if let Some(lf) = nl {
                sink(lvl);
                sink(&self.buffer[start..lf + 1]);
                start = lf + 1;
            } else {
                sink(lvl);
                sink(&self.buffer[start..end]);
                sink(b"\n");
                break;
            }
        }
    }

    /// Linux `seq_buf_to_user`, copying into `ubuf`.
    pub fn to_user(&self, ubuf: &mut [u8], start: usize, mut cnt: usize) -> Result<usize, Errno> {
        if cnt == 0 {
            return Ok(0);
        }
        let mut len = self.used();
        if len <= start {
            return Err(Errno::Busy);
        }
        len -= start;
        if cnt > len {
            cnt = len;
        }
        let copy = core::cmp::min(cnt, ubuf.len());
        if copy == 0 {
            return Err(Errno::Fault);
        }
        ubuf[..copy].copy_from_slice(&self.buffer[start..start + copy]);
        Ok(copy)
    }

    /// Linux `seq_buf_get_buf`.
    pub fn get_buf(&mut self) -> Option<&mut [u8]> {
        if self.len < self.size() {
            Some(&mut self.buffer[self.len..])
        } else {
            None
        }
    }

    /// Linux `seq_buf_commit`.
    pub fn commit(&mut self, num: i32) {
        if num < 0 {
            self.set_overflow();
            return;
        }
        let num = num as usize;
        match self.len.checked_add(num) {
            Some(next) if next <= self.size() => self.len = next,
            _ => self.set_overflow(),
        }
    }

    /// Linux `seq_buf_pop`.
    pub fn pop(&mut self) -> i32 {
        if self.len == 0 || self.has_overflowed() {
            return -1;
        }
        self.len -= 1;
        i32::from(self.buffer[self.len])
    }

    /// Linux `seq_buf_printf` for conversions this crate implements.
    pub fn printf(&mut self, fmt: &[u8], args: &[PrintfArg<'_>]) -> i32 {
        if self.len < self.size() {
            let start = self.len;
            let room = self.size() - start;
            match vsnprintf(&mut self.buffer[start..start + room], fmt, args) {
                Ok(written) if written < room => {
                    self.len += written;
                    return 0;
                }
                Ok(_) => {
                    self.len = self.size();
                }
                Err(_) => {}
            }
        }
        self.set_overflow();
        -1
    }

    /// Linux `seq_buf_bprintf`.
    pub fn bprintf(&mut self, fmt: &[u8], binary: &[u32]) -> i32 {
        if self.len < self.size() {
            let start = self.len;
            let room = self.size() - start;
            match bstr_printf(&mut self.buffer[start..start + room], fmt, binary) {
                Ok(written) if written < room => {
                    self.len += written;
                    return 0;
                }
                Ok(_) => {
                    self.len = self.size();
                }
                Err(_) => {}
            }
        }
        self.set_overflow();
        -1
    }

    /// Append formatted text. Returns the written length, or `-1` on overflow.
    pub fn scnprintf(&mut self, fmt: &[u8], args: &[PrintfArg<'_>]) -> i32 {
        if self.len < self.size() {
            let start = self.len;
            let room = self.size() - start;
            match vsnprintf(&mut self.buffer[start..start + room], fmt, args) {
                Ok(written) if written < room => {
                    self.len += written;
                    return written as i32;
                }
                Ok(_) => {
                    self.len = self.size();
                }
                Err(_) => {}
            }
        }
        self.set_overflow();
        -1
    }

    /// Linux `seq_buf_hex_dump`.
    #[allow(clippy::too_many_arguments)]
    pub fn hex_dump(
        &mut self,
        prefix_str: &[u8],
        prefix_type: i32,
        mut rowsize: i32,
        groupsize: i32,
        buf: &[u8],
        mut len: usize,
        ascii: bool,
        base_addr: u64,
    ) -> i32 {
        if rowsize != 16 && rowsize != 32 {
            rowsize = 16;
        }
        if len > buf.len() {
            len = buf.len();
        }
        let mut i = 0usize;
        let mut remaining = len;
        while i < len {
            let linelen = core::cmp::min(remaining, rowsize as usize);
            remaining = remaining.saturating_sub(rowsize as usize);
            let mut linebuf = [0u8; 32 * 3 + 2 + 32 + 1];
            let linebuflen = linebuf.len();
            hex_dump_to_buffer(
                &buf[i..],
                linelen,
                rowsize,
                groupsize,
                &mut linebuf,
                linebuflen,
                ascii,
            );
            let ret = match prefix_type {
                DUMP_PREFIX_ADDRESS => self.printf(
                    b"%s%p: %s\n\0",
                    &[
                        PrintfArg::Str(prefix_str),
                        PrintfArg::Ptr(base_addr.wrapping_add(i as u64)),
                        PrintfArg::Str(&linebuf),
                    ],
                ),
                DUMP_PREFIX_OFFSET => self.printf(
                    b"%s%.8x: %s\n\0",
                    &[
                        PrintfArg::Str(prefix_str),
                        PrintfArg::Int(i as i64),
                        PrintfArg::Str(&linebuf),
                    ],
                ),
                _ => self.printf(
                    b"%s%s\n\0",
                    &[PrintfArg::Str(prefix_str), PrintfArg::Str(&linebuf)],
                ),
            };
            if ret != 0 {
                return ret;
            }
            i += rowsize as usize;
        }
        0
    }

    /// Linux `seq_buf_puts`.
    pub fn puts(&mut self, text: &[u8]) -> i32 {
        let content = &text[..crate::string::strlen(text)];
        let len = content.len() + 1;
        if self.can_fit(len) {
            let start = self.len;
            self.buffer[start..start + content.len()].copy_from_slice(content);
            self.buffer[start + content.len()] = 0;
            self.len += content.len();
            return 0;
        }
        if self.len < self.size() {
            let start = self.len;
            let room = self.size() - start;
            let _ = sized_strscpy(&mut self.buffer[start..], content, room);
            self.len = self.size();
        }
        self.set_overflow();
        -1
    }

    /// Linux `seq_buf_putc`.
    pub fn putc(&mut self, byte: u8) -> i32 {
        if self.can_fit(1) {
            self.buffer[self.len] = byte;
            self.len += 1;
            return 0;
        }
        self.set_overflow();
        -1
    }

    /// Linux `seq_buf_putmem`.
    pub fn putmem(&mut self, mem: &[u8]) -> i32 {
        if self.can_fit(mem.len()) {
            let start = self.len;
            self.buffer[start..start + mem.len()].copy_from_slice(mem);
            self.len += mem.len();
            return 0;
        }
        if self.len < self.size() {
            let start = self.len;
            let room = self.size() - start;
            self.buffer[start..].copy_from_slice(&mem[..room]);
            self.len = self.size();
        }
        self.set_overflow();
        -1
    }

    /// Linux `seq_buf_putmem_hex`.
    pub fn putmem_hex(&mut self, mem: &[u8]) -> i32 {
        let mut data = mem;
        while !data.is_empty() {
            let start_len = data.len().min(MAX_MEMHEX_BYTES);
            let mut hex = [0u8; HEX_CHARS];
            let mut j = 0usize;
            if cfg!(target_endian = "big") {
                for byte in data.iter().take(start_len) {
                    hex[j] = hex_digit(byte >> 4);
                    hex[j + 1] = hex_digit(byte & 0xf);
                    j += 2;
                }
            } else {
                let mut i = start_len;
                while i > 0 {
                    i -= 1;
                    hex[j] = hex_digit(data[i] >> 4);
                    hex[j + 1] = hex_digit(data[i] & 0xf);
                    j += 2;
                }
            }
            hex[j] = b' ';
            j += 1;
            let _ = self.putmem(&hex[..j]);
            if self.has_overflowed() {
                return -1;
            }
            data = &data[start_len..];
        }
        0
    }

    /// Raw buffer, including bytes past `used`.
    #[must_use]
    pub fn buffer(&self) -> &[u8] {
        self.buffer
    }

    fn can_fit(&self, len: usize) -> bool {
        self.len.checked_add(len).is_some_and(|n| n <= self.size())
    }

    fn set_overflow(&mut self) {
        if self.len < self.size() {
            self.buffer[self.len..].fill(0);
        }
        self.len = self.size().saturating_add(1);
    }

    fn terminate_at(&mut self) -> usize {
        let end = if self.buffer_left() > 0 {
            if self.len > 0 && self.buffer[self.len - 1] == 0 {
                return self.len - 1;
            }
            self.len
        } else {
            let end = self.size() - 1;
            if self.buffer[end] == 0 {
                return end;
            }
            self.set_overflow();
            end
        };
        self.buffer[end] = 0;
        end
    }
}

fn hex_digit(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + (nibble - 10)
    }
}

/// Linux `seq_mangle_path`.
///
/// `buf` holds a NUL-terminated path starting at `path_off`. Each byte listed
/// in `esc` is replaced with a `\xxx` octal escape. The mangled bytes are
/// written from the start of `buf`. Returns the written length, or `None` if
/// the mangled path does not fit.
pub fn seq_mangle_path(buf: &mut [u8], mut path_off: usize, esc: &[u8]) -> Option<usize> {
    let mut written = 0usize;
    while written <= path_off {
        if path_off >= buf.len() {
            break;
        }
        let c = buf[path_off];
        path_off += 1;
        if c == 0 {
            return Some(written);
        }
        if strchr(esc, c).is_none() {
            if written >= buf.len() {
                break;
            }
            buf[written] = c;
            written += 1;
        } else if written + 4 > path_off || written + 4 > buf.len() {
            break;
        } else {
            buf[written] = b'\\';
            buf[written + 1] = b'0' + ((c & 0o300) >> 6);
            buf[written + 2] = b'0' + ((c & 0o070) >> 3);
            buf[written + 3] = b'0' + (c & 0o07);
            written += 4;
        }
    }
    None
}

#[cfg(test)]
#[path = "seq_buf_tests.rs"]
mod tests;
