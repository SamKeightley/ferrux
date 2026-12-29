// SPDX-License-Identifier: GPL-2.0
//! Sequential file buffer matching Linux `fs/seq_file.c`.
//!
//! `SeqFile` writes into a caller buffer. Overflow sets `count` to `size`.
//! `seq_write` succeeds only when a spare byte remains.

use crate::string::strlen;
use crate::vsprintf::{PrintfArg, vsnprintf};

/// Linux `struct seq_file` over a caller buffer.
pub struct SeqFile<'a> {
    buf: &'a mut [u8],
    count: usize,
}

impl<'a> SeqFile<'a> {
    /// Bind a sequential file to `buf` with an empty count.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, count: 0 }
    }

    /// Buffer capacity (`m->size`).
    #[must_use]
    pub fn size(&self) -> usize {
        self.buf.len()
    }

    /// Bytes written so far (`m->count`), including the overflow sentinel.
    #[must_use]
    pub fn count(&self) -> usize {
        self.count
    }

    /// Linux `seq_has_overflowed`.
    #[must_use]
    pub fn has_overflowed(&self) -> bool {
        self.count == self.size()
    }

    /// Bytes that can be read, capped at `size`.
    #[must_use]
    pub fn used(&self) -> usize {
        self.count.min(self.size())
    }

    /// Written prefix of the buffer.
    #[must_use]
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.used()]
    }

    /// Linux `seq_write`. Returns `0` on success and `-1` on overflow.
    pub fn write(&mut self, data: &[u8]) -> i32 {
        if self.count + data.len() < self.size() {
            let start = self.count;
            self.buf[start..start + data.len()].copy_from_slice(data);
            self.count += data.len();
            return 0;
        }
        self.set_overflow();
        -1
    }

    /// Linux `seq_putc`. A full buffer is left unchanged.
    pub fn putc(&mut self, byte: u8) {
        if self.count >= self.size() {
            return;
        }
        self.buf[self.count] = byte;
        self.count += 1;
    }

    /// Linux `__seq_puts`.
    pub fn puts(&mut self, text: &[u8]) {
        let _ = self.write(&text[..strlen(text)]);
    }

    /// Linux `seq_printf` for conversions this crate implements.
    pub fn printf(&mut self, fmt: &[u8], args: &[PrintfArg<'_>]) {
        if self.count < self.size() {
            let start = self.count;
            let room = self.size() - start;
            if let Ok(len) = vsnprintf(&mut self.buf[start..start + room], fmt, args)
                && self.count + len < self.size()
            {
                self.count += len;
                return;
            }
        }
        self.set_overflow();
    }

    fn set_overflow(&mut self) {
        self.count = self.size();
    }
}

#[cfg(test)]
#[path = "seq_file_tests.rs"]
mod tests;
