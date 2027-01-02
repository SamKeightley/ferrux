// SPDX-License-Identifier: GPL-2.0
//! Sequential file buffer matching Linux `fs/seq_file.c`.
//!
//! `SeqFile` writes into a caller buffer. Overflow sets `count` to `size`.
//! `seq_write` succeeds only when a spare byte remains. List and hash-list
//! walk helpers match the `seq_file` iterators. The RCU walk helpers follow
//! the same links for a single-threaded caller. This crate has no
//! `rcu_read_lock` or `rcu_dereference` yet. Percpu hash-list walks use a
//! caller-supplied array of heads. `seq_read` copies already-buffered bytes.
//! `seq_lseek` repositions within those bytes. `seq_read` can fill the buffer
//! from a caller-supplied `show` callback. `seq_lseek` can walk records
//! through that same callback.

use crate::bprintf::bstr_printf;
use crate::errno::Errno;
use crate::hex::{DUMP_PREFIX_ADDRESS, DUMP_PREFIX_OFFSET, hex_dump_to_buffer};
use crate::hlist::{HlistHead, HlistNode, hlist_next};
use crate::list::{ListHead, ListNode, list_next};
use crate::seq_buf::seq_mangle_path;
use crate::string::{ESCAPE_OCTAL, string_escape_mem, strlen, strnlen};
use crate::vsprintf::{PrintfArg, vsnprintf};

const HEX_ASC: &[u8; 16] = b"0123456789abcdef";

/// Linux `SEEK_SET`.
pub const SEEK_SET: i32 = 0;
/// Linux `SEEK_CUR`.
pub const SEEK_CUR: i32 = 1;
/// Linux `SEQ_SKIP`.
pub const SEQ_SKIP: i32 = 1;

/// Linux `struct seq_file` over a caller buffer.
#[derive(Debug)]
pub struct SeqFile<'a> {
    buf: &'a mut [u8],
    count: usize,
    from: usize,
    read_pos: i64,
    index: i64,
    pad_until: usize,
}

impl<'a> SeqFile<'a> {
    /// Bind a sequential file to `buf` with an empty count.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            count: 0,
            from: 0,
            read_pos: 0,
            index: 0,
            pad_until: 0,
        }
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

    /// Unread buffered bytes, starting at `from`.
    #[must_use]
    pub fn unread(&self) -> &[u8] {
        let end = self.from.saturating_add(self.used()).min(self.size());
        &self.buf[self.from.min(end)..end]
    }

    /// Linux `seq_read` of bytes already in the buffer.
    ///
    /// Copies from `from` into `dest`, then advances `from`, shrinks `count`,
    /// and updates `read_pos` and `ppos`. An empty destination returns 0.
    pub fn read(&mut self, dest: &mut [u8], ppos: &mut i64) -> Result<usize, Errno> {
        if *ppos < 0 {
            return Err(Errno::Inval);
        }
        self.copy_out(dest, ppos)
    }

    /// Linux `seq_read` that fills the buffer from `ops`.
    pub fn read_with<O: SeqShow>(
        &mut self,
        dest: &mut [u8],
        ppos: &mut i64,
        ops: &mut O,
    ) -> Result<usize, Errno> {
        if *ppos < 0 {
            return Err(Errno::Inval);
        }
        if dest.is_empty() {
            return Ok(0);
        }
        if *ppos == 0 {
            self.index = 0;
            self.count = 0;
            self.from = 0;
        }
        if *ppos != self.read_pos {
            if let Err(err) = self.traverse(*ppos, ops) {
                self.read_pos = 0;
                self.index = 0;
                self.count = 0;
                self.from = 0;
                return Err(err);
            }
            self.read_pos = *ppos;
        }
        let mut copied = 0usize;
        if self.count > 0 {
            copied = self.copy_bytes(&mut dest[..])?;
            if self.count > 0 {
                self.read_pos = self.read_pos.saturating_add(copied as i64);
                *ppos = ppos.saturating_add(copied as i64);
                return Ok(copied);
            }
        }
        self.from = 0;
        let mut item = ops.start(&mut self.index);
        let mut err = Ok(());
        loop {
            let Some(current) = item else {
                break;
            };
            match ops.show(self, &current) {
                show if show < 0 => {
                    err = Err(Errno::Io);
                    break;
                }
                show if show > 0 => {
                    self.count = 0;
                }
                _ => {}
            }
            if self.count == 0 {
                item = ops.next(current, &mut self.index);
                continue;
            }
            if !self.has_overflowed() {
                self.fill_more(dest.len().saturating_sub(copied), current, ops);
                let n = self.copy_bytes(&mut dest[copied..])?;
                copied += n;
                ops.stop();
                if copied == 0 {
                    return err.map(|()| 0);
                }
                self.read_pos = self.read_pos.saturating_add(copied as i64);
                *ppos = ppos.saturating_add(copied as i64);
                return Ok(copied);
            }
            ops.stop();
            self.count = 0;
            return Err(Errno::Nomem);
        }
        ops.stop();
        self.count = 0;
        if copied == 0 {
            err.map(|()| 0)
        } else {
            self.read_pos = self.read_pos.saturating_add(copied as i64);
            *ppos = ppos.saturating_add(copied as i64);
            Ok(copied)
        }
    }

    fn copy_out(&mut self, dest: &mut [u8], ppos: &mut i64) -> Result<usize, Errno> {
        if dest.is_empty() || self.count == 0 {
            return Ok(0);
        }
        let n = self.copy_bytes(dest)?;
        self.read_pos = self.read_pos.saturating_add(n as i64);
        *ppos = ppos.saturating_add(n as i64);
        Ok(n)
    }

    fn copy_bytes(&mut self, dest: &mut [u8]) -> Result<usize, Errno> {
        let start = self.from.min(self.buf.len());
        let available = self.used().min(self.buf.len() - start);
        let n = core::cmp::min(dest.len(), available);
        if n == 0 {
            return Ok(0);
        }
        dest[..n].copy_from_slice(&self.buf[start..start + n]);
        self.count = self.count.saturating_sub(n);
        self.from = start + n;
        Ok(n)
    }

    fn fill_more<O: SeqShow>(&mut self, room: usize, mut item: O::Item, ops: &mut O) {
        loop {
            let offs = self.count;
            let pos = self.index;
            let Some(next) = ops.next(item, &mut self.index) else {
                break;
            };
            if pos == self.index {
                self.index += 1;
            }
            item = next;
            if self.count >= room {
                break;
            }
            match ops.show(self, &item) {
                show if show > 0 => {
                    self.count = offs;
                }
                show if show < 0 || self.has_overflowed() => {
                    self.count = offs;
                    break;
                }
                _ => {}
            }
        }
    }

    fn traverse<O: SeqShow>(&mut self, offset: i64, ops: &mut O) -> Result<(), Errno> {
        if offset < 0 {
            return Err(Errno::Inval);
        }
        let mut pos = 0i64;
        self.index = 0;
        self.count = 0;
        self.from = 0;
        if offset == 0 {
            return Ok(());
        }
        let mut item = ops.start(&mut self.index);
        while let Some(current) = item {
            match ops.show(self, &current) {
                show if show < 0 => {
                    ops.stop();
                    return Err(Errno::Io);
                }
                show if show > 0 => {
                    self.count = 0;
                }
                _ => {}
            }
            if self.has_overflowed() {
                ops.stop();
                self.count = 0;
                return Err(Errno::Nomem);
            }
            item = ops.next(current, &mut self.index);
            if pos.saturating_add(self.count as i64) > offset {
                self.from = (offset - pos) as usize;
                self.count = self.count.saturating_sub(self.from);
                ops.stop();
                return Ok(());
            }
            pos = pos.saturating_add(self.count as i64);
            self.count = 0;
            if pos == offset {
                break;
            }
        }
        ops.stop();
        Ok(())
    }

    /// Linux `seq_lseek` for bytes already in the buffer.
    ///
    /// `SEEK_SET` and `SEEK_CUR` are accepted. A negative resulting offset
    /// returns `EINVAL`. Seeking within the buffered bytes updates `from`,
    /// `count`, and `read_pos`. Seeking past the buffered end leaves the
    /// buffer empty.
    pub fn lseek(&mut self, mut offset: i64, whence: i32, f_pos: &mut i64) -> Result<i64, Errno> {
        match whence {
            SEEK_CUR => {
                offset = offset.saturating_add(*f_pos);
            }
            SEEK_SET => {}
            _ => return Err(Errno::Inval),
        }
        if offset < 0 {
            return Err(Errno::Inval);
        }
        if offset != self.read_pos {
            let filled = self.from.saturating_add(self.used()).min(self.size());
            match usize::try_from(offset) {
                Ok(target) if target <= filled => {
                    self.from = target;
                    self.count = filled - target;
                }
                _ => {
                    self.from = filled;
                    self.count = 0;
                }
            }
            self.read_pos = offset;
        }
        *f_pos = offset;
        Ok(offset)
    }

    /// Linux `seq_lseek` that walks records through `ops`.
    ///
    /// `SEEK_SET` and `SEEK_CUR` are accepted. A negative resulting offset
    /// returns `EINVAL`. When the target differs from `read_pos`, records are
    /// generated from the start until the target byte is reached. Overflow of
    /// a single record returns `ENOMEM` because the caller buffer cannot grow.
    pub fn lseek_with<O: SeqShow>(
        &mut self,
        mut offset: i64,
        whence: i32,
        f_pos: &mut i64,
        ops: &mut O,
    ) -> Result<i64, Errno> {
        match whence {
            SEEK_CUR => {
                offset = offset.saturating_add(*f_pos);
            }
            SEEK_SET => {}
            _ => return Err(Errno::Inval),
        }
        if offset < 0 {
            return Err(Errno::Inval);
        }
        if offset != self.read_pos {
            if let Err(err) = self.traverse(offset, ops) {
                *f_pos = 0;
                self.read_pos = 0;
                self.index = 0;
                self.count = 0;
                self.from = 0;
                return Err(err);
            }
            self.read_pos = offset;
        }
        *f_pos = offset;
        Ok(offset)
    }

    /// Linux `seq_write`. Returns `0` on success and `-1` on overflow.
    pub fn write(&mut self, data: &[u8]) -> i32 {
        if let Some(end) = self.count.checked_add(data.len())
            && end < self.size()
        {
            let start = self.count;
            self.buf[start..end].copy_from_slice(data);
            self.count = end;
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
                && len < room
            {
                self.count += len;
                return;
            }
        }
        self.set_overflow();
    }

    /// Linux `seq_bprintf`.
    pub fn bprintf(&mut self, fmt: &[u8], binary: &[u32]) {
        if self.count < self.size() {
            let start = self.count;
            let room = self.size() - start;
            if let Ok(len) = bstr_printf(&mut self.buf[start..start + room], fmt, binary)
                && len < room
            {
                self.count += len;
                return;
            }
        }
        self.set_overflow();
    }

    /// Linux `seq_path` from a caller-supplied path.
    ///
    /// The path is placed at the end of the remaining buffer, then
    /// [`seq_mangle_path`] copies it forward and octal-escapes bytes in `esc`.
    /// Returns the written length, or `-1` on overflow.
    pub fn path(&mut self, path: &[u8], esc: &[u8]) -> i32 {
        let mut res = -1;
        let size = self.size().saturating_sub(self.count);
        if size > 0 {
            let start = self.count;
            let path_len = strnlen(path, path.len());
            if path_len < size {
                let path_off = size - path_len - 1;
                self.buf[start + path_off..start + path_off + path_len]
                    .copy_from_slice(&path[..path_len]);
                self.buf[start + path_off + path_len] = 0;
                if let Some(written) =
                    seq_mangle_path(&mut self.buf[start..start + size], path_off, esc)
                {
                    res = written as i32;
                }
            }
        }
        self.commit(res);
        res
    }

    /// Linux `seq_dentry` from a caller-supplied path.
    ///
    /// Uses the same remaining-buffer placement and mangling as [`Self::path`].
    /// Returns the written length, or `-1` on overflow.
    pub fn dentry(&mut self, path: &[u8], esc: &[u8]) -> i32 {
        self.path(path, esc)
    }

    /// Linux `seq_hex_dump`.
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
    ) {
        if rowsize != 16 && rowsize != 32 {
            rowsize = 16;
        }
        if len > buf.len() {
            len = buf.len();
        }
        let mut i = 0usize;
        let mut remaining = len;
        while i < len && !self.has_overflowed() {
            let linelen = core::cmp::min(remaining, rowsize as usize);
            remaining = remaining.saturating_sub(rowsize as usize);
            match prefix_type {
                DUMP_PREFIX_ADDRESS => self.printf(
                    b"%s%p: \0",
                    &[
                        PrintfArg::Str(prefix_str),
                        PrintfArg::Ptr(base_addr.wrapping_add(i as u64)),
                    ],
                ),
                DUMP_PREFIX_OFFSET => self.printf(
                    b"%s%.8x: \0",
                    &[PrintfArg::Str(prefix_str), PrintfArg::Int(i as i64)],
                ),
                _ => self.printf(b"%s\0", &[PrintfArg::Str(prefix_str)]),
            }
            let size = self.size().saturating_sub(self.count);
            if size == 0 {
                self.set_overflow();
            } else {
                let start = self.count;
                let ret = hex_dump_to_buffer(
                    &buf[i..],
                    linelen,
                    rowsize,
                    groupsize,
                    &mut self.buf[start..start + size],
                    size,
                    ascii,
                );
                self.commit(if ret < size { ret as i32 } else { -1 });
            }
            self.putc(b'\n');
            i += rowsize as usize;
        }
    }

    fn commit(&mut self, num: i32) {
        if num < 0 {
            self.set_overflow();
            return;
        }
        match self.count.checked_add(num as usize) {
            Some(next) if next <= self.size() => self.count = next,
            _ => self.set_overflow(),
        }
    }

    /// Linux `seq_setwidth`.
    pub fn setwidth(&mut self, size: usize) {
        self.pad_until = self.count.saturating_add(size);
    }

    /// Linux `seq_pad`. Pads with spaces up to `pad_until`, then appends `c`
    /// when it is not zero.
    pub fn pad(&mut self, c: u8) {
        if self.pad_until > self.count {
            if self.pad_until > self.size() {
                self.set_overflow();
                return;
            }
            let start = self.count;
            let end = self.pad_until;
            self.buf[start..end].fill(b' ');
            self.count = end;
        }
        if c != 0 {
            self.putc(c);
        }
    }

    /// Linux `seq_escape_mem`.
    pub fn escape_mem(&mut self, src: &[u8], flags: u32, esc: Option<&[u8]>) {
        let size = self.size().saturating_sub(self.count);
        if size == 0 {
            self.set_overflow();
            return;
        }
        let start = self.count;
        let ret = string_escape_mem(src, &mut self.buf[start..start + size], flags, esc);
        if ret < size {
            self.count += ret;
        } else {
            self.set_overflow();
        }
    }

    /// Linux `seq_escape`.
    pub fn escape(&mut self, src: &[u8], esc: &[u8]) {
        self.escape_mem(&src[..strlen(src)], ESCAPE_OCTAL, Some(esc));
    }

    /// Linux `seq_put_decimal_ull_width`.
    pub fn put_decimal_ull_width(&mut self, delimiter: &[u8], num: u64, mut width: u32) {
        if self.size().saturating_sub(self.count) <= 2 {
            self.set_overflow();
            return;
        }
        self.put_delimiter(delimiter);
        if width == 0 {
            width = 1;
        }
        if self.size().saturating_sub(self.count) <= width as usize {
            self.set_overflow();
            return;
        }
        let start = self.count;
        let room = self.size() - start;
        let len = num_to_str(&mut self.buf[start..start + room], num, width);
        if len == 0 {
            self.set_overflow();
            return;
        }
        self.count += len;
    }

    /// Linux `seq_put_decimal_ull`.
    pub fn put_decimal_ull(&mut self, delimiter: &[u8], num: u64) {
        self.put_decimal_ull_width(delimiter, num, 0);
    }

    /// Linux `seq_put_decimal_ll`.
    pub fn put_decimal_ll(&mut self, delimiter: &[u8], num: i64) {
        if self.size().saturating_sub(self.count) <= 3 {
            self.set_overflow();
            return;
        }
        self.put_delimiter(delimiter);
        if self.size().saturating_sub(self.count) <= 2 {
            self.set_overflow();
            return;
        }
        let mut value = num as u64;
        if num < 0 {
            self.buf[self.count] = b'-';
            self.count += 1;
            value = num.wrapping_neg() as u64;
        }
        if value < 10 {
            if self.count >= self.size() {
                self.set_overflow();
                return;
            }
            self.buf[self.count] = b'0' + value as u8;
            self.count += 1;
            return;
        }
        let start = self.count;
        let room = self.size() - start;
        let len = num_to_str(&mut self.buf[start..start + room], value, 0);
        if len == 0 {
            self.set_overflow();
            return;
        }
        self.count += len;
    }

    /// Linux `seq_put_hex_ll`.
    pub fn put_hex_ll(&mut self, delimiter: &[u8], mut value: u64, width: u32) {
        self.put_delimiter(delimiter);
        let mut len = if value == 0 {
            1
        } else {
            (64 - value.leading_zeros() as usize).div_ceil(4)
        };
        if len < width as usize {
            len = width as usize;
        }
        let Some(end) = self.count.checked_add(len) else {
            self.set_overflow();
            return;
        };
        if end > self.size() {
            self.set_overflow();
            return;
        }
        let mut i = len;
        while i > 0 {
            i -= 1;
            self.buf[self.count + i] = HEX_ASC[(value & 0xf) as usize];
            value >>= 4;
        }
        self.count = end;
    }

    fn put_delimiter(&mut self, delimiter: &[u8]) {
        let text = &delimiter[..strlen(delimiter)];
        if text.is_empty() {
            return;
        }
        if text.len() == 1 {
            self.putc(text[0]);
        } else {
            self.puts(text);
        }
    }

    fn set_overflow(&mut self) {
        self.count = self.size();
    }
}

/// Iterator value for `seq_hlist_next`, matching `SEQ_START_TOKEN` or a node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeqHlistIter {
    /// Linux `SEQ_START_TOKEN`.
    StartToken,
    /// Arena index of the current hash-list node.
    Node(usize),
}

/// Linux `seq_list_start`.
pub fn seq_list_start<T>(
    nodes: &[ListNode<T>],
    head: ListHead,
    mut pos: i64,
) -> Result<Option<usize>, Errno> {
    if pos < 0 {
        return Ok(None);
    }
    let mut cursor = head.first();
    while let Some(index) = cursor {
        if pos == 0 {
            return Ok(Some(index));
        }
        pos -= 1;
        cursor = list_next(nodes, index)?;
    }
    Ok(None)
}

/// Iterator value for `seq_list_start_head`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeqListIter {
    /// The list head, used when a header is printed at position 0.
    Head,
    /// Arena index of the current list node.
    Node(usize),
}

/// Linux `seq_list_start_head`.
pub fn seq_list_start_head<T>(
    nodes: &[ListNode<T>],
    head: ListHead,
    pos: i64,
) -> Result<Option<SeqListIter>, Errno> {
    if pos < 0 {
        Ok(None)
    } else if pos == 0 {
        Ok(Some(SeqListIter::Head))
    } else {
        Ok(seq_list_start(nodes, head, pos - 1)?.map(SeqListIter::Node))
    }
}

/// Linux `seq_list_next`.
pub fn seq_list_next<T>(
    nodes: &[ListNode<T>],
    head: ListHead,
    iter: SeqListIter,
    ppos: &mut i64,
) -> Result<Option<usize>, Errno> {
    *ppos = ppos.saturating_add(1);
    match iter {
        SeqListIter::Head => Ok(head.first()),
        SeqListIter::Node(entry) => list_next(nodes, entry),
    }
}

/// Linux `seq_hlist_start`.
pub fn seq_hlist_start<T>(
    nodes: &[HlistNode<T>],
    head: HlistHead,
    mut pos: i64,
) -> Result<Option<usize>, Errno> {
    if pos < 0 {
        return Ok(None);
    }
    let mut cursor = head.first();
    while let Some(index) = cursor {
        if pos == 0 {
            return Ok(Some(index));
        }
        pos -= 1;
        cursor = hlist_next(nodes, index)?;
    }
    Ok(None)
}

/// Linux `seq_hlist_start_head`.
pub fn seq_hlist_start_head<T>(
    nodes: &[HlistNode<T>],
    head: HlistHead,
    pos: i64,
) -> Result<Option<SeqHlistIter>, Errno> {
    if pos < 0 {
        Ok(None)
    } else if pos == 0 {
        Ok(Some(SeqHlistIter::StartToken))
    } else {
        Ok(seq_hlist_start(nodes, head, pos - 1)?.map(SeqHlistIter::Node))
    }
}

/// Linux `seq_hlist_next`.
pub fn seq_hlist_next<T>(
    nodes: &[HlistNode<T>],
    head: HlistHead,
    iter: SeqHlistIter,
    ppos: &mut i64,
) -> Result<Option<usize>, Errno> {
    *ppos = ppos.saturating_add(1);
    match iter {
        SeqHlistIter::StartToken => Ok(head.first()),
        SeqHlistIter::Node(index) => hlist_next(nodes, index),
    }
}

/// Linux `seq_list_start_rcu`.
///
/// Walks the same links as [`seq_list_start`]. Concurrent RCU mutation is
/// not supported until this crate has `rcu_read_lock` and `rcu_dereference`.
pub fn seq_list_start_rcu<T>(
    nodes: &[ListNode<T>],
    head: ListHead,
    pos: i64,
) -> Result<Option<usize>, Errno> {
    seq_list_start(nodes, head, pos)
}

/// Linux `seq_list_start_head_rcu`.
pub fn seq_list_start_head_rcu<T>(
    nodes: &[ListNode<T>],
    head: ListHead,
    pos: i64,
) -> Result<Option<SeqListIter>, Errno> {
    seq_list_start_head(nodes, head, pos)
}

/// Linux `seq_list_next_rcu`.
pub fn seq_list_next_rcu<T>(
    nodes: &[ListNode<T>],
    head: ListHead,
    iter: SeqListIter,
    ppos: &mut i64,
) -> Result<Option<usize>, Errno> {
    seq_list_next(nodes, head, iter, ppos)
}

/// Linux `seq_hlist_start_rcu`.
///
/// Walks the same links as [`seq_hlist_start`]. Concurrent RCU mutation is
/// not supported until this crate has `rcu_read_lock` and `rcu_dereference`.
pub fn seq_hlist_start_rcu<T>(
    nodes: &[HlistNode<T>],
    head: HlistHead,
    pos: i64,
) -> Result<Option<usize>, Errno> {
    seq_hlist_start(nodes, head, pos)
}

/// Linux `seq_hlist_start_head_rcu`.
pub fn seq_hlist_start_head_rcu<T>(
    nodes: &[HlistNode<T>],
    head: HlistHead,
    pos: i64,
) -> Result<Option<SeqHlistIter>, Errno> {
    seq_hlist_start_head(nodes, head, pos)
}

/// Linux `seq_hlist_next_rcu`.
pub fn seq_hlist_next_rcu<T>(
    nodes: &[HlistNode<T>],
    head: HlistHead,
    iter: SeqHlistIter,
    ppos: &mut i64,
) -> Result<Option<usize>, Errno> {
    seq_hlist_next(nodes, head, iter, ppos)
}

/// Linux `seq_hlist_start_percpu`.
///
/// `heads` is a caller-supplied array of hash-list heads, one per possible CPU.
/// On success `cpu` is the CPU of the returned node. When no node remains,
/// `cpu` is `heads.len()`.
pub fn seq_hlist_start_percpu<T>(
    nodes: &[HlistNode<T>],
    heads: &[HlistHead],
    cpu: &mut usize,
    mut pos: i64,
) -> Result<Option<usize>, Errno> {
    if pos < 0 {
        *cpu = heads.len();
        return Ok(None);
    }
    for (index, head) in heads.iter().enumerate() {
        *cpu = index;
        let mut cursor = head.first();
        while let Some(entry) = cursor {
            if pos == 0 {
                return Ok(Some(entry));
            }
            pos -= 1;
            cursor = hlist_next(nodes, entry)?;
        }
    }
    *cpu = heads.len();
    Ok(None)
}

/// Linux `seq_hlist_next_percpu`.
pub fn seq_hlist_next_percpu<T>(
    nodes: &[HlistNode<T>],
    heads: &[HlistHead],
    entry: usize,
    cpu: &mut usize,
    pos: &mut i64,
) -> Result<Option<usize>, Errno> {
    *pos += 1;
    if let Some(next) = hlist_next(nodes, entry)? {
        return Ok(Some(next));
    }
    let mut next_cpu = cpu.saturating_add(1);
    while next_cpu < heads.len() {
        *cpu = next_cpu;
        if let Some(first) = heads[next_cpu].first() {
            return Ok(Some(first));
        }
        next_cpu += 1;
    }
    *cpu = heads.len();
    Ok(None)
}

/// Token returned by `single_start` at position 0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeqStartToken;

/// Linux `single_start`.
#[must_use]
pub fn single_start(pos: i64) -> Option<SeqStartToken> {
    if pos == 0 { Some(SeqStartToken) } else { None }
}

/// Linux `single_next`.
pub fn single_next(pos: &mut i64) -> Option<SeqStartToken> {
    *pos += 1;
    None
}

/// Caller-supplied `seq_operations` for `seq_read`.
pub trait SeqShow {
    /// Record pointer returned by `start` and `next`.
    type Item;

    /// Linux `seq_operations.start`.
    fn start(&mut self, index: &mut i64) -> Option<Self::Item>;

    /// Linux `seq_operations.next`.
    fn next(&mut self, item: Self::Item, index: &mut i64) -> Option<Self::Item>;

    /// Linux `seq_operations.show`. Negative is a hard error. Positive skips.
    fn show(&mut self, m: &mut SeqFile<'_>, item: &Self::Item) -> i32;

    /// Linux `seq_operations.stop`.
    fn stop(&mut self) {}
}

/// Linux `num_to_str`. Returns `0` when the buffer cannot hold the digits.
fn num_to_str(buf: &mut [u8], mut num: u64, width: u32) -> usize {
    let mut tmp = [0u8; 20];
    let mut len = 0usize;
    loop {
        tmp[len] = b'0' + (num % 10) as u8;
        len += 1;
        num /= 10;
        if num == 0 {
            break;
        }
    }
    let width = width as usize;
    if len > buf.len() || width > buf.len() {
        return 0;
    }
    let pad = width.saturating_sub(len);
    buf[..pad].fill(b' ');
    for i in 0..len {
        buf[pad + i] = tmp[len - i - 1];
    }
    len + pad
}

#[cfg(test)]
#[path = "seq_file_tests.rs"]
mod tests;
