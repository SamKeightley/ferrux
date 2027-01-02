// SPDX-License-Identifier: Zlib
//! zlib inflate matching Linux `lib/zlib_inflate`.
//!
//! The stream owns its window and Huffman tables. `inflate` consumes a prefix
//! of `input` and writes a prefix of `output`, returning the zlib status plus
//! those two lengths.

use crate::zlib_inftrees::{Code, CodeType, ENOUGH, fixed_tables, inflate_table};

/// Linux `Z_NO_FLUSH`.
pub const Z_NO_FLUSH: i32 = 0;
/// Linux `Z_PACKET_FLUSH`.
pub const Z_PACKET_FLUSH: i32 = 2;
/// Linux `Z_SYNC_FLUSH`.
pub const Z_SYNC_FLUSH: i32 = 3;
/// Linux `Z_FINISH`.
pub const Z_FINISH: i32 = 5;
/// Linux `Z_BLOCK`.
pub const Z_BLOCK: i32 = 6;
/// Linux `Z_OK`.
pub const Z_OK: i32 = 0;
/// Linux `Z_STREAM_END`.
pub const Z_STREAM_END: i32 = 1;
/// Linux `Z_NEED_DICT`.
pub const Z_NEED_DICT: i32 = 2;
/// Linux `Z_STREAM_ERROR`.
pub const Z_STREAM_ERROR: i32 = -2;
/// Linux `Z_DATA_ERROR`.
pub const Z_DATA_ERROR: i32 = -3;
/// Linux `Z_BUF_ERROR`.
pub const Z_BUF_ERROR: i32 = -5;
/// Linux `Z_DEFLATED`.
pub const Z_DEFLATED: i32 = 8;

const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    Head,
    DictId,
    Dict,
    Type,
    TypeDo,
    Stored,
    Copy,
    Table,
    LenLens,
    CodeLens,
    Len,
    LenExt,
    Dist,
    DistExt,
    Match,
    Lit,
    Check,
    Done,
    Bad,
}

/// Adler-32 checksum matching Linux `zlib_adler32`.
pub fn zlib_adler32(adler: u32, buf: &[u8]) -> u32 {
    let mut s1 = adler & 0xffff;
    let mut s2 = (adler >> 16) & 0xffff;
    let mut rest = buf;
    while !rest.is_empty() {
        let n = rest.len().min(5552);
        for &byte in &rest[..n] {
            s1 += u32::from(byte);
            s2 += s1;
        }
        s1 %= 65521;
        s2 %= 65521;
        rest = &rest[n..];
    }
    (s2 << 16) | s1
}

/// Linux `zlib_inflate_workspacesize` for a 15-bit window.
pub const fn zlib_inflate_workspacesize() -> usize {
    32768
}

/// Inflate stream matching the Linux `z_stream` inflate state.
pub struct ZInflate {
    /// Bytes consumed from the input so far.
    pub total_in: u64,
    /// Bytes written to the output so far.
    pub total_out: u64,
    /// Running Adler-32 of the uncompressed output.
    pub adler: u32,
    /// Unused bits, last-block, and block-boundary flags.
    pub data_type: i32,
    /// Last error message, if any.
    pub msg: Option<&'static str>,
    ready: bool,
    mode: Mode,
    last: bool,
    wrap: i32,
    have_dict: bool,
    check: u32,
    total: u64,
    wbits: u32,
    wsize: u32,
    whave: u32,
    write: u32,
    window: [u8; 32768],
    hold: u64,
    bits: u32,
    length: u32,
    offset: u32,
    extra: u32,
    lencode: usize,
    distcode: usize,
    lenbits: u32,
    distbits: u32,
    ncode: u32,
    nlen: u32,
    ndist: u32,
    have: u32,
    next: usize,
    lens: [u16; 320],
    work: [u16; 288],
    codes: [Code; ENOUGH],
}

impl core::fmt::Debug for ZInflate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZInflate")
            .field("total_in", &self.total_in)
            .field("total_out", &self.total_out)
            .field("adler", &self.adler)
            .field("ready", &self.ready)
            .field("msg", &self.msg)
            .finish_non_exhaustive()
    }
}

impl Default for ZInflate {
    fn default() -> Self {
        Self::new()
    }
}

impl ZInflate {
    /// Create an uninitialized inflate stream.
    pub const fn new() -> Self {
        Self {
            total_in: 0,
            total_out: 0,
            adler: 1,
            data_type: 0,
            msg: None,
            ready: false,
            mode: Mode::Head,
            last: false,
            wrap: 0,
            have_dict: false,
            check: 0,
            total: 0,
            wbits: 0,
            wsize: 0,
            whave: 0,
            write: 0,
            window: [0; 32768],
            hold: 0,
            bits: 0,
            length: 0,
            offset: 0,
            extra: 0,
            lencode: 0,
            distcode: 0,
            lenbits: 0,
            distbits: 0,
            ncode: 0,
            nlen: 0,
            ndist: 0,
            have: 0,
            next: 0,
            lens: [0; 320],
            work: [0; 288],
            codes: [Code {
                op: 0,
                bits: 0,
                val: 0,
            }; ENOUGH],
        }
    }

    /// Linux `zlib_inflateInit2`.
    pub fn init2(&mut self, window_bits: i32) -> i32 {
        self.msg = None;
        let mut bits = window_bits;
        if bits < 0 {
            self.wrap = 0;
            bits = -bits;
        } else {
            self.wrap = (bits >> 4) + 1;
        }
        if !(8..=15).contains(&bits) {
            return Z_STREAM_ERROR;
        }
        self.wbits = bits as u32;
        self.ready = true;
        self.reset()
    }

    /// Linux `zlib_inflateReset`.
    pub fn reset(&mut self) -> i32 {
        if !self.ready {
            return Z_STREAM_ERROR;
        }
        self.total_in = 0;
        self.total_out = 0;
        self.total = 0;
        self.msg = None;
        self.adler = 1;
        self.mode = Mode::Head;
        self.last = false;
        self.have_dict = false;
        self.hold = 0;
        self.bits = 0;
        self.lencode = 0;
        self.distcode = 0;
        self.next = 0;
        self.wsize = 1 << self.wbits;
        self.write = 0;
        self.whave = 0;
        Z_OK
    }

    /// Linux `zlib_inflateEnd`.
    pub fn end(&mut self) -> i32 {
        if !self.ready {
            return Z_STREAM_ERROR;
        }
        self.ready = false;
        Z_OK
    }

    /// Linux `zlib_inflate`.
    ///
    /// Returns the status, the number of input bytes consumed, and the number
    /// of output bytes written.
    pub fn inflate(&mut self, input: &[u8], output: &mut [u8], flush: i32) -> (i32, usize, usize) {
        if !self.ready {
            return (Z_STREAM_ERROR, 0, 0);
        }
        if self.mode == Mode::Type {
            self.mode = Mode::TypeDo;
        }
        let mut next = 0usize;
        let mut put = 0usize;
        let mut ret = Z_OK;

        loop {
            match self.mode {
                Mode::Head => {
                    if self.wrap == 0 {
                        self.mode = Mode::TypeDo;
                        continue;
                    }
                    if !self.need_bits(input, &mut next, 16) {
                        break;
                    }
                    let header = ((self.bits_of(8) << 8) + (self.hold >> 8) as u32) % 31;
                    if header != 0 {
                        self.msg = Some("incorrect header check");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    if self.bits_of(4) != Z_DEFLATED as u32 {
                        self.msg = Some("unknown compression method");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.drop_bits(4);
                    let len = self.bits_of(4) + 8;
                    if len > self.wbits {
                        self.msg = Some("invalid window size");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.adler = 1;
                    self.check = 1;
                    self.mode = if self.hold & 0x200 != 0 {
                        Mode::DictId
                    } else {
                        Mode::Type
                    };
                    self.hold = 0;
                    self.bits = 0;
                }
                Mode::DictId => {
                    if !self.need_bits(input, &mut next, 32) {
                        break;
                    }
                    self.check = reverse32(self.hold as u32);
                    self.adler = self.check;
                    self.hold = 0;
                    self.bits = 0;
                    self.mode = Mode::Dict;
                }
                Mode::Dict => {
                    if !self.have_dict {
                        return self.leave(input, output, next, put, Z_NEED_DICT, flush);
                    }
                    self.adler = 1;
                    self.check = 1;
                    self.mode = Mode::Type;
                }
                Mode::Type => {
                    if flush == Z_BLOCK {
                        break;
                    }
                    self.mode = Mode::TypeDo;
                }
                Mode::TypeDo => {
                    if self.last {
                        self.byte_bits();
                        self.mode = Mode::Check;
                        continue;
                    }
                    if !self.need_bits(input, &mut next, 3) {
                        break;
                    }
                    self.last = self.bits_of(1) != 0;
                    self.drop_bits(1);
                    match self.bits_of(2) {
                        0 => self.mode = Mode::Stored,
                        1 => {
                            let (len_at, lenbits, dist_at, distbits) =
                                fixed_tables(&mut self.codes);
                            self.lencode = len_at;
                            self.lenbits = lenbits;
                            self.distcode = dist_at;
                            self.distbits = distbits;
                            self.mode = Mode::Len;
                        }
                        2 => self.mode = Mode::Table,
                        _ => {
                            self.msg = Some("invalid block type");
                            self.mode = Mode::Bad;
                        }
                    }
                    self.drop_bits(2);
                }
                Mode::Stored => {
                    self.byte_bits();
                    if !self.need_bits(input, &mut next, 32) {
                        break;
                    }
                    if (self.hold & 0xffff) != ((self.hold >> 16) ^ 0xffff) {
                        self.msg = Some("invalid stored block lengths");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.length = (self.hold & 0xffff) as u32;
                    self.hold = 0;
                    self.bits = 0;
                    self.mode = Mode::Copy;
                }
                Mode::Copy => {
                    let mut copy = self.length as usize;
                    if copy != 0 {
                        copy = copy.min(input.len() - next).min(output.len() - put);
                        if copy == 0 {
                            break;
                        }
                        output[put..put + copy].copy_from_slice(&input[next..next + copy]);
                        next += copy;
                        put += copy;
                        self.length -= copy as u32;
                        continue;
                    }
                    self.mode = Mode::Type;
                }
                Mode::Table => {
                    if !self.need_bits(input, &mut next, 14) {
                        break;
                    }
                    self.nlen = self.bits_of(5) + 257;
                    self.drop_bits(5);
                    self.ndist = self.bits_of(5) + 1;
                    self.drop_bits(5);
                    self.ncode = self.bits_of(4) + 4;
                    self.drop_bits(4);
                    if self.nlen > 286 || self.ndist > 30 {
                        self.msg = Some("too many length or distance symbols");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.have = 0;
                    self.mode = Mode::LenLens;
                }
                Mode::LenLens => {
                    let mut stalled = false;
                    while self.have < self.ncode {
                        if !self.need_bits(input, &mut next, 3) {
                            stalled = true;
                            break;
                        }
                        self.lens[ORDER[self.have as usize]] = self.bits_of(3) as u16;
                        self.drop_bits(3);
                        self.have += 1;
                    }
                    if stalled {
                        break;
                    }
                    while self.have < 19 {
                        self.lens[ORDER[self.have as usize]] = 0;
                        self.have += 1;
                    }
                    self.next = 0;
                    self.lencode = 0;
                    self.lenbits = 7;
                    let built = inflate_table(
                        CodeType::Codes,
                        &self.lens[..19],
                        &mut self.codes,
                        &mut self.next,
                        &mut self.lenbits,
                        &mut self.work,
                    );
                    if built != 0 {
                        self.msg = Some("invalid code lengths set");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.have = 0;
                    self.mode = Mode::CodeLens;
                }
                Mode::CodeLens => {
                    let mut stalled = false;
                    while self.have < self.nlen + self.ndist {
                        let mut this = self.codes[self.lencode + self.bits_index(self.lenbits)];
                        while u32::from(this.bits) > self.bits {
                            if next >= input.len() {
                                stalled = true;
                                break;
                            }
                            self.pull(input[next]);
                            next += 1;
                            this = self.codes[self.lencode + self.bits_index(self.lenbits)];
                        }
                        if stalled {
                            break;
                        }
                        if this.val < 16 {
                            if !self.need_bits(input, &mut next, u32::from(this.bits)) {
                                stalled = true;
                                break;
                            }
                            self.drop_bits(u32::from(this.bits));
                            self.lens[self.have as usize] = this.val;
                            self.have += 1;
                        } else {
                            let (len, copy, extra) = if this.val == 16 {
                                if !self.need_bits(input, &mut next, u32::from(this.bits) + 2) {
                                    stalled = true;
                                    break;
                                }
                                self.drop_bits(u32::from(this.bits));
                                if self.have == 0 {
                                    self.msg = Some("invalid bit length repeat");
                                    self.mode = Mode::Bad;
                                    break;
                                }
                                let len = self.lens[self.have as usize - 1];
                                let copy = 3 + self.bits_of(2);
                                self.drop_bits(2);
                                (len, copy, 0)
                            } else if this.val == 17 {
                                if !self.need_bits(input, &mut next, u32::from(this.bits) + 3) {
                                    stalled = true;
                                    break;
                                }
                                self.drop_bits(u32::from(this.bits));
                                let copy = 3 + self.bits_of(3);
                                self.drop_bits(3);
                                (0, copy, 0)
                            } else {
                                if !self.need_bits(input, &mut next, u32::from(this.bits) + 7) {
                                    stalled = true;
                                    break;
                                }
                                self.drop_bits(u32::from(this.bits));
                                let copy = 11 + self.bits_of(7);
                                self.drop_bits(7);
                                (0, copy, 0)
                            };
                            let _ = extra;
                            if self.have + copy > self.nlen + self.ndist {
                                self.msg = Some("invalid bit length repeat");
                                self.mode = Mode::Bad;
                                break;
                            }
                            for _ in 0..copy {
                                self.lens[self.have as usize] = len;
                                self.have += 1;
                            }
                        }
                    }
                    if stalled {
                        break;
                    }
                    if self.mode == Mode::Bad {
                        continue;
                    }
                    if self.lens[256] == 0 {
                        self.msg = Some("invalid code -- missing end-of-block");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.next = 0;
                    self.lencode = 0;
                    self.lenbits = 9;
                    let built = inflate_table(
                        CodeType::Lens,
                        &self.lens[..self.nlen as usize],
                        &mut self.codes,
                        &mut self.next,
                        &mut self.lenbits,
                        &mut self.work,
                    );
                    if built != 0 {
                        self.msg = Some("invalid literal/lengths set");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.distcode = self.next;
                    self.distbits = 6;
                    let built = inflate_table(
                        CodeType::Dists,
                        &self.lens[self.nlen as usize..(self.nlen + self.ndist) as usize],
                        &mut self.codes,
                        &mut self.next,
                        &mut self.distbits,
                        &mut self.work,
                    );
                    if built != 0 {
                        self.msg = Some("invalid distances set");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.mode = Mode::Len;
                }
                Mode::Len => {
                    if input.len() - next >= 6 && output.len() - put >= 258 {
                        self.inflate_fast(input, &mut next, output, &mut put);
                        continue;
                    }
                    let mut this = self.codes[self.lencode + self.bits_index(self.lenbits)];
                    let mut stalled = false;
                    while u32::from(this.bits) > self.bits {
                        if next >= input.len() {
                            stalled = true;
                            break;
                        }
                        self.pull(input[next]);
                        next += 1;
                        this = self.codes[self.lencode + self.bits_index(self.lenbits)];
                    }
                    if stalled {
                        break;
                    }
                    if this.op != 0 && this.op & 0xf0 == 0 {
                        let last = this;
                        loop {
                            this = self.codes[self.lencode
                                + last.val as usize
                                + (self.bits_index(u32::from(last.bits) + u32::from(last.op))
                                    >> last.bits)];
                            if u32::from(last.bits) + u32::from(this.bits) <= self.bits {
                                break;
                            }
                            if next >= input.len() {
                                stalled = true;
                                break;
                            }
                            self.pull(input[next]);
                            next += 1;
                        }
                        if stalled {
                            break;
                        }
                        self.drop_bits(u32::from(last.bits));
                    }
                    self.drop_bits(u32::from(this.bits));
                    self.length = u32::from(this.val);
                    if this.op == 0 {
                        self.mode = Mode::Lit;
                        continue;
                    }
                    if this.op & 32 != 0 {
                        self.mode = Mode::Type;
                        continue;
                    }
                    if this.op & 64 != 0 {
                        self.msg = Some("invalid literal/length code");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.extra = u32::from(this.op) & 15;
                    self.mode = Mode::LenExt;
                }
                Mode::LenExt => {
                    if self.extra != 0 {
                        if !self.need_bits(input, &mut next, self.extra) {
                            break;
                        }
                        self.length += self.bits_of(self.extra);
                        self.drop_bits(self.extra);
                    }
                    self.mode = Mode::Dist;
                }
                Mode::Dist => {
                    let mut this = self.codes[self.distcode + self.bits_index(self.distbits)];
                    let mut stalled = false;
                    while u32::from(this.bits) > self.bits {
                        if next >= input.len() {
                            stalled = true;
                            break;
                        }
                        self.pull(input[next]);
                        next += 1;
                        this = self.codes[self.distcode + self.bits_index(self.distbits)];
                    }
                    if stalled {
                        break;
                    }
                    if this.op & 0xf0 == 0 {
                        let last = this;
                        loop {
                            this = self.codes[self.distcode
                                + last.val as usize
                                + (self.bits_index(u32::from(last.bits) + u32::from(last.op))
                                    >> last.bits)];
                            if u32::from(last.bits) + u32::from(this.bits) <= self.bits {
                                break;
                            }
                            if next >= input.len() {
                                stalled = true;
                                break;
                            }
                            self.pull(input[next]);
                            next += 1;
                        }
                        if stalled {
                            break;
                        }
                        self.drop_bits(u32::from(last.bits));
                    }
                    self.drop_bits(u32::from(this.bits));
                    if this.op & 64 != 0 {
                        self.msg = Some("invalid distance code");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.offset = u32::from(this.val);
                    self.extra = u32::from(this.op) & 15;
                    self.mode = Mode::DistExt;
                }
                Mode::DistExt => {
                    if self.extra != 0 {
                        if !self.need_bits(input, &mut next, self.extra) {
                            break;
                        }
                        self.offset += self.bits_of(self.extra);
                        self.drop_bits(self.extra);
                    }
                    if self.offset == 0
                        || self.offset > self.wsize
                        || self.offset > self.whave.saturating_add(put as u32)
                    {
                        self.msg = Some("invalid distance too far back");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.mode = Mode::Match;
                }
                Mode::Match => {
                    if put == output.len() {
                        break;
                    }
                    let produced = put as u32;
                    let mut copy;
                    if self.offset > produced {
                        copy = self.offset - produced;
                        let mut from = if copy > self.write {
                            copy -= self.write;
                            self.wsize - copy
                        } else {
                            self.write - copy
                        };
                        if copy > self.length {
                            copy = self.length;
                        }
                        copy = copy.min((output.len() - put) as u32);
                        let mut copied = 0u32;
                        while copied < copy {
                            output[put] = self.window[from as usize];
                            put += 1;
                            from += 1;
                            copied += 1;
                        }
                    } else {
                        copy = self.length.min((output.len() - put) as u32);
                        let offset = self.offset as usize;
                        for _ in 0..copy {
                            output[put] = output[put - offset];
                            put += 1;
                        }
                    }
                    self.length -= copy;
                    if self.length == 0 {
                        self.mode = Mode::Len;
                    }
                }
                Mode::Lit => {
                    if put == output.len() {
                        break;
                    }
                    output[put] = self.length as u8;
                    put += 1;
                    self.mode = Mode::Len;
                }
                Mode::Check => {
                    if self.wrap != 0 {
                        if !self.need_bits(input, &mut next, 32) {
                            break;
                        }
                        let mut check = self.check;
                        if put != 0 {
                            check = zlib_adler32(check, &output[..put]);
                        }
                        if reverse32(self.hold as u32) != check {
                            self.msg = Some("incorrect data check");
                            self.mode = Mode::Bad;
                            continue;
                        }
                        self.hold = 0;
                        self.bits = 0;
                    }
                    self.mode = Mode::Done;
                }
                Mode::Done => {
                    ret = Z_STREAM_END;
                    break;
                }
                Mode::Bad => {
                    ret = Z_DATA_ERROR;
                    break;
                }
            }
        }

        self.leave(input, output, next, put, ret, flush)
    }

    /// Linux `zlib_inflateIncomp`.
    pub fn inflate_incomp(&mut self, input: &[u8]) -> i32 {
        if !self.ready || (self.mode != Mode::Type && self.mode != Mode::Head) {
            return Z_DATA_ERROR;
        }
        self.update_window_bytes(input);
        self.check = zlib_adler32(self.check, input);
        self.adler = self.check;
        self.total_out += input.len() as u64;
        self.total_in += input.len() as u64;
        self.total += input.len() as u64;
        Z_OK
    }

    fn leave(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        next: usize,
        put: usize,
        mut ret: i32,
        flush: i32,
    ) -> (i32, usize, usize) {
        let wrote = put;
        if self.wsize != 0 || (matches_before_check(self.mode) && wrote != 0) {
            self.update_window_bytes(&output[..wrote]);
        }
        let consumed = next;
        let _ = input;
        self.total_in += consumed as u64;
        self.total_out += wrote as u64;
        self.total += wrote as u64;
        if self.wrap != 0 && wrote != 0 {
            self.check = zlib_adler32(self.check, &output[..wrote]);
            self.adler = self.check;
        }
        self.data_type = self.bits as i32
            + if self.last { 64 } else { 0 }
            + if self.mode == Mode::Type { 128 } else { 0 };

        if flush == Z_PACKET_FLUSH && ret == Z_OK && wrote < output.len() && next == input.len() {
            if self.mode == Mode::Stored && self.bits == 0 {
                self.mode = Mode::Type;
                return (Z_OK, consumed, wrote);
            }
            return (Z_DATA_ERROR, consumed, wrote);
        }
        if ((consumed == 0 && wrote == 0) || flush == Z_FINISH) && ret == Z_OK {
            ret = Z_BUF_ERROR;
        }
        (ret, consumed, wrote)
    }

    fn inflate_fast(&mut self, input: &[u8], next: &mut usize, output: &mut [u8], put: &mut usize) {
        let last = input.len() - 5;
        let end = output.len() - 257;
        let beg = 0usize;
        let lmask = (1u32 << self.lenbits) - 1;
        let dmask = (1u32 << self.distbits) - 1;
        loop {
            if self.bits < 15 {
                self.pull(input[*next]);
                *next += 1;
                self.pull(input[*next]);
                *next += 1;
            }
            let mut this = self.codes[self.lencode + (self.hold as u32 & lmask) as usize];
            loop {
                self.drop_bits(u32::from(this.bits));
                let mut op = u32::from(this.op);
                if op == 0 {
                    output[*put] = this.val as u8;
                    *put += 1;
                    break;
                } else if op & 16 != 0 {
                    let mut len = u32::from(this.val);
                    op &= 15;
                    if op != 0 {
                        if self.bits < op {
                            self.pull(input[*next]);
                            *next += 1;
                        }
                        len += self.bits_of(op);
                        self.drop_bits(op);
                    }
                    if self.bits < 15 {
                        self.pull(input[*next]);
                        *next += 1;
                        self.pull(input[*next]);
                        *next += 1;
                    }
                    this = self.codes[self.distcode + (self.hold as u32 & dmask) as usize];
                    loop {
                        self.drop_bits(u32::from(this.bits));
                        op = u32::from(this.op);
                        if op & 16 != 0 {
                            let mut dist = u32::from(this.val);
                            op &= 15;
                            if self.bits < op {
                                self.pull(input[*next]);
                                *next += 1;
                                if self.bits < op {
                                    self.pull(input[*next]);
                                    *next += 1;
                                }
                            }
                            dist += self.bits_of(op);
                            self.drop_bits(op);
                            if dist == 0 || dist > self.wsize {
                                self.msg = Some("invalid distance too far back");
                                self.mode = Mode::Bad;
                                self.rewind(next);
                                return;
                            }
                            let produced = *put as u32;
                            if dist > produced {
                                let back = dist - produced;
                                if back > self.whave {
                                    self.msg = Some("invalid distance too far back");
                                    self.mode = Mode::Bad;
                                    self.rewind(next);
                                    return;
                                }
                                let mut from = if self.write == 0 {
                                    self.wsize - back
                                } else if self.write < back {
                                    self.wsize + self.write - back
                                } else {
                                    self.write - back
                                };
                                let mut left = len;
                                let window_bytes = back.min(left);
                                for _ in 0..window_bytes {
                                    output[*put] = self.window[from as usize];
                                    *put += 1;
                                    from += 1;
                                    if from == self.wsize {
                                        from = 0;
                                    }
                                    left -= 1;
                                }
                                if left > 0 {
                                    let mut src = *put - dist as usize;
                                    while left > 0 {
                                        output[*put] = output[src];
                                        *put += 1;
                                        src += 1;
                                        left -= 1;
                                    }
                                }
                            } else {
                                let dist = dist as usize;
                                for _ in 0..len {
                                    output[*put] = output[*put - dist];
                                    *put += 1;
                                }
                            }
                            break;
                        } else if op & 64 == 0 {
                            this = self.codes[self.distcode
                                + this.val as usize
                                + (self.hold as u32 & ((1u32 << op) - 1)) as usize];
                        } else {
                            self.msg = Some("invalid distance code");
                            self.mode = Mode::Bad;
                            self.rewind(next);
                            return;
                        }
                    }
                    break;
                } else if op & 64 == 0 {
                    this = self.codes[self.lencode
                        + this.val as usize
                        + (self.hold as u32 & ((1u32 << op) - 1)) as usize];
                } else if op & 32 != 0 {
                    self.mode = Mode::Type;
                    self.rewind(next);
                    return;
                } else {
                    self.msg = Some("invalid literal/length code");
                    self.mode = Mode::Bad;
                    self.rewind(next);
                    return;
                }
            }
            if *next >= last || *put >= end {
                break;
            }
        }
        let _ = beg;
        self.rewind(next);
    }

    fn rewind(&mut self, next: &mut usize) {
        let whole = (self.bits >> 3).min(*next as u32);
        *next -= whole as usize;
        self.bits -= whole << 3;
        self.hold &= (1u64 << self.bits) - 1;
    }

    fn update_window_bytes(&mut self, bytes: &[u8]) {
        let mut copy = bytes.len();
        if copy == 0 || self.wsize == 0 {
            return;
        }
        let wsize = self.wsize as usize;
        if copy >= wsize {
            self.window[..wsize].copy_from_slice(&bytes[copy - wsize..]);
            self.write = 0;
            self.whave = self.wsize;
            return;
        }
        let mut dist = wsize - self.write as usize;
        if dist > copy {
            dist = copy;
        }
        let start = bytes.len() - copy;
        self.window[self.write as usize..self.write as usize + dist]
            .copy_from_slice(&bytes[start..start + dist]);
        copy -= dist;
        if copy != 0 {
            self.window[..copy].copy_from_slice(&bytes[bytes.len() - copy..]);
            self.write = copy as u32;
            self.whave = self.wsize;
        } else {
            self.write += dist as u32;
            if self.write == self.wsize {
                self.write = 0;
            }
            if self.whave < self.wsize {
                self.whave += dist as u32;
            }
        }
    }

    fn need_bits(&mut self, input: &[u8], next: &mut usize, n: u32) -> bool {
        while self.bits < n {
            if *next >= input.len() {
                return false;
            }
            self.pull(input[*next]);
            *next += 1;
        }
        true
    }

    fn pull(&mut self, byte: u8) {
        self.hold += u64::from(byte) << self.bits;
        self.bits += 8;
    }

    fn bits_of(&self, n: u32) -> u32 {
        (self.hold as u32) & ((1u32 << n) - 1)
    }

    fn bits_index(&self, n: u32) -> usize {
        self.bits_of(n) as usize
    }

    fn drop_bits(&mut self, n: u32) {
        self.hold >>= n;
        self.bits -= n;
    }

    fn byte_bits(&mut self) {
        self.hold >>= self.bits & 7;
        self.bits -= self.bits & 7;
    }
}

fn matches_before_check(mode: Mode) -> bool {
    !matches!(mode, Mode::Check | Mode::Done | Mode::Bad)
}

fn reverse32(q: u32) -> u32 {
    q.swap_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOIN_IN: &[u8] = b"\xf3\xca\xcf\xcc\x53\x28\x2d\x56\xc8\xcb\x2f\x57\x48\xcc\x4b\x51\x28\xce\x48\x2c\x4a\x55\x28\xc9\x48\x55\x28\xce\x4f\x2b\x29\x07\x71\xbc\x08\x2b\x01\x00";
    const JOIN_OUT: &[u8] =
        b"Join us now and share the software Join us now and share the software ";
    const DOC_IN: &[u8] = b"\x5d\x8d\x31\x0e\xc2\x30\x10\x04\xbf\xb2\x2f\xc8\x1f\x10\x04\x09\x89\xc2\x85\x3f\x70\xb1\x2f\xf8\x24\xdb\x67\xd9\x47\xc1\xef\x49\x68\x12\x51\xae\x76\x67\xd6\x27\x19\x88\x1a\xde\x85\xab\x21\xf2\x08\x5d\x16\x1e\x20\x04\x2d\xad\xf3\x18\xa2\x15\x85\x2d\x69\xc4\x42\x83\x23\xb6\x6c\x89\x71\x9b\xef\xcf\x8b\x9f\xcf\x33\xca\x2f\xed\x62\xa9\x4c\x80\xff\x13\xaf\x52\x37\xed\x0e\x52\x6b\x59\x02\xd9\x4e\xe8\x7a\x76\x1d\x02\x98\xfe\x8a\x87\x83\xa3\x4f\x56\x8a\xb8\x9e\x8e\x5c\x57\xd3\xa0\x79\xfa\x02";
    const DOC_OUT: &[u8] = b"This document describes a compression method based on the DEFLATEcompression algorithm.  This document defines the application of the DEFLATE algorithm to the IP Payload Compression Protocol.";

    fn inflate_all(window_bits: i32, input: &[u8], expect: &[u8]) {
        let mut stream = ZInflate::new();
        assert_eq!(stream.init2(window_bits), Z_OK);
        let mut out = [0u8; 256];
        let (ret, used, wrote) = stream.inflate(input, &mut out, Z_FINISH);
        assert_eq!(ret, Z_STREAM_END);
        assert_eq!(used, input.len());
        assert_eq!(&out[..wrote], expect);
    }

    #[test]
    fn zlib_inflate_matches_linux_deflate_vectors() {
        assert_eq!(JOIN_IN.len(), 38);
        assert_eq!(DOC_IN.len(), 122);
        assert_eq!(DOC_OUT.len(), 191);
        inflate_all(-11, JOIN_IN, JOIN_OUT);
        inflate_all(-11, DOC_IN, DOC_OUT);
        inflate_all(-15, JOIN_IN, JOIN_OUT);

        let mut stream = ZInflate::new();
        assert_eq!(stream.init2(-11), Z_OK);
        let mut wide = [0u8; 512];
        let (ret, used, wrote) = stream.inflate(DOC_IN, &mut wide, Z_FINISH);
        assert_eq!(ret, Z_STREAM_END);
        assert_eq!(used, DOC_IN.len());
        assert_eq!(&wide[..wrote], DOC_OUT);
    }

    #[test]
    fn zlib_inflate_resumes_across_small_buffers() {
        let mut stream = ZInflate::new();
        assert_eq!(stream.init2(-11), Z_OK);
        let mut out = [0u8; 70];
        let mut in_at = 0usize;
        let mut out_at = 0usize;
        loop {
            let in_end = (in_at + 7).min(JOIN_IN.len());
            let out_end = (out_at + 9).min(out.len());
            let (ret, used, wrote) = stream.inflate(
                &JOIN_IN[in_at..in_end],
                &mut out[out_at..out_end],
                Z_NO_FLUSH,
            );
            in_at += used;
            out_at += wrote;
            if ret == Z_STREAM_END {
                break;
            }
            assert!(ret == Z_OK || ret == Z_BUF_ERROR);
            assert!(in_at < JOIN_IN.len() || out_at < JOIN_OUT.len());
        }
        assert_eq!(&out[..out_at], JOIN_OUT);
    }

    #[test]
    fn zlib_inflate_checks_zlib_wrapper_and_rejects_bad_input() {
        let mut stored = [0u8; 16];
        stored[0] = 0x78;
        stored[1] = 0x01;
        stored[2] = 0x01;
        stored[3] = 0x01;
        stored[4] = 0x00;
        stored[5] = 0xfe;
        stored[6] = 0xff;
        stored[7] = b'a';
        let adler = zlib_adler32(1, b"a");
        stored[8..12].copy_from_slice(&adler.to_be_bytes());
        let mut stream = ZInflate::new();
        assert_eq!(stream.init2(15), Z_OK);
        let mut out = [0u8; 8];
        let (ret, _, wrote) = stream.inflate(&stored[..12], &mut out, Z_FINISH);
        assert_eq!(ret, Z_STREAM_END);
        assert_eq!(&out[..wrote], b"a");

        let mut bad = ZInflate::new();
        assert_eq!(bad.init2(-15), Z_OK);
        let mut short = [0u8; 8];
        let (ret, _, _) = bad.inflate(&JOIN_IN[..4], &mut short, Z_FINISH);
        assert_eq!(ret, Z_BUF_ERROR);
    }

    #[test]
    fn zlib_inflate_rejects_missing_eob_and_dmax_and_window_only_fast_match() {
        // 1. Dynamic block with lens[256] == 0 (missing EOB) must return Z_DATA_ERROR.
        // Header: final=1 (1), btype=2 (10) => 0b101
        // HLIT=0 (257 codes), HDIST=0 (1 dist), HCLEN=0 (4 code-length codes: 16,17,18,0).
        // Give symbol 0 length 1, and symbol 18 length 1 (complete 2-code tree: 0->0, 18->1).
        // Wait: ORDER[0..4] = [16, 17, 18, 0], so set lengths [0, 0, 1, 1]:
        // symbol 0 = bit 0, symbol 18 = bit 1 (repeat 0 by 11..138).
        // Repeat 0 for 138 + 119 = 257 + 1 = 258 zeros => lens[256] == 0!
        let mut bits = 0u64;
        let mut nbits = 0u32;
        let mut out_bytes = [0u8; 32];
        let mut out_len = 0usize;
        let mut push = |val: u64, n: u32| {
            bits |= val << nbits;
            nbits += n;
            while nbits >= 8 {
                out_bytes[out_len] = bits as u8;
                out_len += 1;
                bits >>= 8;
                nbits -= 8;
            }
        };
        push(1, 1); // BFINAL=1
        push(2, 2); // BTYPE=dynamic
        push(0, 5); // HLIT=0 (257)
        push(0, 5); // HDIST=0 (1)
        push(0, 4); // HCLEN=0 (4: 16,17,18,0)
        push(0, 3); // len(16)=0
        push(0, 3); // len(17)=0
        push(1, 3); // len(18)=1 (code 1)
        push(1, 3); // len(0)=1  (code 0)
        // Emit 138 zeros using code 18 (bit 1) + 7-bit extra (138-11=127)
        push(1, 1);
        push(127, 7);
        // Emit 120 zeros using code 18 (bit 1) + 7-bit extra (120-11=109) => total 258 (257+1)
        push(1, 1);
        push(109, 7);
        if nbits > 0 {
            out_bytes[out_len] = bits as u8;
            out_len += 1;
        }
        let mut st = ZInflate::new();
        assert_eq!(st.init2(-15), Z_OK);
        let mut dst = [0u8; 64];
        let (ret, _, _) = st.inflate(&out_bytes[..out_len], &mut dst, Z_FINISH);
        assert_eq!(ret, Z_DATA_ERROR);
        assert_eq!(st.msg, Some("invalid code -- missing end-of-block"));

        // 2. dmax check: window_bits = -9 (wsize = 512). Emit a 520-byte stored block
        // followed by a fixed-Huffman block referencing distance 513 (> wsize = 512).
        let mut dmax_stream = [0u8; 540];
        dmax_stream[0] = 0x00; // BFINAL=0, BTYPE=00 (stored)
        dmax_stream[1..3].copy_from_slice(&520u16.to_le_bytes());
        dmax_stream[3..5].copy_from_slice(&(!520u16).to_le_bytes());
        dmax_stream[5..525].fill(b'a');
        let mut b = 0u64;
        let mut nb = 0u32;
        let mut pos = 525usize;
        let mut emit = |val: u64, n: u32| {
            b |= val << nb;
            nb += n;
            while nb >= 8 {
                dmax_stream[pos] = b as u8;
                pos += 1;
                b >>= 8;
                nb -= 8;
            }
        };
        emit(1, 1); // BFINAL=1
        emit(1, 2); // BTYPE=01 (fixed)
        emit(0x40, 7); // sym 257 (len=3), 7-bit 0000001 reversed -> 1000000
        emit(0x09, 5); // dist code 18 (base=513, extra=8), 5-bit 10010 reversed -> 01001
        emit(0, 8); // extra=0 -> dist=513 > wsize=512
        emit(0, 7); // sym 256 (EOB)
        if nb > 0 {
            dmax_stream[pos] = b as u8;
            pos += 1;
        }
        let mut st_dmax = ZInflate::new();
        assert_eq!(st_dmax.init2(-9), Z_OK);
        let mut dmax_out = [0u8; 600];
        let (ret_dmax, _, _) = st_dmax.inflate(&dmax_stream[..pos], &mut dmax_out, Z_FINISH);
        assert_eq!(ret_dmax, Z_DATA_ERROR);
        assert_eq!(st_dmax.msg, Some("invalid distance too far back"));

        // 3. Exercise inflate_fast with window-only match (dist > produced, len < dist - produced)
        let mut st2 = ZInflate::new();
        assert_eq!(st2.init2(-11), Z_OK);
        // First inflate 10 bytes of DOC_IN into a tiny buffer so window has 10 bytes, then finish into a large buffer (>= 258)
        // so inflate_fast runs with dist > produced and len < dist - produced!
        let mut part = [0u8; 10];
        let (ret1, used1, wrote1) = st2.inflate(DOC_IN, &mut part, Z_NO_FLUSH);
        assert_eq!(ret1, Z_OK);
        assert_eq!(wrote1, 10);
        let mut rest = [0u8; 512];
        let (ret2, used2, wrote2) = st2.inflate(&DOC_IN[used1..], &mut rest, Z_FINISH);
        assert_eq!(ret2, Z_STREAM_END);
        assert_eq!(used1 + used2, DOC_IN.len());
        assert_eq!(&part[..wrote1], &DOC_OUT[..10]);
        assert_eq!(&rest[..wrote2], &DOC_OUT[10..]);
    }
}
