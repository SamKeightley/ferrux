// SPDX-License-Identifier: Zlib
//! zlib deflate matching Linux `lib/zlib_deflate`.
//!
//! The stream owns its window, hash chains, and Huffman state. `deflate`
//! consumes a prefix of `input` and writes a prefix of `output`.

use crate::zlib_inflate::{
    Z_BUF_ERROR, Z_DATA_ERROR, Z_DEFLATED, Z_FINISH, Z_NO_FLUSH, Z_OK, Z_PACKET_FLUSH,
    Z_STREAM_END, Z_STREAM_ERROR, zlib_adler32,
};
use crate::zlib_trees::{StaticTrees, TreeState};

/// Linux `Z_DEFAULT_COMPRESSION`.
pub const Z_DEFAULT_COMPRESSION: i32 = -1;
/// Linux `Z_FILTERED`.
pub const Z_FILTERED: i32 = 1;
/// Linux `Z_HUFFMAN_ONLY`.
pub const Z_HUFFMAN_ONLY: i32 = 2;
/// Linux `Z_DEFAULT_STRATEGY`.
pub const Z_DEFAULT_STRATEGY: i32 = 0;
/// Linux `MAX_MEM_LEVEL`.
pub const MAX_MEM_LEVEL: i32 = 8;

const MIN_MATCH: u32 = 3;
const MAX_MATCH: u32 = 258;
const MIN_LOOKAHEAD: u32 = MAX_MATCH + MIN_MATCH + 1;
const TOO_FAR: u32 = 4096;
const NIL: u16 = 0;
const INIT_STATE: i32 = 42;
const BUSY_STATE: i32 = 113;
const FINISH_STATE: i32 = 666;
const Z_PARTIAL_FLUSH: i32 = 1;
const Z_FULL_FLUSH: i32 = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
enum BlockState {
    NeedMore,
    BlockDone,
    FinishStarted,
    FinishDone,
}

struct Config {
    good: u32,
    lazy: u32,
    nice: u32,
    chain: u32,
    slow: bool,
    stored: bool,
}

const CONFIG: [Config; 10] = [
    Config {
        good: 0,
        lazy: 0,
        nice: 0,
        chain: 0,
        slow: false,
        stored: true,
    },
    Config {
        good: 4,
        lazy: 4,
        nice: 8,
        chain: 4,
        slow: false,
        stored: false,
    },
    Config {
        good: 4,
        lazy: 5,
        nice: 16,
        chain: 8,
        slow: false,
        stored: false,
    },
    Config {
        good: 4,
        lazy: 6,
        nice: 32,
        chain: 32,
        slow: false,
        stored: false,
    },
    Config {
        good: 4,
        lazy: 4,
        nice: 16,
        chain: 16,
        slow: true,
        stored: false,
    },
    Config {
        good: 8,
        lazy: 16,
        nice: 32,
        chain: 32,
        slow: true,
        stored: false,
    },
    Config {
        good: 8,
        lazy: 16,
        nice: 128,
        chain: 128,
        slow: true,
        stored: false,
    },
    Config {
        good: 8,
        lazy: 32,
        nice: 128,
        chain: 256,
        slow: true,
        stored: false,
    },
    Config {
        good: 32,
        lazy: 128,
        nice: 258,
        chain: 1024,
        slow: true,
        stored: false,
    },
    Config {
        good: 32,
        lazy: 258,
        nice: 258,
        chain: 4096,
        slow: true,
        stored: false,
    },
];

/// Linux `zlib_deflate_workspacesize` for the largest supported window.
pub const fn zlib_deflate_workspacesize(window_bits: i32, mem_level: i32) -> usize {
    let bits = if window_bits < 0 {
        -window_bits
    } else {
        window_bits
    };
    (2 << bits) + (2 << bits) + (2 << (mem_level + 7)) + (4 << (mem_level + 6))
}

/// Deflate stream matching the Linux `z_stream` deflate state.
pub struct ZDeflate {
    /// Bytes consumed from the input so far.
    pub total_in: u64,
    /// Bytes written to the output so far.
    pub total_out: u64,
    /// Running Adler-32 of the uncompressed input.
    pub adler: u32,
    /// ASCII or binary guess for the current block.
    pub data_type: i32,
    ready: bool,
    status: i32,
    noheader: i32,
    last_flush: i32,
    w_size: u32,
    w_mask: u32,
    window: [u8; 65536],
    prev: [u16; 32768],
    head: [u16; 32768],
    hash_size: u32,
    hash_mask: u32,
    hash_shift: u32,
    block_start: i64,
    match_length: u32,
    prev_match: u32,
    match_available: bool,
    strstart: u32,
    match_start: u32,
    lookahead: u32,
    ins_h: u32,
    prev_length: u32,
    max_chain_length: u32,
    max_lazy_match: u32,
    level: i32,
    strategy: i32,
    good_match: u32,
    nice_match: i32,
    trees: TreeState,
    statics: StaticTrees,
    input_at: usize,
    input_len: usize,
}

impl core::fmt::Debug for ZDeflate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZDeflate")
            .field("total_in", &self.total_in)
            .field("total_out", &self.total_out)
            .field("adler", &self.adler)
            .field("ready", &self.ready)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl ZDeflate {
    /// Create an uninitialized deflate stream.
    pub fn new() -> Self {
        Self {
            total_in: 0,
            total_out: 0,
            adler: 1,
            data_type: 2,
            ready: false,
            status: INIT_STATE,
            noheader: 0,
            last_flush: Z_NO_FLUSH,
            w_size: 0,
            w_mask: 0,
            window: [0; 65536],
            prev: [0; 32768],
            head: [0; 32768],
            hash_size: 0,
            hash_mask: 0,
            hash_shift: 0,
            block_start: 0,
            match_length: 0,
            prev_match: 0,
            match_available: false,
            strstart: 0,
            match_start: 0,
            lookahead: 0,
            ins_h: 0,
            prev_length: 0,
            max_chain_length: 0,
            max_lazy_match: 0,
            level: 6,
            strategy: 0,
            good_match: 0,
            nice_match: 0,
            trees: TreeState::new(),
            statics: StaticTrees::new(),
            input_at: 0,
            input_len: 0,
        }
    }

    /// Linux `zlib_deflateInit2`.
    pub fn init2(
        &mut self,
        mut level: i32,
        method: i32,
        mut window_bits: i32,
        mem_level: i32,
        strategy: i32,
    ) -> i32 {
        if level == Z_DEFAULT_COMPRESSION {
            level = 6;
        }
        let mut noheader = 0;
        if window_bits < 0 {
            noheader = 1;
            window_bits = -window_bits;
        }
        if !(1..=MAX_MEM_LEVEL).contains(&mem_level)
            || method != Z_DEFLATED
            || !(9..=15).contains(&window_bits)
            || !(0..=9).contains(&level)
            || !(0..=Z_HUFFMAN_ONLY).contains(&strategy)
        {
            return Z_STREAM_ERROR;
        }
        self.noheader = noheader;
        self.w_size = 1 << window_bits;
        self.w_mask = self.w_size - 1;
        self.hash_size = 1 << (mem_level + 7);
        self.hash_mask = self.hash_size - 1;
        self.hash_shift = ((mem_level + 7) as u32).div_ceil(MIN_MATCH);
        self.trees.lit_bufsize = 1 << (mem_level + 6);
        self.trees.pending_size = self.trees.lit_bufsize as usize * 4;
        self.level = level;
        self.strategy = strategy;
        self.ready = true;
        self.reset()
    }

    /// Linux `zlib_deflateReset`.
    pub fn reset(&mut self) -> i32 {
        if !self.ready {
            return Z_STREAM_ERROR;
        }
        self.total_in = 0;
        self.total_out = 0;
        self.data_type = 2;
        self.trees.pending_len = 0;
        self.trees.pending_out = 0;
        if self.noheader < 0 {
            self.noheader = 0;
        }
        self.status = if self.noheader != 0 {
            BUSY_STATE
        } else {
            INIT_STATE
        };
        self.adler = 1;
        self.last_flush = Z_NO_FLUSH;
        self.trees.init();
        self.lm_init();
        Z_OK
    }

    /// Linux `zlib_deflateEnd`.
    pub fn end(&mut self) -> i32 {
        if !self.ready {
            return Z_STREAM_ERROR;
        }
        let status = self.status;
        self.ready = false;
        if status == BUSY_STATE {
            Z_DATA_ERROR
        } else {
            Z_OK
        }
    }

    /// Linux `zlib_deflate`.
    pub fn deflate(&mut self, input: &[u8], output: &mut [u8], flush: i32) -> (i32, usize, usize) {
        if !self.ready || !(0..=Z_FINISH).contains(&flush) {
            return (Z_STREAM_ERROR, 0, 0);
        }
        if self.status == FINISH_STATE && flush != Z_FINISH {
            return (Z_STREAM_ERROR, 0, 0);
        }
        if output.is_empty() {
            return (Z_BUF_ERROR, 0, 0);
        }
        self.input_at = 0;
        self.input_len = input.len();
        let old_flush = self.last_flush;
        self.last_flush = flush;
        let mut wrote = 0usize;

        if self.status == INIT_STATE {
            let w_bits = self.w_size.trailing_zeros();
            let mut header = (Z_DEFLATED as u32 + ((w_bits - 8) << 4)) << 8;
            let level_flags = ((self.level.wrapping_sub(1) as u32) >> 1).min(3);
            header |= level_flags << 6;
            header += 31 - (header % 31);
            self.status = BUSY_STATE;
            self.put_short_msb(header);
            self.adler = 1;
        }

        if self.trees.pending_len != self.trees.pending_out {
            wrote += self.flush_pending(output, wrote);
            if wrote == output.len() {
                self.last_flush = -1;
                return (Z_OK, self.input_at, wrote);
            }
        } else if input.is_empty() && flush <= old_flush && flush != Z_FINISH {
            return (Z_BUF_ERROR, 0, 0);
        }

        if self.status == FINISH_STATE && !input.is_empty() && self.input_at == 0 {
            return (Z_BUF_ERROR, 0, wrote);
        }

        if self.input_at < self.input_len
            || self.lookahead != 0
            || (flush != Z_NO_FLUSH && self.status != FINISH_STATE)
        {
            let state = if CONFIG[self.level as usize].stored {
                self.deflate_stored(flush, input, output, &mut wrote)
            } else if CONFIG[self.level as usize].slow {
                self.deflate_slow(flush, input, output, &mut wrote)
            } else {
                self.deflate_fast(flush, input, output, &mut wrote)
            };
            if state == BlockState::FinishStarted || state == BlockState::FinishDone {
                self.status = FINISH_STATE;
            }
            if state == BlockState::NeedMore || state == BlockState::FinishStarted {
                if wrote == output.len() {
                    self.last_flush = -1;
                }
                return (Z_OK, self.input_at, wrote);
            }
            if state == BlockState::BlockDone {
                if flush == Z_PARTIAL_FLUSH {
                    self.trees.align(&self.statics);
                } else if flush == Z_PACKET_FLUSH {
                    self.trees.stored_type_only();
                } else {
                    self.trees.stored_block(&[], 0, false);
                    if flush == Z_FULL_FLUSH {
                        self.head[..self.hash_size as usize].fill(0);
                    }
                }
                wrote += self.flush_pending(output, wrote);
                if wrote == output.len() {
                    self.last_flush = -1;
                    return (Z_OK, self.input_at, wrote);
                }
            }
        }

        if flush != Z_FINISH {
            return (Z_OK, self.input_at, wrote);
        }
        if self.noheader == 0 {
            let adler = self.adler;
            self.put_short_msb(adler >> 16);
            self.put_short_msb(adler & 0xffff);
        }
        wrote += self.flush_pending(output, wrote);
        if self.noheader == 0 {
            self.noheader = -1;
        }
        if self.trees.pending_len == self.trees.pending_out {
            (Z_STREAM_END, self.input_at, wrote)
        } else {
            (Z_OK, self.input_at, wrote)
        }
    }

    fn put_short_msb(&mut self, value: u32) {
        self.trees.pending[self.trees.pending_len] = (value >> 8) as u8;
        self.trees.pending_len += 1;
        self.trees.pending[self.trees.pending_len] = (value & 0xff) as u8;
        self.trees.pending_len += 1;
    }

    fn flush_pending(&mut self, output: &mut [u8], wrote: usize) -> usize {
        self.trees.bi_flush();
        let avail = self.trees.pending_len - self.trees.pending_out;
        let room = output.len() - wrote;
        let len = avail.min(room);
        if len == 0 {
            return 0;
        }
        output[wrote..wrote + len].copy_from_slice(
            &self.trees.pending[self.trees.pending_out..self.trees.pending_out + len],
        );
        self.trees.pending_out += len;
        self.total_out += len as u64;
        if self.trees.pending_out == self.trees.pending_len {
            self.trees.pending_out = 0;
            self.trees.pending_len = 0;
        }
        len
    }

    fn read_buf(&mut self, input: &[u8], dest: usize, size: usize) -> usize {
        let len = (self.input_len - self.input_at).min(size);
        if len == 0 {
            return 0;
        }
        if self.noheader == 0 {
            self.adler = zlib_adler32(self.adler, &input[self.input_at..self.input_at + len]);
        }
        self.window[dest..dest + len].copy_from_slice(&input[self.input_at..self.input_at + len]);
        self.input_at += len;
        self.total_in += len as u64;
        len
    }

    fn lm_init(&mut self) {
        self.head[..self.hash_size as usize].fill(0);
        let cfg = &CONFIG[self.level as usize];
        self.max_lazy_match = cfg.lazy;
        self.good_match = cfg.good;
        self.nice_match = cfg.nice as i32;
        self.max_chain_length = cfg.chain;
        self.strstart = 0;
        self.block_start = 0;
        self.lookahead = 0;
        self.match_length = MIN_MATCH - 1;
        self.prev_length = MIN_MATCH - 1;
        self.match_available = false;
        self.ins_h = 0;
    }

    fn update_hash(&self, hash: u32, byte: u8) -> u32 {
        ((hash << self.hash_shift) ^ u32::from(byte)) & self.hash_mask
    }

    fn insert_string(&mut self, start: u32, hash: &mut u32) -> u16 {
        *hash = self.update_hash(*hash, self.window[(start + MIN_MATCH - 1) as usize]);
        let head = self.head[*hash as usize];
        self.prev[(start & self.w_mask) as usize] = head;
        self.head[*hash as usize] = start as u16;
        head
    }

    fn max_dist(&self) -> u32 {
        self.w_size - MIN_LOOKAHEAD
    }

    fn longest_match(&mut self, mut cur_match: u32) -> u32 {
        let mut chain = self.max_chain_length;
        let scan0 = self.strstart as usize;
        let mut best = self.prev_length as i32;
        let mut nice = self.nice_match;
        let limit = if self.strstart > self.max_dist() {
            self.strstart - self.max_dist()
        } else {
            0
        };
        let strend = scan0 + MAX_MATCH as usize;
        let mut scan_end1 = self.window[scan0 + best as usize - 1];
        let mut scan_end = self.window[scan0 + best as usize];
        if self.prev_length >= self.good_match {
            chain >>= 2;
        }
        if nice as u32 > self.lookahead {
            nice = self.lookahead as i32;
        }
        loop {
            let match0 = cur_match as usize;
            if self.window[match0 + best as usize] != scan_end
                || self.window[match0 + best as usize - 1] != scan_end1
                || self.window[match0] != self.window[scan0]
                || self.window[match0 + 1] != self.window[scan0 + 1]
            {
                cur_match = u32::from(self.prev[(cur_match & self.w_mask) as usize]);
                if cur_match > limit && chain > 1 {
                    chain -= 1;
                    continue;
                }
                break;
            }
            let mut scan = scan0 + 2;
            let mut matched = match0 + 2;
            loop {
                scan += 1;
                matched += 1;
                if self.window[scan] != self.window[matched] {
                    break;
                }
                scan += 1;
                matched += 1;
                if self.window[scan] != self.window[matched] {
                    break;
                }
                scan += 1;
                matched += 1;
                if self.window[scan] != self.window[matched] {
                    break;
                }
                scan += 1;
                matched += 1;
                if self.window[scan] != self.window[matched] {
                    break;
                }
                scan += 1;
                matched += 1;
                if self.window[scan] != self.window[matched] {
                    break;
                }
                scan += 1;
                matched += 1;
                if self.window[scan] != self.window[matched] {
                    break;
                }
                scan += 1;
                matched += 1;
                if self.window[scan] != self.window[matched] {
                    break;
                }
                scan += 1;
                matched += 1;
                if self.window[scan] != self.window[matched] || scan >= strend {
                    break;
                }
            }
            let len = MAX_MATCH as i32 - (strend as i32 - scan as i32);
            if len > best {
                self.match_start = cur_match;
                best = len;
                if len >= nice {
                    break;
                }
                scan_end1 = self.window[scan0 + best as usize - 1];
                scan_end = self.window[scan0 + best as usize];
            }
            cur_match = u32::from(self.prev[(cur_match & self.w_mask) as usize]);
            if cur_match > limit && chain > 1 {
                chain -= 1;
            } else {
                break;
            }
        }
        if best as u32 <= self.lookahead {
            best as u32
        } else {
            self.lookahead
        }
    }

    fn fill_window(&mut self, input: &[u8]) {
        let wsize = self.w_size;
        loop {
            let mut more = 2 * wsize - self.lookahead - self.strstart;
            if more == 0 && self.strstart == 0 && self.lookahead == 0 {
                more = wsize;
            } else if self.strstart >= wsize + self.max_dist() {
                self.window
                    .copy_within(wsize as usize..(2 * wsize) as usize, 0);
                self.match_start -= wsize;
                self.strstart -= wsize;
                self.block_start -= i64::from(wsize);
                for slot in &mut self.head[..self.hash_size as usize] {
                    *slot = if u32::from(*slot) >= wsize {
                        *slot - wsize as u16
                    } else {
                        NIL
                    };
                }
                for slot in &mut self.prev[..wsize as usize] {
                    *slot = if u32::from(*slot) >= wsize {
                        *slot - wsize as u16
                    } else {
                        NIL
                    };
                }
                more += wsize;
            }
            if self.input_at >= self.input_len {
                return;
            }
            let dest = (self.strstart + self.lookahead) as usize;
            let n = self.read_buf(input, dest, more as usize);
            self.lookahead += n as u32;
            if self.lookahead >= MIN_MATCH {
                let mut hash = u32::from(self.window[self.strstart as usize]);
                hash = self.update_hash(hash, self.window[self.strstart as usize + 1]);
                self.ins_h = hash;
            }
            if self.lookahead >= MIN_LOOKAHEAD || self.input_at >= self.input_len {
                break;
            }
        }
    }

    fn flush_block(&mut self, eof: bool, output: &mut [u8], wrote: &mut usize) -> bool {
        let buf = if self.block_start >= 0 {
            let start = self.block_start as usize;
            let len = (i64::from(self.strstart) - self.block_start) as usize;
            Some((start, len))
        } else {
            None
        };
        let stored_len = (i64::from(self.strstart) - self.block_start) as u32;
        let mut data_type = self.data_type as u8;
        if let Some((start, len)) = buf {
            let window = self.window;
            self.trees.flush_block(
                Some(&window[start..start + len]),
                stored_len,
                eof,
                &self.statics,
                self.level,
                &mut data_type,
            );
        } else {
            self.trees.flush_block(
                None,
                stored_len,
                eof,
                &self.statics,
                self.level,
                &mut data_type,
            );
        }
        self.data_type = i32::from(data_type);
        self.block_start = i64::from(self.strstart);
        *wrote += self.flush_pending(output, *wrote);
        *wrote == output.len()
    }

    fn deflate_stored(
        &mut self,
        flush: i32,
        input: &[u8],
        output: &mut [u8],
        wrote: &mut usize,
    ) -> BlockState {
        let mut max_block = 0xffffu32;
        if max_block > self.trees.pending_size as u32 - 5 {
            max_block = self.trees.pending_size as u32 - 5;
        }
        loop {
            if self.lookahead <= 1 {
                self.fill_window(input);
                if self.lookahead == 0 && flush == Z_NO_FLUSH {
                    return BlockState::NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
            }
            self.strstart += self.lookahead;
            self.lookahead = 0;
            let max_start = self.block_start as u32 + max_block;
            if self.strstart >= max_start {
                self.lookahead = self.strstart - max_start;
                self.strstart = max_start;
                if self.flush_block(false, output, wrote) {
                    return BlockState::NeedMore;
                }
            }
            if self.strstart - self.block_start as u32 >= self.max_dist()
                && self.flush_block(false, output, wrote)
            {
                return BlockState::NeedMore;
            }
        }
        let eof = flush == Z_FINISH;
        if self.flush_block(eof, output, wrote) {
            return if eof {
                BlockState::FinishStarted
            } else {
                BlockState::NeedMore
            };
        }
        if eof {
            BlockState::FinishDone
        } else {
            BlockState::BlockDone
        }
    }

    fn deflate_fast(
        &mut self,
        flush: i32,
        input: &[u8],
        output: &mut [u8],
        wrote: &mut usize,
    ) -> BlockState {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window(input);
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return BlockState::NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0u32;
            if self.lookahead >= MIN_MATCH {
                let mut hash = self.ins_h;
                hash_head = u32::from(self.insert_string(self.strstart, &mut hash));
                self.ins_h = hash;
            }
            if hash_head != 0
                && self.strstart - hash_head <= self.max_dist()
                && self.strategy != Z_HUFFMAN_ONLY
            {
                self.match_length = self.longest_match(hash_head);
            }
            let bflush = if self.match_length >= MIN_MATCH {
                let flush_now = self.trees.tally(
                    self.strstart - self.match_start,
                    self.match_length - MIN_MATCH,
                    &self.statics,
                    self.level,
                    self.strstart,
                    self.block_start,
                );
                self.lookahead -= self.match_length;
                if self.match_length <= self.max_lazy_match && self.lookahead >= MIN_MATCH {
                    self.match_length -= 1;
                    loop {
                        self.strstart += 1;
                        let mut hash = self.ins_h;
                        self.insert_string(self.strstart, &mut hash);
                        self.ins_h = hash;
                        self.match_length -= 1;
                        if self.match_length == 0 {
                            break;
                        }
                    }
                    self.strstart += 1;
                } else {
                    self.strstart += self.match_length;
                    self.match_length = 0;
                    let mut hash = u32::from(self.window[self.strstart as usize]);
                    hash = self.update_hash(hash, self.window[self.strstart as usize + 1]);
                    self.ins_h = hash;
                }
                flush_now
            } else {
                let literal = u32::from(self.window[self.strstart as usize]);
                let flush_now = self.trees.tally(
                    0,
                    literal,
                    &self.statics,
                    self.level,
                    self.strstart,
                    self.block_start,
                );
                self.lookahead -= 1;
                self.strstart += 1;
                flush_now
            };
            if bflush && self.flush_block(false, output, wrote) {
                return BlockState::NeedMore;
            }
        }
        let eof = flush == Z_FINISH;
        if self.flush_block(eof, output, wrote) {
            return if eof {
                BlockState::FinishStarted
            } else {
                BlockState::NeedMore
            };
        }
        if eof {
            BlockState::FinishDone
        } else {
            BlockState::BlockDone
        }
    }

    fn deflate_slow(
        &mut self,
        flush: i32,
        input: &[u8],
        output: &mut [u8],
        wrote: &mut usize,
    ) -> BlockState {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window(input);
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return BlockState::NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0u32;
            if self.lookahead >= MIN_MATCH {
                let mut hash = self.ins_h;
                hash_head = u32::from(self.insert_string(self.strstart, &mut hash));
                self.ins_h = hash;
            }
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH - 1;
            if hash_head != 0
                && self.prev_length < self.max_lazy_match
                && self.strstart - hash_head <= self.max_dist()
            {
                if self.strategy != Z_HUFFMAN_ONLY {
                    self.match_length = self.longest_match(hash_head);
                }
                if self.match_length <= 5
                    && (self.strategy == Z_FILTERED
                        || (self.match_length == MIN_MATCH
                            && self.strstart - self.match_start > TOO_FAR))
                {
                    self.match_length = MIN_MATCH - 1;
                }
            }
            if self.prev_length >= MIN_MATCH && self.match_length <= self.prev_length {
                let max_insert = self.strstart + self.lookahead - MIN_MATCH;
                let bflush = self.trees.tally(
                    self.strstart - 1 - self.prev_match,
                    self.prev_length - MIN_MATCH,
                    &self.statics,
                    self.level,
                    self.strstart,
                    self.block_start,
                );
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        let mut hash = self.ins_h;
                        self.insert_string(self.strstart, &mut hash);
                        self.ins_h = hash;
                    }
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                self.match_available = false;
                self.match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if bflush && self.flush_block(false, output, wrote) {
                    return BlockState::NeedMore;
                }
            } else if self.match_available {
                let literal = u32::from(self.window[self.strstart as usize - 1]);
                if self.trees.tally(
                    0,
                    literal,
                    &self.statics,
                    self.level,
                    self.strstart,
                    self.block_start,
                ) {
                    let _ = self.flush_block(false, output, wrote);
                }
                self.strstart += 1;
                self.lookahead -= 1;
                if *wrote == output.len() {
                    return BlockState::NeedMore;
                }
            } else {
                self.match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            let literal = u32::from(self.window[self.strstart as usize - 1]);
            let _ = self.trees.tally(
                0,
                literal,
                &self.statics,
                self.level,
                self.strstart,
                self.block_start,
            );
            self.match_available = false;
        }
        let eof = flush == Z_FINISH;
        if self.flush_block(eof, output, wrote) {
            return if eof {
                BlockState::FinishStarted
            } else {
                BlockState::NeedMore
            };
        }
        if eof {
            BlockState::FinishDone
        } else {
            BlockState::BlockDone
        }
    }
}

impl Default for ZDeflate {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zlib_inflate::{Z_STREAM_END as INFLATE_END, ZInflate};

    const JOIN: &[u8] = b"Join us now and share the software Join us now and share the software ";
    const JOIN_OUT: &[u8] = b"\xf3\xca\xcf\xcc\x53\x28\x2d\x56\xc8\xcb\x2f\x57\x48\xcc\x4b\x51\x28\xce\x48\x2c\x4a\x55\x28\xc9\x48\x55\x28\xce\x4f\x2b\x29\x07\x71\xbc\x08\x2b\x01\x00";
    const DOC: &[u8] = b"This document describes a compression method based on the DEFLATEcompression algorithm.  This document defines the application of the DEFLATE algorithm to the IP Payload Compression Protocol.";
    const DOC_OUT: &[u8] = b"\x5d\x8d\x31\x0e\xc2\x30\x10\x04\xbf\xb2\x2f\xc8\x1f\x10\x04\x09\x89\xc2\x85\x3f\x70\xb1\x2f\xf8\x24\xdb\x67\xd9\x47\xc1\xef\x49\x68\x12\x51\xae\x76\x67\xd6\x27\x19\x88\x1a\xde\x85\xab\x21\xf2\x08\x5d\x16\x1e\x20\x04\x2d\xad\xf3\x18\xa2\x15\x85\x2d\x69\xc4\x42\x83\x23\xb6\x6c\x89\x71\x9b\xef\xcf\x8b\x9f\xcf\x33\xca\x2f\xed\x62\xa9\x4c\x80\xff\x13\xaf\x52\x37\xed\x0e\x52\x6b\x59\x02\xd9\x4e\xe8\x7a\x76\x1d\x02\x98\xfe\x8a\x87\x83\xa3\x4f\x56\x8a\xb8\x9e\x8e\x5c\x57\xd3\xa0\x79\xfa\x02";

    fn compress(input: &[u8]) -> ([u8; 256], usize) {
        let mut stream = ZDeflate::new();
        assert_eq!(
            stream.init2(
                Z_DEFAULT_COMPRESSION,
                Z_DEFLATED,
                -11,
                MAX_MEM_LEVEL,
                Z_DEFAULT_STRATEGY
            ),
            Z_OK
        );
        let mut out = [0u8; 256];
        let (ret, used, wrote) = stream.deflate(input, &mut out, Z_FINISH);
        assert_eq!(ret, Z_STREAM_END);
        assert_eq!(used, input.len());
        (out, wrote)
    }

    #[test]
    fn zlib_deflate_matches_linux_testmgr_vectors() {
        let (out, wrote) = compress(JOIN);
        assert_eq!(&out[..wrote], JOIN_OUT);
        let (out, wrote) = compress(DOC);
        assert_eq!(&out[..wrote], DOC_OUT);

        let mut inflate = ZInflate::new();
        assert_eq!(inflate.init2(-11), Z_OK);
        let mut plain = [0u8; 256];
        let (ret, _, n) = inflate.inflate(&out[..wrote], &mut plain, Z_FINISH);
        assert_eq!(ret, INFLATE_END);
        assert_eq!(&plain[..n], DOC);
    }

    #[test]
    fn zlib_deflate_wrapper_adler32_level0_and_empty_input() {
        // Test zlib-wrapped roundtrip (window_bits = 15) across levels 0, 1, 6, 9 and empty/non-empty inputs.
        for level in [0, 1, 6, 9] {
            for payload in [&b""[..], b"a", JOIN, DOC] {
                let mut def = ZDeflate::new();
                assert_eq!(
                    def.init2(level, Z_DEFLATED, 15, MAX_MEM_LEVEL, Z_DEFAULT_STRATEGY),
                    Z_OK
                );
                let mut comp = [0u8; 512];
                let (ret, used, wrote) = def.deflate(payload, &mut comp, Z_FINISH);
                assert_eq!(
                    ret,
                    Z_STREAM_END,
                    "deflate level={level} len={}",
                    payload.len()
                );
                assert_eq!(used, payload.len());
                // Check valid zlib header (CMF/FLG % 31 == 0) and 4-byte Adler-32 trailer.
                let hdr = (u16::from(comp[0]) << 8) | u16::from(comp[1]);
                assert_eq!(hdr % 31, 0, "bad zlib header for level={level}");
                let expect_adler = zlib_adler32(1, payload).to_be_bytes();
                assert_eq!(
                    &comp[wrote - 4..wrote],
                    &expect_adler,
                    "bad adler32 trailer for level={level} len={}",
                    payload.len()
                );

                let mut inf = ZInflate::new();
                assert_eq!(inf.init2(15), Z_OK);
                let mut plain = [0u8; 512];
                let (iret, iused, iwrote) = inf.inflate(&comp[..wrote], &mut plain, Z_FINISH);
                assert_eq!(
                    iret,
                    INFLATE_END,
                    "inflate level={level} len={}",
                    payload.len()
                );
                assert_eq!(iused, wrote);
                assert_eq!(&plain[..iwrote], payload);
            }
        }
    }
}
