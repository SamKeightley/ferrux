// SPDX-License-Identifier: 0BSD
//! LZMA2 decoder matching Linux `lib/xz/xz_dec_lzma2.c`.

use crate::xz_dec::{XzMode, XzRet};

const RC_SHIFT_BITS: u32 = 8;
const RC_TOP_VALUE: u32 = 1 << 24;
const RC_BIT_MODEL_TOTAL_BITS: u32 = 11;
const RC_BIT_MODEL_TOTAL: u16 = 1 << RC_BIT_MODEL_TOTAL_BITS;
const RC_MOVE_BITS: u32 = 5;
const POS_STATES_MAX: usize = 1 << 4;
const STATES: usize = 12;
const LIT_STATES: u8 = 7;
const LITERAL_CODER_SIZE: usize = 0x300;
const LITERAL_CODERS_MAX: usize = 1 << 4;
const MATCH_LEN_MIN: usize = 2;
const LEN_LOW_SYMBOLS: usize = 1 << 3;
const LEN_MID_SYMBOLS: usize = 1 << 3;
const LEN_HIGH_SYMBOLS: usize = 1 << 8;
const DIST_STATES: usize = 4;
const DIST_SLOTS: usize = 1 << 6;
const DIST_MODEL_START: u32 = 4;
const DIST_MODEL_END: u32 = 14;
const FULL_DISTANCES: usize = 1 << (DIST_MODEL_END / 2);
const ALIGN_SIZE: usize = 1 << 4;
const RC_INIT_BYTES: usize = 5;
const LZMA_IN_REQUIRED: usize = 21;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Control,
    Uncompressed1,
    Uncompressed2,
    Compressed0,
    Compressed1,
    Properties,
    LzmaPrepare,
    LzmaRun,
    Copy,
}

#[derive(Clone, Copy)]
struct LenDec {
    choice: u16,
    choice2: u16,
    low: [[u16; LEN_LOW_SYMBOLS]; POS_STATES_MAX],
    mid: [[u16; LEN_MID_SYMBOLS]; POS_STATES_MAX],
    high: [u16; LEN_HIGH_SYMBOLS],
}

impl LenDec {
    const fn new() -> Self {
        Self {
            choice: 0,
            choice2: 0,
            low: [[0; LEN_LOW_SYMBOLS]; POS_STATES_MAX],
            mid: [[0; LEN_MID_SYMBOLS]; POS_STATES_MAX],
            high: [0; LEN_HIGH_SYMBOLS],
        }
    }

    fn reset(&mut self) {
        self.choice = RC_BIT_MODEL_TOTAL / 2;
        self.choice2 = RC_BIT_MODEL_TOTAL / 2;
        self.low = [[RC_BIT_MODEL_TOTAL / 2; LEN_LOW_SYMBOLS]; POS_STATES_MAX];
        self.mid = [[RC_BIT_MODEL_TOTAL / 2; LEN_MID_SYMBOLS]; POS_STATES_MAX];
        self.high = [RC_BIT_MODEL_TOTAL / 2; LEN_HIGH_SYMBOLS];
    }
}

/// LZMA2 decoder state.
pub struct Lzma2 {
    mode: XzMode,
    dict_size: u32,
    dict_size_max: u32,
    dict_pos: usize,
    dict_start: usize,
    dict_full: usize,
    dict_limit: usize,
    dict_end: usize,
    single_out_base: usize,
    rc_range: u32,
    rc_code: u32,
    rc_init_left: u32,
    rc_in_pos: usize,
    rc_in_limit: usize,
    rc_use_temp: bool,
    seq: Seq,
    next_seq: Seq,
    uncompressed: usize,
    compressed: usize,
    need_dict_reset: bool,
    need_props: bool,
    rep0: u32,
    rep1: u32,
    rep2: u32,
    rep3: u32,
    len: usize,
    state: u8,
    lc: u32,
    literal_pos_mask: u32,
    pos_mask: u32,
    is_match: [[u16; POS_STATES_MAX]; STATES],
    is_rep: [u16; STATES],
    is_rep0: [u16; STATES],
    is_rep1: [u16; STATES],
    is_rep2: [u16; STATES],
    is_rep0_long: [[u16; POS_STATES_MAX]; STATES],
    dist_slot: [[u16; DIST_SLOTS]; DIST_STATES],
    dist_special: [u16; FULL_DISTANCES - DIST_MODEL_END as usize],
    dist_align: [u16; ALIGN_SIZE],
    match_len: LenDec,
    rep_len: LenDec,
    literal: [[u16; LITERAL_CODER_SIZE]; LITERAL_CODERS_MAX],
    temp: [u8; 3 * LZMA_IN_REQUIRED],
    temp_size: usize,
}

impl core::fmt::Debug for Lzma2 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lzma2")
            .field("mode", &self.mode)
            .field("dict_size", &self.dict_size)
            .field("dict_pos", &self.dict_pos)
            .field("uncompressed", &self.uncompressed)
            .field("compressed", &self.compressed)
            .finish_non_exhaustive()
    }
}

impl Lzma2 {
    /// Create an LZMA2 decoder.
    pub fn new(mode: XzMode, dict_max: u32) -> Self {
        Self {
            mode,
            dict_size: 0,
            dict_size_max: dict_max,
            dict_pos: 0,
            dict_start: 0,
            dict_full: 0,
            dict_limit: 0,
            dict_end: 0,
            single_out_base: 0,
            rc_range: 0,
            rc_code: 0,
            rc_init_left: 0,
            rc_in_pos: 0,
            rc_in_limit: 0,
            rc_use_temp: false,
            seq: Seq::Control,
            next_seq: Seq::Control,
            uncompressed: 0,
            compressed: 0,
            need_dict_reset: true,
            need_props: true,
            rep0: 0,
            rep1: 0,
            rep2: 0,
            rep3: 0,
            len: 0,
            state: 0,
            lc: 0,
            literal_pos_mask: 0,
            pos_mask: 0,
            is_match: [[0; POS_STATES_MAX]; STATES],
            is_rep: [0; STATES],
            is_rep0: [0; STATES],
            is_rep1: [0; STATES],
            is_rep2: [0; STATES],
            is_rep0_long: [[0; POS_STATES_MAX]; STATES],
            dist_slot: [[0; DIST_SLOTS]; DIST_STATES],
            dist_special: [0; FULL_DISTANCES - DIST_MODEL_END as usize],
            dist_align: [0; ALIGN_SIZE],
            match_len: LenDec::new(),
            rep_len: LenDec::new(),
            literal: [[0; LITERAL_CODER_SIZE]; LITERAL_CODERS_MAX],
            temp: [0; 3 * LZMA_IN_REQUIRED],
            temp_size: 0,
        }
    }

    /// Linux `xz_dec_lzma2_reset`.
    pub fn reset(&mut self, props: u8) -> XzRet {
        if props > 39 {
            return XzRet::OptionsError;
        }
        self.dict_size = 2 + u32::from(props & 1);
        self.dict_size <<= (props >> 1) + 11;
        if self.mode != XzMode::Single {
            if self.dict_size > self.dict_size_max {
                return XzRet::MemlimitError;
            }
            self.dict_end = self.dict_size as usize;
        }
        self.seq = Seq::Control;
        self.need_dict_reset = true;
        self.temp_size = 0;
        XzRet::Ok
    }

    fn dict_reset(&mut self, out_pos: usize, out_len: usize) {
        if self.mode == XzMode::Single {
            self.single_out_base = out_pos;
            self.dict_end = out_len.saturating_sub(out_pos);
        }
        self.dict_start = 0;
        self.dict_pos = 0;
        self.dict_limit = 0;
        self.dict_full = 0;
    }

    fn dict_get(&self, dist: usize, dict: &[u8]) -> u8 {
        let mut offset = self.dict_pos.wrapping_sub(dist).wrapping_sub(1);
        if dist >= self.dict_pos {
            offset = offset.wrapping_add(self.dict_end);
        }
        if self.dict_full > 0 && offset < dict.len() {
            dict[offset]
        } else {
            0
        }
    }

    fn dict_put(&mut self, byte: u8, dict: &mut [u8]) {
        if self.dict_pos < dict.len() {
            dict[self.dict_pos] = byte;
        }
        self.dict_pos += 1;
        if self.dict_full < self.dict_pos {
            self.dict_full = self.dict_pos;
        }
    }

    fn dict_repeat(&mut self, dict: &mut [u8]) -> bool {
        if self.rep0 as usize >= self.dict_full
            || self.rep0 >= self.dict_size
            || self.dict_end == 0
            || self.dict_end > dict.len()
        {
            return false;
        }
        let mut left = (self.dict_limit - self.dict_pos).min(self.len);
        self.len -= left;
        let mut back = self
            .dict_pos
            .wrapping_sub(self.rep0 as usize)
            .wrapping_sub(1);
        if self.rep0 as usize >= self.dict_pos {
            back = back.wrapping_add(self.dict_end);
        }
        if back >= self.dict_end {
            return false;
        }
        while left > 0 {
            let byte = dict[back];
            dict[self.dict_pos] = byte;
            self.dict_pos += 1;
            back += 1;
            if back == self.dict_end {
                back = 0;
            }
            left -= 1;
        }
        if self.dict_full < self.dict_pos {
            self.dict_full = self.dict_pos;
        }
        true
    }

    fn rc_byte(&self, input: &[u8]) -> u8 {
        if self.rc_use_temp {
            self.temp.get(self.rc_in_pos).copied().unwrap_or(0)
        } else {
            input.get(self.rc_in_pos).copied().unwrap_or(0)
        }
    }

    fn rc_normalize(&mut self, input: &[u8]) {
        if self.rc_range < RC_TOP_VALUE {
            self.rc_range <<= RC_SHIFT_BITS;
            self.rc_code = (self.rc_code << RC_SHIFT_BITS) | u32::from(self.rc_byte(input));
            self.rc_in_pos += 1;
        }
    }

    fn rc_bit(&mut self, prob: &mut u16, input: &[u8]) -> u32 {
        self.rc_normalize(input);
        let bound = (self.rc_range >> RC_BIT_MODEL_TOTAL_BITS) * u32::from(*prob);
        if self.rc_code < bound {
            self.rc_range = bound;
            *prob += (RC_BIT_MODEL_TOTAL - *prob) >> RC_MOVE_BITS;
            0
        } else {
            self.rc_range -= bound;
            self.rc_code -= bound;
            *prob -= *prob >> RC_MOVE_BITS;
            1
        }
    }

    fn rc_bittree(&mut self, probs: &mut [u16], limit: u32, input: &[u8]) -> u32 {
        let mut symbol = 1u32;
        loop {
            let bit = self.rc_bit(&mut probs[symbol as usize], input);
            symbol = (symbol << 1) + bit;
            if symbol >= limit {
                return symbol;
            }
        }
    }

    fn rc_bittree_reverse(&mut self, probs: &mut [u16], dest: &mut u32, limit: u32, input: &[u8]) {
        self.rc_bittree_reverse_base(probs, 0, dest, limit, input);
    }

    fn rc_bittree_reverse_base(
        &mut self,
        probs: &mut [u16],
        base: usize,
        dest: &mut u32,
        limit: u32,
        input: &[u8],
    ) {
        let mut symbol = 1u32;
        let mut i = 0u32;
        loop {
            let index = base.wrapping_add(symbol as usize);
            if index >= probs.len() {
                *dest = u32::MAX;
                return;
            }
            if self.rc_bit(&mut probs[index], input) != 0 {
                symbol = (symbol << 1) + 1;
                *dest = dest.wrapping_add(1u32.wrapping_shl(i));
            } else {
                symbol <<= 1;
            }
            i += 1;
            if i >= limit {
                return;
            }
        }
    }

    fn rc_direct(&mut self, dest: &mut u32, mut limit: u32, input: &[u8]) {
        loop {
            self.rc_normalize(input);
            self.rc_range >>= 1;
            self.rc_code = self.rc_code.wrapping_sub(self.rc_range);
            let mask = 0u32.wrapping_sub(self.rc_code >> 31);
            self.rc_code = self.rc_code.wrapping_add(self.rc_range & mask);
            *dest = (*dest << 1).wrapping_add(mask.wrapping_add(1));
            limit -= 1;
            if limit == 0 {
                return;
            }
        }
    }

    fn literal(&mut self, input: &[u8], dict: &mut [u8]) {
        let prev = self.dict_get(0, dict);
        let low = u32::from(prev) >> (8 - self.lc);
        let high = (self.dict_pos as u32 & self.literal_pos_mask) << self.lc;
        let coder = (low + high) as usize;
        let mut symbol = 1u32;
        if self.state < LIT_STATES {
            let mut probs = self.literal[coder];
            symbol = self.rc_bittree(&mut probs, 0x100, input);
            self.literal[coder] = probs;
        } else {
            let mut match_byte = u32::from(self.dict_get(self.rep0 as usize, dict)) << 1;
            let mut offset = 0x100u32;
            loop {
                let match_bit = match_byte & offset;
                match_byte <<= 1;
                let index = (offset + match_bit + symbol) as usize;
                let mut prob = self.literal[coder][index];
                let bit = self.rc_bit(&mut prob, input);
                self.literal[coder][index] = prob;
                if bit != 0 {
                    symbol = (symbol << 1) + 1;
                    offset &= match_bit;
                } else {
                    symbol <<= 1;
                    offset &= !match_bit;
                }
                if symbol >= 0x100 {
                    break;
                }
            }
        }
        self.dict_put(symbol as u8, dict);
        self.state = if self.state <= 3 {
            0
        } else if self.state <= 9 {
            self.state - 3
        } else {
            self.state - 6
        };
    }

    fn decode_len(&mut self, rep: bool, pos_state: usize, input: &[u8]) {
        let choice = if rep {
            self.rep_len.choice
        } else {
            self.match_len.choice
        };
        let mut choice = choice;
        let bit = self.rc_bit(&mut choice, input);
        if rep {
            self.rep_len.choice = choice;
        } else {
            self.match_len.choice = choice;
        }
        let (limit, base, kind) = if bit == 0 {
            (LEN_LOW_SYMBOLS as u32, MATCH_LEN_MIN, 0u8)
        } else {
            let mut choice2 = if rep {
                self.rep_len.choice2
            } else {
                self.match_len.choice2
            };
            let bit2 = self.rc_bit(&mut choice2, input);
            if rep {
                self.rep_len.choice2 = choice2;
            } else {
                self.match_len.choice2 = choice2;
            }
            if bit2 == 0 {
                (LEN_MID_SYMBOLS as u32, MATCH_LEN_MIN + LEN_LOW_SYMBOLS, 1)
            } else {
                (
                    LEN_HIGH_SYMBOLS as u32,
                    MATCH_LEN_MIN + LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS,
                    2,
                )
            }
        };
        let mut probs = [0u16; LEN_HIGH_SYMBOLS];
        let count = limit as usize;
        if kind == 0 {
            let src = if rep {
                &self.rep_len.low[pos_state][..]
            } else {
                &self.match_len.low[pos_state][..]
            };
            probs[..count].copy_from_slice(src);
        } else if kind == 1 {
            let src = if rep {
                &self.rep_len.mid[pos_state][..]
            } else {
                &self.match_len.mid[pos_state][..]
            };
            probs[..count].copy_from_slice(src);
        } else if rep {
            probs.copy_from_slice(&self.rep_len.high);
        } else {
            probs.copy_from_slice(&self.match_len.high);
        }
        let symbol = self.rc_bittree(&mut probs[..count], limit, input);
        if kind == 0 {
            if rep {
                self.rep_len.low[pos_state].copy_from_slice(&probs[..count]);
            } else {
                self.match_len.low[pos_state].copy_from_slice(&probs[..count]);
            }
        } else if kind == 1 {
            if rep {
                self.rep_len.mid[pos_state].copy_from_slice(&probs[..count]);
            } else {
                self.match_len.mid[pos_state].copy_from_slice(&probs[..count]);
            }
        } else if rep {
            self.rep_len.high.copy_from_slice(&probs);
        } else {
            self.match_len.high.copy_from_slice(&probs);
        }
        self.len = base + (symbol - limit) as usize;
    }

    fn match_plain(&mut self, pos_state: usize, input: &[u8]) {
        self.state = if self.state < LIT_STATES { 7 } else { 10 };
        self.rep3 = self.rep2;
        self.rep2 = self.rep1;
        self.rep1 = self.rep0;
        self.decode_len(false, pos_state, input);
        let dist_state = if self.len < DIST_STATES + MATCH_LEN_MIN {
            self.len - MATCH_LEN_MIN
        } else {
            DIST_STATES - 1
        };
        let mut probs = self.dist_slot[dist_state];
        let dist_slot = self.rc_bittree(&mut probs, DIST_SLOTS as u32, input) - DIST_SLOTS as u32;
        self.dist_slot[dist_state] = probs;
        if dist_slot < DIST_MODEL_START {
            self.rep0 = dist_slot;
        } else {
            let limit = (dist_slot >> 1) - 1;
            self.rep0 = 2 + (dist_slot & 1);
            if dist_slot < DIST_MODEL_END {
                self.rep0 <<= limit;
                // Linux indexes `dist_special + rep0 - dist_slot - 1`, and the
                // reverse tree reads from index 1. Slot 4 therefore starts at -1.
                let base = (self.rep0 as usize)
                    .wrapping_sub(dist_slot as usize)
                    .wrapping_sub(1);
                let mut dest = self.rep0;
                let mut special = self.dist_special;
                self.rc_bittree_reverse_base(&mut special, base, &mut dest, limit, input);
                self.dist_special = special;
                self.rep0 = dest;
            } else {
                let mut dest = self.rep0;
                self.rc_direct(&mut dest, limit - 4, input);
                self.rep0 = dest;
                self.rep0 <<= 4;
                let mut align = self.dist_align;
                let mut dest = self.rep0;
                self.rc_bittree_reverse(&mut align, &mut dest, 4, input);
                self.dist_align = align;
                self.rep0 = dest;
            }
        }
    }

    fn match_rep(&mut self, pos_state: usize, input: &[u8]) {
        let mut prob = self.is_rep0[self.state as usize];
        let bit = self.rc_bit(&mut prob, input);
        self.is_rep0[self.state as usize] = prob;
        if bit == 0 {
            let mut prob = self.is_rep0_long[self.state as usize][pos_state];
            let bit = self.rc_bit(&mut prob, input);
            self.is_rep0_long[self.state as usize][pos_state] = prob;
            if bit == 0 {
                self.state = if self.state < LIT_STATES { 9 } else { 11 };
                self.len = 1;
                return;
            }
        } else {
            let mut prob = self.is_rep1[self.state as usize];
            let bit = self.rc_bit(&mut prob, input);
            self.is_rep1[self.state as usize] = prob;
            let tmp = if bit == 0 {
                self.rep1
            } else {
                let mut prob = self.is_rep2[self.state as usize];
                let bit = self.rc_bit(&mut prob, input);
                self.is_rep2[self.state as usize] = prob;
                if bit == 0 {
                    self.rep2
                } else {
                    let tmp = self.rep3;
                    self.rep3 = self.rep2;
                    tmp
                }
            };
            if bit != 0 {
                self.rep2 = self.rep1;
            }
            self.rep1 = self.rep0;
            self.rep0 = tmp;
        }
        self.state = if self.state < LIT_STATES { 8 } else { 11 };
        self.decode_len(true, pos_state, input);
    }

    fn lzma_main(&mut self, input: &[u8], dict: &mut [u8]) -> bool {
        if self.dict_pos < self.dict_limit && self.len > 0 && !self.dict_repeat(dict) {
            return false;
        }
        while self.dict_pos < self.dict_limit && self.rc_in_pos <= self.rc_in_limit {
            let pos_state = self.dict_pos & self.pos_mask as usize;
            let mut prob = self.is_match[self.state as usize][pos_state];
            let bit = self.rc_bit(&mut prob, input);
            self.is_match[self.state as usize][pos_state] = prob;
            if bit == 0 {
                self.literal(input, dict);
            } else {
                let mut prob = self.is_rep[self.state as usize];
                let bit = self.rc_bit(&mut prob, input);
                self.is_rep[self.state as usize] = prob;
                if bit != 0 {
                    self.match_rep(pos_state, input);
                } else {
                    self.match_plain(pos_state, input);
                }
                if !self.dict_repeat(dict) {
                    return false;
                }
            }
        }
        self.rc_normalize(input);
        true
    }

    fn lzma_reset(&mut self) {
        self.state = 0;
        self.rep0 = 0;
        self.rep1 = 0;
        self.rep2 = 0;
        self.rep3 = 0;
        self.len = 0;
        let half = RC_BIT_MODEL_TOTAL / 2;
        self.is_match = [[half; POS_STATES_MAX]; STATES];
        self.is_rep = [half; STATES];
        self.is_rep0 = [half; STATES];
        self.is_rep1 = [half; STATES];
        self.is_rep2 = [half; STATES];
        self.is_rep0_long = [[half; POS_STATES_MAX]; STATES];
        self.dist_slot = [[half; DIST_SLOTS]; DIST_STATES];
        self.dist_special = [half; FULL_DISTANCES - DIST_MODEL_END as usize];
        self.dist_align = [half; ALIGN_SIZE];
        self.match_len.reset();
        self.rep_len.reset();
        self.literal = [[half; LITERAL_CODER_SIZE]; LITERAL_CODERS_MAX];
        self.rc_range = u32::MAX;
        self.rc_code = 0;
        self.rc_init_left = RC_INIT_BYTES as u32;
    }

    fn lzma_props(&mut self, mut props: u8) -> bool {
        if props > (4 * 5 + 4) * 9 + 8 {
            return false;
        }
        self.pos_mask = 0;
        while props >= 9 * 5 {
            props -= 9 * 5;
            self.pos_mask += 1;
        }
        self.pos_mask = (1 << self.pos_mask) - 1;
        self.literal_pos_mask = 0;
        while props >= 9 {
            props -= 9;
            self.literal_pos_mask += 1;
        }
        self.lc = u32::from(props);
        if self.lc + self.literal_pos_mask > 4 {
            return false;
        }
        self.literal_pos_mask = (1 << self.literal_pos_mask) - 1;
        self.lzma_reset();
        true
    }

    fn lzma2_lzma(&mut self, input: &[u8], in_pos: &mut usize, dict: &mut [u8]) -> bool {
        let mut in_avail = input.len() - *in_pos;
        if self.temp_size > 0 || self.compressed == 0 {
            let mut tmp = 2 * LZMA_IN_REQUIRED - self.temp_size;
            if tmp > self.compressed.saturating_sub(self.temp_size) {
                tmp = self.compressed - self.temp_size;
            }
            if tmp > in_avail {
                tmp = in_avail;
            }
            self.temp[self.temp_size..self.temp_size + tmp]
                .copy_from_slice(&input[*in_pos..*in_pos + tmp]);
            if self.temp_size + tmp == self.compressed {
                self.temp[self.temp_size + tmp..].fill(0);
                self.rc_in_limit = self.temp_size + tmp;
            } else if self.temp_size + tmp < LZMA_IN_REQUIRED {
                self.temp_size += tmp;
                *in_pos += tmp;
                return true;
            } else {
                self.rc_in_limit = self.temp_size + tmp - LZMA_IN_REQUIRED;
            }
            self.rc_use_temp = true;
            self.rc_in_pos = 0;
            if !self.lzma_main(input, dict) || self.rc_in_pos > self.temp_size + tmp {
                return false;
            }
            self.compressed -= self.rc_in_pos;
            if self.rc_in_pos < self.temp_size {
                self.temp.copy_within(self.rc_in_pos..self.temp_size, 0);
                self.temp_size -= self.rc_in_pos;
                return true;
            }
            *in_pos += self.rc_in_pos - self.temp_size;
            self.temp_size = 0;
        }
        in_avail = input.len() - *in_pos;
        if in_avail >= LZMA_IN_REQUIRED {
            self.rc_use_temp = false;
            self.rc_in_pos = *in_pos;
            if in_avail >= self.compressed + LZMA_IN_REQUIRED {
                self.rc_in_limit = *in_pos + self.compressed;
            } else {
                self.rc_in_limit = input.len() - LZMA_IN_REQUIRED;
            }
            if !self.lzma_main(input, dict) {
                return false;
            }
            in_avail = self.rc_in_pos - *in_pos;
            if in_avail > self.compressed {
                return false;
            }
            self.compressed -= in_avail;
            *in_pos = self.rc_in_pos;
        }
        in_avail = input.len() - *in_pos;
        if in_avail < LZMA_IN_REQUIRED {
            if in_avail > self.compressed {
                in_avail = self.compressed;
            }
            self.temp[..in_avail].copy_from_slice(&input[*in_pos..*in_pos + in_avail]);
            self.temp_size = in_avail;
            *in_pos += in_avail;
        }
        true
    }

    /// Linux `xz_dec_lzma2_run`.
    pub fn run(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        output: &mut [u8],
        out_pos: &mut usize,
        dict_buf: &mut [u8],
    ) -> XzRet {
        if *in_pos > input.len() || *out_pos > output.len() {
            return XzRet::BufError;
        }
        if self.mode != XzMode::Single && (self.dict_end == 0 || dict_buf.len() < self.dict_end) {
            return XzRet::MemlimitError;
        }
        while *in_pos < input.len() || self.seq == Seq::LzmaRun {
            match self.seq {
                Seq::Control => {
                    let tmp = input[*in_pos];
                    *in_pos += 1;
                    if tmp == 0 {
                        return XzRet::StreamEnd;
                    }
                    if tmp >= 0xE0 || tmp == 0x01 {
                        self.need_props = true;
                        self.need_dict_reset = false;
                        self.dict_reset(*out_pos, output.len());
                    } else if self.need_dict_reset {
                        return XzRet::DataError;
                    }
                    if tmp >= 0x80 {
                        self.uncompressed = usize::from(tmp & 0x1F) << 16;
                        self.seq = Seq::Uncompressed1;
                        if tmp >= 0xC0 {
                            self.need_props = false;
                            self.next_seq = Seq::Properties;
                        } else if self.need_props {
                            return XzRet::DataError;
                        } else {
                            self.next_seq = Seq::LzmaPrepare;
                            if tmp >= 0xA0 {
                                self.lzma_reset();
                            }
                        }
                    } else {
                        if tmp > 0x02 {
                            return XzRet::DataError;
                        }
                        self.seq = Seq::Compressed0;
                        self.next_seq = Seq::Copy;
                    }
                }
                Seq::Uncompressed1 => {
                    self.uncompressed += usize::from(input[*in_pos]) << 8;
                    *in_pos += 1;
                    self.seq = Seq::Uncompressed2;
                }
                Seq::Uncompressed2 => {
                    self.uncompressed += usize::from(input[*in_pos]) + 1;
                    *in_pos += 1;
                    self.seq = Seq::Compressed0;
                }
                Seq::Compressed0 => {
                    self.compressed = usize::from(input[*in_pos]) << 8;
                    *in_pos += 1;
                    self.seq = Seq::Compressed1;
                }
                Seq::Compressed1 => {
                    self.compressed += usize::from(input[*in_pos]) + 1;
                    *in_pos += 1;
                    self.seq = self.next_seq;
                }
                Seq::Properties => {
                    if !self.lzma_props(input[*in_pos]) {
                        return XzRet::DataError;
                    }
                    *in_pos += 1;
                    self.seq = Seq::LzmaPrepare;
                }
                Seq::LzmaPrepare => {
                    if self.compressed < RC_INIT_BYTES {
                        return XzRet::DataError;
                    }
                    while self.rc_init_left > 0 {
                        if *in_pos == input.len() {
                            return XzRet::Ok;
                        }
                        let byte = input[*in_pos];
                        if self.rc_init_left == RC_INIT_BYTES as u32 && byte != 0 {
                            return XzRet::DataError;
                        }
                        self.rc_code = (self.rc_code << 8) + u32::from(byte);
                        *in_pos += 1;
                        self.rc_init_left -= 1;
                    }
                    self.compressed -= RC_INIT_BYTES;
                    self.seq = Seq::LzmaRun;
                }
                Seq::LzmaRun => {
                    let out_max = (output.len() - *out_pos).min(self.uncompressed);
                    if self.dict_end - self.dict_pos <= out_max {
                        self.dict_limit = self.dict_end;
                    } else {
                        self.dict_limit = self.dict_pos + out_max;
                    }
                    if self.mode == XzMode::Single {
                        if self.single_out_base > output.len() {
                            return XzRet::BufError;
                        }
                        if !self.lzma2_lzma(input, in_pos, &mut output[self.single_out_base..]) {
                            return XzRet::DataError;
                        }
                        let copy = self.dict_pos - self.dict_start;
                        self.dict_start = self.dict_pos;
                        *out_pos += copy;
                        self.uncompressed -= copy;
                    } else {
                        if !self.lzma2_lzma(input, in_pos, dict_buf) {
                            return XzRet::DataError;
                        }
                        let flushed = {
                            let copy = self.dict_pos - self.dict_start;
                            output[*out_pos..*out_pos + copy].copy_from_slice(
                                &dict_buf[self.dict_start..self.dict_start + copy],
                            );
                            if self.dict_pos == self.dict_end {
                                self.dict_pos = 0;
                            }
                            self.dict_start = self.dict_pos;
                            *out_pos += copy;
                            copy
                        };
                        self.uncompressed -= flushed;
                    }
                    if self.uncompressed == 0 {
                        if self.compressed > 0 || self.len > 0 || self.rc_code != 0 {
                            return XzRet::DataError;
                        }
                        self.rc_range = u32::MAX;
                        self.rc_code = 0;
                        self.rc_init_left = RC_INIT_BYTES as u32;
                        self.seq = Seq::Control;
                    } else if *out_pos == output.len()
                        || (*in_pos == input.len() && self.temp_size < self.compressed)
                    {
                        return XzRet::Ok;
                    }
                }
                Seq::Copy => {
                    self.copy_uncompressed(input, in_pos, output, out_pos, dict_buf);
                    if self.compressed > 0 {
                        return XzRet::Ok;
                    }
                    self.seq = Seq::Control;
                }
            }
        }
        XzRet::Ok
    }

    fn copy_uncompressed(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        output: &mut [u8],
        out_pos: &mut usize,
        dict_buf: &mut [u8],
    ) {
        while self.compressed > 0 && *in_pos < input.len() && *out_pos < output.len() {
            let mut copy = (input.len() - *in_pos).min(output.len() - *out_pos);
            copy = copy.min(self.dict_end - self.dict_pos).min(self.compressed);
            self.compressed -= copy;
            if self.mode == XzMode::Single {
                output[*out_pos..*out_pos + copy].copy_from_slice(&input[*in_pos..*in_pos + copy]);
                self.dict_pos += copy;
                if self.dict_full < self.dict_pos {
                    self.dict_full = self.dict_pos;
                }
            } else {
                dict_buf[self.dict_pos..self.dict_pos + copy]
                    .copy_from_slice(&input[*in_pos..*in_pos + copy]);
                self.dict_pos += copy;
                if self.dict_full < self.dict_pos {
                    self.dict_full = self.dict_pos;
                }
                if self.dict_pos == self.dict_end {
                    self.dict_pos = 0;
                }
                output[*out_pos..*out_pos + copy].copy_from_slice(&input[*in_pos..*in_pos + copy]);
            }
            self.dict_start = self.dict_pos;
            *out_pos += copy;
            *in_pos += copy;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzma2_dict_repeat_wraps_around_without_underflow() {
        let mut lz = Lzma2::new(XzMode::Prealloc, 4096);
        assert_eq!(lz.reset(0), XzRet::Ok);
        let mut dict = [0u8; 4096];
        dict[4093] = b'W';
        dict[4094] = b'X';
        dict[4095] = b'Y';
        dict[0] = b'Z';
        dict[1] = b'!';
        lz.dict_pos = 2;
        lz.dict_full = 4096;
        lz.dict_limit = 8;
        lz.rep0 = 4; // distance 5 -> starts at 4093, wraps across 4096 to 0
        lz.len = 5;
        assert!(lz.dict_repeat(&mut dict));
        assert_eq!(&dict[2..7], b"WXYZ!");
        assert_eq!(lz.len, 0);
    }

    #[test]
    fn lzma2_prealloc_rejects_short_dict_buf_and_tracks_uncompressed_wrap() {
        let mut lz = Lzma2::new(XzMode::Prealloc, 4096);
        assert_eq!(lz.reset(0), XzRet::Ok);
        let mut short_dict = [0u8; 16];
        let mut out = [0u8; 16];
        let mut in_pos = 0;
        let mut out_pos = 0;
        assert_eq!(
            lz.run(
                &[0x00],
                &mut in_pos,
                &mut out,
                &mut out_pos,
                &mut short_dict
            ),
            XzRet::MemlimitError
        );

        // Uncompressed chunk ending exactly at dict_end must set dict_full = dict_end before wrapping.
        let mut full_dict = [0u8; 4096];
        lz.dict_pos = 4092;
        lz.dict_start = 4092;
        lz.dict_full = 4092;
        lz.compressed = 4;
        let src = *b"ABCD";
        in_pos = 0;
        out_pos = 0;
        lz.copy_uncompressed(&src, &mut in_pos, &mut out, &mut out_pos, &mut full_dict);
        assert_eq!(out_pos, 4);
        assert_eq!(&out[..4], b"ABCD");
        assert_eq!(lz.dict_pos, 0);
        assert_eq!(lz.dict_full, 4096);
    }
}
