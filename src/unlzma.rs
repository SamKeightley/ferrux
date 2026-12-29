// SPDX-License-Identifier: LGPL-2.1-or-later
//! LZMA decompression matching Linux `lib/decompress_unlzma.c`.
//!
//! `unlzma` decodes an LZMA-alone stream into `output` and returns the number
//! of bytes written. `probs` holds the probability model named by the header.

const TOP_BITS: u32 = 24;
const MOVE_BITS: u32 = 5;
const MODEL_BITS: u32 = 11;
const MODEL_TOTAL: u16 = 1 << MODEL_BITS;

const POS_BITS_MAX: u32 = 4;
const LEN_LOW_BITS: u32 = 3;
const LEN_MID_BITS: u32 = 3;
const LEN_HIGH_BITS: u32 = 8;
const STATES: usize = 12;
const LIT_STATES: i32 = 7;
const LIT_SIZE: usize = 768;
const START_POS_MODEL: i32 = 4;
const END_POS_MODEL: i32 = 14;
const FULL_DISTANCES: usize = 1 << (END_POS_MODEL / 2);
const POS_SLOT_BITS: u32 = 6;
const LEN_TO_POS_STATES: i32 = 4;
const ALIGN_BITS: u32 = 4;
const MATCH_MIN_LEN: i32 = 2;

const IS_MATCH: usize = 0;
const IS_REP: usize = IS_MATCH + (STATES << POS_BITS_MAX);
const IS_REP_G0: usize = IS_REP + STATES;
const IS_REP_G1: usize = IS_REP_G0 + STATES;
const IS_REP_G2: usize = IS_REP_G1 + STATES;
const IS_REP_0_LONG: usize = IS_REP_G2 + STATES;
const POS_SLOT: usize = IS_REP_0_LONG + (STATES << POS_BITS_MAX);
const SPEC_POS: usize = POS_SLOT + ((LEN_TO_POS_STATES as usize) << POS_SLOT_BITS);
const ALIGN: usize = SPEC_POS + FULL_DISTANCES - END_POS_MODEL as usize;
const LEN_CODER: usize = ALIGN + (1 << ALIGN_BITS);
const LEN_CHOICE: usize = 0;
const LEN_CHOICE_2: usize = 1;
const LEN_LOW: usize = 2;
const LEN_MID: usize = LEN_LOW + (1 << (POS_BITS_MAX + LEN_LOW_BITS));
const LEN_HIGH: usize = LEN_MID + (1 << (POS_BITS_MAX + LEN_MID_BITS));
const LEN_PROBS: usize = LEN_HIGH + (1 << LEN_HIGH_BITS);
const REP_LEN_CODER: usize = LEN_CODER + LEN_PROBS;
const LITERAL: usize = REP_LEN_CODER + LEN_PROBS;

/// Probability slots needed for the properties byte `props`.
pub fn unlzma_probs_needed(props: u8) -> usize {
    let (lc, lp, _) = split_props(props);
    LITERAL + (LIT_SIZE << (lc + lp))
}

/// Linux `unlzma` for an in-memory LZMA-alone stream.
pub fn unlzma(input: &[u8], output: &mut [u8], probs: &mut [u16]) -> Result<usize, i32> {
    if input.len() < 13 {
        return Err(-1);
    }
    let props = input[0];
    if props >= 9 * 5 * 5 {
        return Err(-1);
    }
    let (lc, lp, pb) = split_props(props);
    let mut dict_size = read_le32(input, 1);
    let dst_size = read_le64(input, 5);
    if dict_size == 0 {
        dict_size = 1;
    }
    let needed = unlzma_probs_needed(props);
    if probs.len() < needed {
        return Err(-1);
    }
    let mut i = 0usize;
    while i < needed {
        probs[i] = MODEL_TOTAL >> 1;
        i += 1;
    }
    let mut rc = Range {
        input,
        pos: 13,
        code: 0,
        range: 0xffff_ffff,
        bound: 0,
    };
    rc.init_code()?;
    let mut state = State {
        state: 0,
        rep: [1, 1, 1, 1],
    };
    let mut written = 0usize;
    let mut previous = 0u8;
    let pos_mask = (1u32 << pb) - 1;
    let lit_mask = (1u32 << lp) - 1;
    while (written as u64) < dst_size {
        let pos_state = (written as u32) & pos_mask;
        let prob = IS_MATCH + ((state.state as usize) << POS_BITS_MAX) + pos_state as usize;
        if rc.is_bit_0(&mut probs[prob])? {
            rc.update_bit_0(&mut probs[prob]);
            let mut ctx = Decode {
                rc: &mut rc,
                probs,
                state: &mut state,
                output,
                written: &mut written,
            };
            previous = decode_literal(&mut ctx, previous, lc, lit_mask)?;
        } else {
            rc.update_bit_1(&mut probs[prob]);
            let mut ctx = Decode {
                rc: &mut rc,
                probs,
                state: &mut state,
                output,
                written: &mut written,
            };
            decode_match(&mut ctx, &mut previous, pos_state, dict_size, dst_size)?;
            if state.rep[0] == 0 {
                break;
            }
        }
    }
    Ok(written)
}

struct Range<'a> {
    input: &'a [u8],
    pos: usize,
    code: u32,
    range: u32,
    bound: u32,
}

struct State {
    state: i32,
    rep: [u32; 4],
}

fn split_props(props: u8) -> (u32, u32, u32) {
    let mut value = u32::from(props);
    let lc = value % 9;
    value /= 9;
    let lp = value % 5;
    let pb = value / 5;
    (lc, lp, pb)
}

fn read_le32(input: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
}

fn read_le64(input: &[u8], pos: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&input[pos..pos + 8]);
    u64::from_le_bytes(bytes)
}

impl Range<'_> {
    fn next_byte(&mut self) -> Result<u8, i32> {
        let byte = *self.input.get(self.pos).ok_or(-1)?;
        self.pos += 1;
        Ok(byte)
    }

    fn init_code(&mut self) -> Result<(), i32> {
        let mut i = 0;
        while i < 5 {
            self.code = (self.code << 8) | u32::from(self.next_byte()?);
            i += 1;
        }
        Ok(())
    }

    fn normalize(&mut self) -> Result<(), i32> {
        if self.range < (1 << TOP_BITS) {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(self.next_byte()?);
        }
        Ok(())
    }

    fn is_bit_0(&mut self, prob: &mut u16) -> Result<bool, i32> {
        self.normalize()?;
        self.bound = u32::from(*prob) * (self.range >> MODEL_BITS);
        Ok(self.code < self.bound)
    }

    fn update_bit_0(&mut self, prob: &mut u16) {
        self.range = self.bound;
        *prob += (MODEL_TOTAL - *prob) >> MOVE_BITS;
    }

    fn update_bit_1(&mut self, prob: &mut u16) {
        self.range -= self.bound;
        self.code -= self.bound;
        *prob -= *prob >> MOVE_BITS;
    }

    fn get_bit(&mut self, prob: &mut u16, symbol: &mut i32) -> Result<i32, i32> {
        if self.is_bit_0(prob)? {
            self.update_bit_0(prob);
            *symbol *= 2;
            Ok(0)
        } else {
            self.update_bit_1(prob);
            *symbol = *symbol * 2 + 1;
            Ok(1)
        }
    }

    fn direct_bit(&mut self) -> Result<u32, i32> {
        self.normalize()?;
        self.range >>= 1;
        if self.code >= self.range {
            self.code -= self.range;
            Ok(1)
        } else {
            Ok(0)
        }
    }

    fn bit_tree(&mut self, probs: &mut [u16], base: usize, levels: u32) -> Result<i32, i32> {
        let mut symbol = 1i32;
        let mut left = levels;
        while left > 0 {
            let index = base + symbol as usize;
            self.get_bit(&mut probs[index], &mut symbol)?;
            left -= 1;
        }
        Ok(symbol - (1 << levels))
    }
}

struct Decode<'a, 'b> {
    rc: &'a mut Range<'b>,
    probs: &'a mut [u16],
    state: &'a mut State,
    output: &'a mut [u8],
    written: &'a mut usize,
}

fn decode_literal(
    ctx: &mut Decode<'_, '_>,
    previous: u8,
    lc: u32,
    lit_mask: u32,
) -> Result<u8, i32> {
    let lit_state = ((*ctx.written as u32) & lit_mask) << lc;
    let lit_prev = u32::from(previous) >> (8 - lc);
    let base = LITERAL + LIT_SIZE * (lit_state + lit_prev) as usize;
    let mut symbol = 1i32;
    if ctx.state.state >= LIT_STATES {
        let mut match_byte = u16::from(peek(ctx.output, *ctx.written, ctx.state.rep[0])?);
        while symbol < 0x100 {
            match_byte <<= 1;
            let bit = i32::from(match_byte & 0x100);
            let index = base + 0x100 + bit as usize + symbol as usize;
            let got = ctx.rc.get_bit(&mut ctx.probs[index], &mut symbol)?;
            if got == 1 {
                if bit == 0 {
                    break;
                }
            } else if bit != 0 {
                break;
            }
        }
    }
    while symbol < 0x100 {
        ctx.rc
            .get_bit(&mut ctx.probs[base + symbol as usize], &mut symbol)?;
    }
    ctx.state.state = if ctx.state.state < 4 {
        0
    } else if ctx.state.state < 10 {
        ctx.state.state - 3
    } else {
        ctx.state.state - 6
    };
    let byte = symbol as u8;
    write_byte(ctx.output, ctx.written, byte)?;
    Ok(byte)
}

fn decode_match(
    ctx: &mut Decode<'_, '_>,
    previous: &mut u8,
    pos_state: u32,
    dict_size: u32,
    dst_size: u64,
) -> Result<(), i32> {
    let mut len_coder = LEN_CODER;
    let rep_prob = IS_REP + ctx.state.state as usize;
    if ctx.rc.is_bit_0(&mut ctx.probs[rep_prob])? {
        ctx.rc.update_bit_0(&mut ctx.probs[rep_prob]);
        ctx.state.rep[3] = ctx.state.rep[2];
        ctx.state.rep[2] = ctx.state.rep[1];
        ctx.state.rep[1] = ctx.state.rep[0];
        ctx.state.state = if ctx.state.state < LIT_STATES { 0 } else { 3 };
    } else {
        ctx.rc.update_bit_1(&mut ctx.probs[rep_prob]);
        if decode_rep(ctx.rc, ctx.probs, ctx.state, pos_state)? {
            *previous = copy_byte(ctx.output, ctx.written, ctx.state.rep[0])?;
            return Ok(());
        }
        len_coder = REP_LEN_CODER;
    }
    let mut len = decode_len(ctx.rc, ctx.probs, len_coder, pos_state)?;
    if ctx.state.state < 4 {
        ctx.state.state += LIT_STATES;
        decode_distance(ctx.rc, ctx.probs, ctx.state, len)?;
        ctx.state.rep[0] = ctx.state.rep[0].wrapping_add(1);
        if ctx.state.rep[0] == 0 {
            return Ok(());
        }
        if ctx.state.rep[0] > dict_size || ctx.state.rep[0] as usize > *ctx.written {
            return Err(-1);
        }
    }
    len += MATCH_MIN_LEN;
    while len > 0 && (*ctx.written as u64) < dst_size {
        *previous = copy_byte(ctx.output, ctx.written, ctx.state.rep[0])?;
        len -= 1;
    }
    Ok(())
}

/// Returns true when the match is a one-byte repeat of rep0.
fn decode_rep(
    rc: &mut Range<'_>,
    probs: &mut [u16],
    state: &mut State,
    pos_state: u32,
) -> Result<bool, i32> {
    let g0 = IS_REP_G0 + state.state as usize;
    if rc.is_bit_0(&mut probs[g0])? {
        rc.update_bit_0(&mut probs[g0]);
        let long =
            IS_REP_0_LONG + ((state.state as u32) << POS_BITS_MAX) as usize + pos_state as usize;
        if rc.is_bit_0(&mut probs[long])? {
            rc.update_bit_0(&mut probs[long]);
            state.state = if state.state < LIT_STATES { 9 } else { 11 };
            return Ok(true);
        }
        rc.update_bit_1(&mut probs[long]);
    } else {
        rc.update_bit_1(&mut probs[g0]);
        let distance = next_rep(rc, probs, state)?;
        state.rep[0] = distance;
    }
    state.state = if state.state < LIT_STATES { 8 } else { 11 };
    Ok(false)
}

fn next_rep(rc: &mut Range<'_>, probs: &mut [u16], state: &mut State) -> Result<u32, i32> {
    let g1 = IS_REP_G1 + state.state as usize;
    let distance = if rc.is_bit_0(&mut probs[g1])? {
        rc.update_bit_0(&mut probs[g1]);
        state.rep[1]
    } else {
        rc.update_bit_1(&mut probs[g1]);
        let g2 = IS_REP_G2 + state.state as usize;
        let distance = if rc.is_bit_0(&mut probs[g2])? {
            rc.update_bit_0(&mut probs[g2]);
            state.rep[2]
        } else {
            rc.update_bit_1(&mut probs[g2]);
            let distance = state.rep[3];
            state.rep[3] = state.rep[2];
            distance
        };
        state.rep[2] = state.rep[1];
        distance
    };
    state.rep[1] = state.rep[0];
    Ok(distance)
}

fn decode_len(
    rc: &mut Range<'_>,
    probs: &mut [u16],
    coder: usize,
    pos_state: u32,
) -> Result<i32, i32> {
    let choice = coder + LEN_CHOICE;
    if rc.is_bit_0(&mut probs[choice])? {
        rc.update_bit_0(&mut probs[choice]);
        let base = coder + LEN_LOW + ((pos_state << LEN_LOW_BITS) as usize);
        return rc.bit_tree(probs, base, LEN_LOW_BITS);
    }
    rc.update_bit_1(&mut probs[choice]);
    let choice2 = coder + LEN_CHOICE_2;
    if rc.is_bit_0(&mut probs[choice2])? {
        rc.update_bit_0(&mut probs[choice2]);
        let base = coder + LEN_MID + ((pos_state << LEN_MID_BITS) as usize);
        let len = rc.bit_tree(probs, base, LEN_MID_BITS)?;
        return Ok(len + (1 << LEN_LOW_BITS));
    }
    rc.update_bit_1(&mut probs[choice2]);
    let len = rc.bit_tree(probs, coder + LEN_HIGH, LEN_HIGH_BITS)?;
    Ok(len + (1 << LEN_LOW_BITS) + (1 << LEN_MID_BITS))
}

fn decode_distance(
    rc: &mut Range<'_>,
    probs: &mut [u16],
    state: &mut State,
    len: i32,
) -> Result<(), i32> {
    let slot_state = if len < LEN_TO_POS_STATES {
        len
    } else {
        LEN_TO_POS_STATES - 1
    };
    let base = POS_SLOT + ((slot_state as usize) << POS_SLOT_BITS);
    let pos_slot = rc.bit_tree(probs, base, POS_SLOT_BITS)?;
    if pos_slot < START_POS_MODEL {
        state.rep[0] = pos_slot as u32;
        return Ok(());
    }
    let mut bits = (pos_slot >> 1) - 1;
    state.rep[0] = 2 | (pos_slot as u32 & 1);
    let spec = if pos_slot < END_POS_MODEL {
        state.rep[0] <<= bits;
        SPEC_POS + state.rep[0] as usize - pos_slot as usize - 1
    } else {
        bits -= ALIGN_BITS as i32;
        while bits > 0 {
            state.rep[0] = (state.rep[0] << 1) | rc.direct_bit()?;
            bits -= 1;
        }
        state.rep[0] <<= ALIGN_BITS;
        bits = ALIGN_BITS as i32;
        ALIGN
    };
    let mut step = 1u32;
    let mut symbol = 1i32;
    while bits > 0 {
        if rc.get_bit(&mut probs[spec + symbol as usize], &mut symbol)? == 1 {
            state.rep[0] |= step;
        }
        step <<= 1;
        bits -= 1;
    }
    Ok(())
}

fn peek(output: &[u8], written: usize, distance: u32) -> Result<u8, i32> {
    let distance = distance as usize;
    if distance == 0 || distance > written {
        return Err(-1);
    }
    Ok(output[written - distance])
}

fn copy_byte(output: &mut [u8], written: &mut usize, distance: u32) -> Result<u8, i32> {
    let byte = peek(output, *written, distance)?;
    write_byte(output, written, byte)?;
    Ok(byte)
}

fn write_byte(output: &mut [u8], written: &mut usize, byte: u8) -> Result<(), i32> {
    if *written >= output.len() {
        return Err(-1);
    }
    output[*written] = byte;
    *written += 1;
    Ok(())
}

#[cfg(test)]
#[path = "unlzma_tests.rs"]
mod tests;
