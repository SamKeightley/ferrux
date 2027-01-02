// SPDX-License-Identifier: GPL-2.0-only
//! LZO1X compression and safe decompression matching Linux `lib/lzo`.
//!
//! The returned length is the number of bytes written, including on error.
//! Match copies walk forward one byte at a time so overlapping distances work.

/// Linux `LZO_E_OK`.
pub const LZO_E_OK: i32 = 0;
/// Linux `LZO_E_ERROR`.
pub const LZO_E_ERROR: i32 = -1;
/// Linux `LZO_E_INPUT_OVERRUN`.
pub const LZO_E_INPUT_OVERRUN: i32 = -4;
/// Linux `LZO_E_OUTPUT_OVERRUN`.
pub const LZO_E_OUTPUT_OVERRUN: i32 = -5;
/// Linux `LZO_E_LOOKBEHIND_OVERRUN`.
pub const LZO_E_LOOKBEHIND_OVERRUN: i32 = -6;
/// Linux `LZO_E_INPUT_NOT_CONSUMED`.
pub const LZO_E_INPUT_NOT_CONSUMED: i32 = -8;

/// Linux `LZO1X_1_MEM_COMPRESS`.
pub const LZO1X_1_MEM_COMPRESS: usize = 8192 * 2;

const M2_MAX_OFFSET: usize = 0x0800;
const M3_MAX_OFFSET: usize = 0x4000;
const M4_MAX_OFFSET_V0: usize = 0xbfff;
const M4_MAX_OFFSET_V1: usize = 0xbffe;
const M2_MAX_LEN: usize = 8;
const M3_MAX_LEN: usize = 33;
const M4_MAX_LEN: usize = 9;
const M3_MARKER: u8 = 32;
const M4_MARKER: u8 = 16;
const D_BITS: u32 = 13;
const D_SIZE: usize = 1 << D_BITS;
const D_MASK: u32 = (D_SIZE as u32) - 1;
const MAX_ZERO_RUN_LENGTH: usize = 2047 + MIN_ZERO_RUN_LENGTH;
const MIN_ZERO_RUN_LENGTH: usize = 4;
const MAX_255_COUNT: usize = (usize::MAX / 255) - 2;

struct Cursor<'a> {
    input: &'a [u8],
    ip: usize,
    out: &'a mut [u8],
    op: usize,
}

impl Cursor<'_> {
    fn have_ip(&self, n: usize) -> bool {
        self.input.len().saturating_sub(self.ip) >= n
    }

    fn have_op(&self, n: usize) -> bool {
        self.out.len().saturating_sub(self.op) >= n
    }

    fn read_u8(&mut self) -> Option<u8> {
        let byte = *self.input.get(self.ip)?;
        self.ip += 1;
        Some(byte)
    }

    fn read_le16(&mut self) -> Option<usize> {
        if !self.have_ip(2) {
            return None;
        }
        let value = usize::from(self.input[self.ip]) | (usize::from(self.input[self.ip + 1]) << 8);
        self.ip += 2;
        Some(value)
    }
}

fn extend_len(c: &mut Cursor<'_>, t: &mut usize, base: usize) -> Result<(), i32> {
    let ip_last = c.ip;
    loop {
        let Some(byte) = c.input.get(c.ip).copied() else {
            return Err(LZO_E_INPUT_OVERRUN);
        };
        if byte != 0 {
            break;
        }
        c.ip += 1;
        if !c.have_ip(1) {
            return Err(LZO_E_INPUT_OVERRUN);
        }
    }
    let offset = c.ip - ip_last;
    if offset > MAX_255_COUNT {
        return Err(LZO_E_ERROR);
    }
    let Some(extra) = c.read_u8() else {
        return Err(LZO_E_INPUT_OVERRUN);
    };
    let add = offset
        .checked_mul(255)
        .and_then(|v| v.checked_add(base))
        .and_then(|v| v.checked_add(usize::from(extra)))
        .ok_or(LZO_E_ERROR)?;
    *t = t.checked_add(add).ok_or(LZO_E_ERROR)?;
    Ok(())
}

fn copy_literal_run(c: &mut Cursor<'_>, mut t: usize) -> Result<(), i32> {
    if !c.have_op(t) {
        return Err(LZO_E_OUTPUT_OVERRUN);
    }
    let need_ip = t.checked_add(3).ok_or(LZO_E_INPUT_OVERRUN)?;
    if !c.have_ip(need_ip) {
        return Err(LZO_E_INPUT_OVERRUN);
    }
    while t > 0 {
        let Some(byte) = c.read_u8() else {
            return Err(LZO_E_INPUT_OVERRUN);
        };
        c.out[c.op] = byte;
        c.op += 1;
        t -= 1;
    }
    Ok(())
}

fn copy_match(c: &mut Cursor<'_>, m_pos: usize, t: usize) -> Result<(), i32> {
    if m_pos >= c.op {
        return Err(LZO_E_LOOKBEHIND_OVERRUN);
    }
    if !c.have_op(t) {
        return Err(LZO_E_OUTPUT_OVERRUN);
    }
    for src in (m_pos..).take(t) {
        c.out[c.op] = c.out[src];
        c.op += 1;
    }
    Ok(())
}

fn match_next(c: &mut Cursor<'_>, next: usize) -> Result<(), i32> {
    let need_ip = next.checked_add(3).ok_or(LZO_E_INPUT_OVERRUN)?;
    if !c.have_ip(need_ip) {
        return Err(LZO_E_INPUT_OVERRUN);
    }
    if !c.have_op(next) {
        return Err(LZO_E_OUTPUT_OVERRUN);
    }
    for _ in 0..next {
        let Some(byte) = c.read_u8() else {
            return Err(LZO_E_INPUT_OVERRUN);
        };
        c.out[c.op] = byte;
        c.op += 1;
    }
    Ok(())
}

/// Linux `lzo1x_decompress_safe`.
///
/// `dst` length is the output capacity. The second return value is the number
/// of bytes written, including when the first value is an error.
pub fn lzo1x_decompress_safe(src: &[u8], dst: &mut [u8]) -> (i32, usize) {
    let mut c = Cursor {
        input: src,
        ip: 0,
        out: dst,
        op: 0,
    };
    if src.len() < 3 {
        return (LZO_E_INPUT_OVERRUN, 0);
    }

    let bitstream_version = if src.len() >= 5 && src[0] == 17 {
        c.ip = 2;
        src[1]
    } else {
        0
    };

    let mut state = 0usize;
    let mut next;
    let first = c.input[c.ip];
    if first > 17 {
        c.ip += 1;
        let t = usize::from(first) - 17;
        if t < 4 {
            next = t;
            if let Err(err) = match_next(&mut c, next) {
                return (err, c.op);
            }
            state = next;
        } else if let Err(err) = copy_literal_run(&mut c, t) {
            return (err, c.op);
        } else {
            state = 4;
        }
    }

    loop {
        let Some(opcode) = c.read_u8() else {
            return (LZO_E_INPUT_OVERRUN, c.op);
        };
        let mut t = usize::from(opcode);
        let m_pos;
        if t < 16 {
            if state == 0 {
                if t == 0
                    && let Err(err) = extend_len(&mut c, &mut t, 15)
                {
                    return (err, c.op);
                }
                t = match t.checked_add(3) {
                    Some(v) => v,
                    None => return (LZO_E_ERROR, c.op),
                };
                if let Err(err) = copy_literal_run(&mut c, t) {
                    return (err, c.op);
                }
                state = 4;
                continue;
            } else if state != 4 {
                next = t & 3;
                let Some(high) = c.read_u8() else {
                    return (LZO_E_INPUT_OVERRUN, c.op);
                };
                let distance = 1 + (t >> 2) + (usize::from(high) << 2);
                if distance > c.op {
                    return (LZO_E_LOOKBEHIND_OVERRUN, c.op);
                }
                m_pos = c.op - distance;
                if let Err(err) = copy_match(&mut c, m_pos, 2) {
                    return (err, c.op);
                }
            } else {
                next = t & 3;
                let Some(high) = c.read_u8() else {
                    return (LZO_E_INPUT_OVERRUN, c.op);
                };
                let distance = 1 + M2_MAX_OFFSET + (t >> 2) + (usize::from(high) << 2);
                if distance > c.op {
                    return (LZO_E_LOOKBEHIND_OVERRUN, c.op);
                }
                m_pos = c.op - distance;
                t = 3;
                if let Err(err) = copy_match(&mut c, m_pos, t) {
                    return (err, c.op);
                }
            }
        } else if t >= 64 {
            next = t & 3;
            let Some(high) = c.read_u8() else {
                return (LZO_E_INPUT_OVERRUN, c.op);
            };
            let distance = 1 + ((t >> 2) & 7) + (usize::from(high) << 3);
            if distance > c.op {
                return (LZO_E_LOOKBEHIND_OVERRUN, c.op);
            }
            m_pos = c.op - distance;
            t = (t >> 5) + 1;
            if let Err(err) = copy_match(&mut c, m_pos, t) {
                return (err, c.op);
            }
        } else if t >= 32 {
            t = (t & 31) + 2;
            if t == 2 {
                if let Err(err) = extend_len(&mut c, &mut t, 31) {
                    return (err, c.op);
                }
                if !c.have_ip(2) {
                    return (LZO_E_INPUT_OVERRUN, c.op);
                }
            }
            let Some(bits) = c.read_le16() else {
                return (LZO_E_INPUT_OVERRUN, c.op);
            };
            next = bits & 3;
            let distance = 1 + (bits >> 2);
            if distance > c.op {
                return (LZO_E_LOOKBEHIND_OVERRUN, c.op);
            }
            m_pos = c.op - distance;
            if let Err(err) = copy_match(&mut c, m_pos, t) {
                return (err, c.op);
            }
        } else {
            if !c.have_ip(2) {
                return (LZO_E_INPUT_OVERRUN, c.op);
            }
            let bits = usize::from(c.input[c.ip]) | (usize::from(c.input[c.ip + 1]) << 8);
            if (bits & 0xfffc) == 0xfffc && (t & 0xf8) == 0x18 && bitstream_version != 0 {
                if !c.have_ip(3) {
                    return (LZO_E_INPUT_OVERRUN, c.op);
                }
                let extra = c.input[c.ip + 2];
                t = (t & 7) | (usize::from(extra) << 3);
                t += MIN_ZERO_RUN_LENGTH;
                if !c.have_op(t) {
                    return (LZO_E_OUTPUT_OVERRUN, c.op);
                }
                c.out[c.op..c.op + t].fill(0);
                c.op += t;
                next = bits & 3;
                c.ip += 3;
                if let Err(err) = match_next(&mut c, next) {
                    return (err, c.op);
                }
                state = next;
                continue;
            }
            let high = (t & 8) << 11;
            t = (t & 7) + 2;
            let mut bits = bits;
            if t == 2 {
                if let Err(err) = extend_len(&mut c, &mut t, 7) {
                    return (err, c.op);
                }
                if !c.have_ip(2) {
                    return (LZO_E_INPUT_OVERRUN, c.op);
                }
                bits = usize::from(c.input[c.ip]) | (usize::from(c.input[c.ip + 1]) << 8);
            }
            c.ip += 2;
            next = bits & 3;
            let distance_bits = bits >> 2;
            if high + distance_bits == 0 {
                return finish(&c, t);
            }
            let distance = high + distance_bits + 0x4000;
            if distance > c.op {
                return (LZO_E_LOOKBEHIND_OVERRUN, c.op);
            }
            m_pos = c.op - distance;
            if let Err(err) = copy_match(&mut c, m_pos, t) {
                return (err, c.op);
            }
        }

        if let Err(err) = match_next(&mut c, next) {
            return (err, c.op);
        }
        state = next;
    }
}

fn read_le32(src: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([src[at], src[at + 1], src[at + 2], src[at + 3]])
}

fn need_op(op: usize, n: usize, out_len: usize) -> Result<(), i32> {
    if out_len.saturating_sub(op) >= n {
        Ok(())
    } else {
        Err(LZO_E_OUTPUT_OVERRUN)
    }
}

fn copy_bytes(dst: &mut [u8], op: &mut usize, src: &[u8]) -> Result<(), i32> {
    need_op(*op, src.len(), dst.len())?;
    dst[*op..*op + src.len()].copy_from_slice(src);
    *op += src.len();
    Ok(())
}

fn match_len(input: &[u8], ip: usize, match_at: usize, ip_end: usize) -> usize {
    let mut m_len = 4usize;
    if ip + m_len >= input.len()
        || match_at + m_len >= input.len()
        || input[ip + m_len] != input[match_at + m_len]
    {
        return m_len;
    }
    loop {
        for _ in 0..7 {
            m_len += 1;
            if ip + m_len >= input.len()
                || match_at + m_len >= input.len()
                || input[ip + m_len] != input[match_at + m_len]
            {
                return m_len;
            }
        }
        m_len += 1;
        if ip + m_len >= ip_end {
            return m_len;
        }
        if ip + m_len >= input.len()
            || match_at + m_len >= input.len()
            || input[ip + m_len] != input[match_at + m_len]
        {
            return m_len;
        }
    }
}

struct CompressState<'a> {
    out: &'a mut [u8],
    op: usize,
    trailing: usize,
    dict: [u16; D_SIZE],
    state_offset: isize,
    bitstream_version: u8,
}

fn do_compress(
    input: &[u8],
    chunk: usize,
    chunk_len: usize,
    state: &mut CompressState<'_>,
) -> Result<(), i32> {
    let out = &mut *state.out;
    let op = &mut state.op;
    let trailing = &mut state.trailing;
    let dict = &mut state.dict;
    let state_offset = &mut state.state_offset;
    let bitstream_version = state.bitstream_version;
    let in_end = chunk + chunk_len;
    let ip_end = in_end - 20;
    let mut ip = chunk;
    let mut ii = chunk;
    let ti = *trailing;
    ip += 4usize.saturating_sub(ti);

    let mut after_match = false;
    loop {
        let mut run_length = 0usize;
        if !after_match {
            ip += 1 + ((ip - ii) >> 5);
        }
        after_match = false;
        let mut match_at = 0usize;
        loop {
            if ip >= ip_end {
                *trailing = in_end - (ii - *trailing);
                return Ok(());
            }
            let dv = read_le32(input, ip);
            if dv == 0 && bitstream_version != 0 {
                let limit = ip_end.min(ip + MAX_ZERO_RUN_LENGTH + 1);
                let mut ir = ip + 4;
                while ir < limit && input[ir] == 0 {
                    ir += 1;
                }
                run_length = ir - ip;
                if run_length > MAX_ZERO_RUN_LENGTH {
                    run_length = MAX_ZERO_RUN_LENGTH;
                }
                break;
            }
            let hash = ((dv.wrapping_mul(0x1824_429d)) >> (32 - D_BITS)) & D_MASK;
            match_at = chunk + usize::from(dict[hash as usize]);
            dict[hash as usize] = (ip - chunk) as u16;
            if match_at + 4 <= input.len() && dv == read_le32(input, match_at) {
                break;
            }
            ip += 1 + ((ip - ii) >> 5);
        }

        ii -= *trailing;
        *trailing = 0;
        let t = ip - ii;
        if t != 0 {
            if t <= 3 {
                let Some(at) = op.checked_sub(state_offset.unsigned_abs()) else {
                    return Err(LZO_E_ERROR);
                };
                out[at] |= t as u8;
                copy_bytes(out, op, &input[ii..ii + t])?;
            } else if t <= 16 {
                need_op(*op, 1 + t, out.len())?;
                out[*op] = (t - 3) as u8;
                *op += 1;
                copy_bytes(out, op, &input[ii..ii + t])?;
            } else {
                if t <= 18 {
                    need_op(*op, 1, out.len())?;
                    out[*op] = (t - 3) as u8;
                    *op += 1;
                } else {
                    let mut tt = t - 18;
                    need_op(*op, 1, out.len())?;
                    out[*op] = 0;
                    *op += 1;
                    while tt > 255 {
                        tt -= 255;
                        need_op(*op, 1, out.len())?;
                        out[*op] = 0;
                        *op += 1;
                    }
                    need_op(*op, 1, out.len())?;
                    out[*op] = tt as u8;
                    *op += 1;
                }
                copy_bytes(out, op, &input[ii..ii + t])?;
            }
        }

        if run_length != 0 {
            ip += run_length;
            run_length -= MIN_ZERO_RUN_LENGTH;
            need_op(*op, 4, out.len())?;
            let word = ((run_length as u32) << 21) | 0xfffc18 | ((run_length as u32) & 0x7);
            out[*op..*op + 4].copy_from_slice(&word.to_le_bytes());
            *op += 4;
            *state_offset = -3;
            ii = ip;
            continue;
        }

        let mut m_len = match_len(input, ip, match_at, ip_end);
        let mut m_off = ip - match_at;
        ip += m_len;
        if m_len <= M2_MAX_LEN && m_off <= M2_MAX_OFFSET {
            m_off -= 1;
            need_op(*op, 2, out.len())?;
            out[*op] = (((m_len - 1) << 5) | ((m_off & 7) << 2)) as u8;
            out[*op + 1] = (m_off >> 3) as u8;
            *op += 2;
        } else if m_off <= M3_MAX_OFFSET {
            m_off -= 1;
            need_op(*op, 1, out.len())?;
            if m_len <= M3_MAX_LEN {
                out[*op] = M3_MARKER | ((m_len - 2) as u8);
                *op += 1;
            } else {
                m_len -= M3_MAX_LEN;
                out[*op] = M3_MARKER;
                *op += 1;
                while m_len > 255 {
                    m_len -= 255;
                    need_op(*op, 1, out.len())?;
                    out[*op] = 0;
                    *op += 1;
                }
                need_op(*op, 1, out.len())?;
                out[*op] = m_len as u8;
                *op += 1;
            }
            need_op(*op, 2, out.len())?;
            out[*op] = (m_off << 2) as u8;
            out[*op + 1] = (m_off >> 6) as u8;
            *op += 2;
        } else {
            m_off -= 0x4000;
            need_op(*op, 1, out.len())?;
            if m_len <= M4_MAX_LEN {
                out[*op] = M4_MARKER | (((m_off >> 11) & 8) as u8) | ((m_len - 2) as u8);
                *op += 1;
            } else {
                if ((m_off & 0x403f) == 0x403f)
                    && (261..=264).contains(&m_len)
                    && bitstream_version != 0
                {
                    ip -= m_len - 260;
                    m_len = 260;
                }
                m_len -= M4_MAX_LEN;
                out[*op] = M4_MARKER | (((m_off >> 11) & 8) as u8);
                *op += 1;
                while m_len > 255 {
                    need_op(*op, 1, out.len())?;
                    m_len -= 255;
                    out[*op] = 0;
                    *op += 1;
                }
                need_op(*op, 1, out.len())?;
                out[*op] = m_len as u8;
                *op += 1;
            }
            need_op(*op, 2, out.len())?;
            out[*op] = (m_off << 2) as u8;
            out[*op + 1] = (m_off >> 6) as u8;
            *op += 2;
        }
        *state_offset = -2;
        ii = ip;
        after_match = true;
    }
}

fn compress_generic(input: &[u8], out: &mut [u8], bitstream_version: u8) -> (i32, usize) {
    let mut state = CompressState {
        out,
        op: 0,
        trailing: 0,
        dict: [0u16; D_SIZE],
        state_offset: -2,
        bitstream_version,
    };
    let m4_max_offset = if bitstream_version > 0 {
        if need_op(state.op, 2, state.out.len()).is_err() {
            return (LZO_E_OUTPUT_OVERRUN, 0);
        }
        state.out[0] = 17;
        state.out[1] = bitstream_version;
        state.op = 2;
        M4_MAX_OFFSET_V1
    } else {
        M4_MAX_OFFSET_V0
    };
    let data_start = state.op;
    let mut ip = 0usize;
    let mut left = input.len();

    while left > 20 {
        let ll = left.min(m4_max_offset + 1);
        state.dict.fill(0);
        if let Err(err) = do_compress(input, ip, ll, &mut state) {
            return (err, state.op);
        }
        ip += ll;
        left -= ll;
    }
    state.trailing += left;

    if state.trailing > 0 {
        let t = state.trailing;
        let ii = input.len() - t;
        if state.op == data_start && t <= 238 {
            if need_op(state.op, 1, state.out.len()).is_err() {
                return (LZO_E_OUTPUT_OVERRUN, state.op);
            }
            state.out[state.op] = (17 + t) as u8;
            state.op += 1;
        } else if t <= 3 {
            let Some(at) = state.op.checked_sub(state.state_offset.unsigned_abs()) else {
                return (LZO_E_ERROR, state.op);
            };
            state.out[at] |= t as u8;
        } else if t <= 18 {
            if need_op(state.op, 1, state.out.len()).is_err() {
                return (LZO_E_OUTPUT_OVERRUN, state.op);
            }
            state.out[state.op] = (t - 3) as u8;
            state.op += 1;
        } else {
            let mut tt = t - 18;
            if need_op(state.op, 1, state.out.len()).is_err() {
                return (LZO_E_OUTPUT_OVERRUN, state.op);
            }
            state.out[state.op] = 0;
            state.op += 1;
            while tt > 255 {
                tt -= 255;
                if need_op(state.op, 1, state.out.len()).is_err() {
                    return (LZO_E_OUTPUT_OVERRUN, state.op);
                }
                state.out[state.op] = 0;
                state.op += 1;
            }
            if need_op(state.op, 1, state.out.len()).is_err() {
                return (LZO_E_OUTPUT_OVERRUN, state.op);
            }
            state.out[state.op] = tt as u8;
            state.op += 1;
        }
        if copy_bytes(state.out, &mut state.op, &input[ii..ii + t]).is_err() {
            return (LZO_E_OUTPUT_OVERRUN, state.op);
        }
    }

    if need_op(state.op, 3, state.out.len()).is_err() {
        return (LZO_E_OUTPUT_OVERRUN, state.op);
    }
    state.out[state.op] = M4_MARKER | 1;
    state.out[state.op + 1] = 0;
    state.out[state.op + 2] = 0;
    state.op += 3;
    (LZO_E_OK, state.op)
}

/// Linux `lzo1x_1_compress`.
pub fn lzo1x_1_compress(input: &[u8], out: &mut [u8]) -> (i32, usize) {
    compress_generic(input, out, 0)
}

/// Linux `lzorle1x_1_compress`.
pub fn lzorle1x_1_compress(input: &[u8], out: &mut [u8]) -> (i32, usize) {
    compress_generic(input, out, 1)
}

fn finish(c: &Cursor<'_>, t: usize) -> (i32, usize) {
    let code = if t != 3 {
        LZO_E_ERROR
    } else if c.ip == c.input.len() {
        LZO_E_OK
    } else if c.ip < c.input.len() {
        LZO_E_INPUT_NOT_CONSUMED
    } else {
        LZO_E_INPUT_OVERRUN
    };
    (code, c.op)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LZO_JOIN_COMPRESSED: &[u8] = b"\x00\x0dJoin us now and share the softw\x70\x01\x32\x88\x00\x0ce the software \x11\x00\x00";
    const LZO_JOIN_PLAIN: &[u8] =
        b"Join us now and share the software Join us now and share the software ";
    const LZO_DOC_DECOMPRESSED: &[u8] = b"\x00\x2bThis document describes a compression method based on the LZO+\x8c\x00\x0dalgorithm.  This*\x54\x01\x02fines\x94\x06\x05applicatv\x0aof\x88\x02\x60\x09\x27\xf0\x00\x0c used in UBIFS.\x11\x00\x00";
    const LZO_DOC_PLAIN: &[u8] = b"This document describes a compression method based on the LZO compression algorithm.  This document defines the application of the LZO algorithm used in UBIFS.";
    const LZO_JOIN_DECOMPRESSED: &[u8] =
        b"\x00\x0dJoin us now and share the softw\x70\x01\x01Join\x3d\x88\x00\x11\x00\x00";
    const LZORLE_JOIN: &[u8] = b"\x11\x01\x00\x0dJoin us now and share the softw\x70\x01\x32\x88\x00\x0ce the software \x11\x00\x00";
    const LZO_DOC_COMPRESSED: &[u8] = b"\x00\x2cThis document describes a compression method based on the LZO \x2a\x8c\x00\x09algorithm.  \x2e\x54\x01\x03fines t\x06\x05applicatv\x0aof\x88\x02\x60\x09\x27\xf0\x00\x0c used in UBIFS.\x11\x00\x00";
    const LZORLE_DOC: &[u8] = b"\x11\x01\x00\x2cThis document describes a compression method based on the LZO \x2a\x8c\x00\x09algorithm.  \x2e\x54\x01\x03fines t\x06\x05applicatv\x0aof\x88\x02\x60\x09\x27\xf0\x00\x0c used in UBIFS.\x11\x00\x00";

    fn decompress_ok(input: &[u8], expected: &[u8]) {
        let mut out = [0u8; 256];
        let (code, len) = lzo1x_decompress_safe(input, &mut out);
        assert_eq!(code, LZO_E_OK);
        assert_eq!(len, expected.len());
        assert_eq!(&out[..len], expected);
    }

    #[test]
    fn lzo_matches_linux_testmgr_vectors() {
        assert_eq!(LZO_JOIN_PLAIN.len(), 70);
        assert_eq!(LZO_DOC_PLAIN.len(), 159);
        decompress_ok(LZO_JOIN_COMPRESSED, LZO_JOIN_PLAIN);
        decompress_ok(LZO_DOC_COMPRESSED, LZO_DOC_PLAIN);
        decompress_ok(LZO_DOC_DECOMPRESSED, LZO_DOC_PLAIN);
        decompress_ok(LZO_JOIN_DECOMPRESSED, LZO_JOIN_PLAIN);
        decompress_ok(LZORLE_JOIN, LZO_JOIN_PLAIN);
    }

    #[test]
    fn lzo_rejects_truncated_and_short_output() {
        let mut out = [0u8; 70];
        let (code, _) = lzo1x_decompress_safe(&LZO_JOIN_COMPRESSED[..2], &mut out);
        assert_eq!(code, LZO_E_INPUT_OVERRUN);

        let mut short = [0u8; 8];
        let (code, _) = lzo1x_decompress_safe(LZO_JOIN_COMPRESSED, &mut short);
        assert_eq!(code, LZO_E_OUTPUT_OVERRUN);
    }

    #[test]
    fn lzo_compress_matches_linux_testmgr_vectors() {
        let mut out = [0u8; 256];
        let (code, len) = lzo1x_1_compress(LZO_JOIN_PLAIN, &mut out);
        assert_eq!(code, LZO_E_OK);
        assert_eq!(&out[..len], LZO_JOIN_COMPRESSED);

        let (code, len) = lzo1x_1_compress(LZO_DOC_PLAIN, &mut out);
        assert_eq!(code, LZO_E_OK);
        assert_eq!(&out[..len], LZO_DOC_COMPRESSED);

        let (code, len) = lzorle1x_1_compress(LZO_JOIN_PLAIN, &mut out);
        assert_eq!(code, LZO_E_OK);
        assert_eq!(&out[..len], LZORLE_JOIN);

        let (code, len) = lzorle1x_1_compress(LZO_DOC_PLAIN, &mut out);
        assert_eq!(code, LZO_E_OK);
        assert_eq!(&out[..len], LZORLE_DOC);

        let mut round = [0u8; 256];
        let (code, plain_len) = lzo1x_decompress_safe(&out[..len], &mut round);
        assert_eq!(code, LZO_E_OK);
        assert_eq!(&round[..plain_len], LZO_DOC_PLAIN);
    }

    #[test]
    fn lzo_compress_rejects_short_output() {
        let mut short = [0u8; 4];
        let (code, _) = lzo1x_1_compress(LZO_JOIN_PLAIN, &mut short);
        assert_eq!(code, LZO_E_OUTPUT_OVERRUN);
    }

    #[test]
    fn lzo_rejects_malformed_opcodes_without_panicking() {
        let mut out = [0u8; 64];
        // Endless 0x00 length extension without terminator
        let bad1 = [0x00u8; 32];
        assert!(lzo1x_decompress_safe(&bad1, &mut out).0 < 0);
        // Lookbehind overrun: 1 literal byte (0x12 = 17+1), then M2 match dist = 1 + (5 << 3) = 41 > 1
        let bad2 = [0x12, b'a', 0x40, 0x05, 0x11, 0x00, 0x00];
        assert_eq!(
            lzo1x_decompress_safe(&bad2, &mut out).0,
            LZO_E_LOOKBEHIND_OVERRUN
        );
        // M3 extended match truncated before 2-byte offset
        let bad3 = [0x20, 0x01, 0x00];
        assert_eq!(
            lzo1x_decompress_safe(&bad3, &mut out).0,
            LZO_E_INPUT_OVERRUN
        );
        // RLE zero run truncated before extra byte
        let bad4 = [0x11, 0x01, 0x18, 0xfc, 0xff];
        assert_eq!(
            lzo1x_decompress_safe(&bad4, &mut out).0,
            LZO_E_INPUT_OVERRUN
        );
        // Trailing garbage after EOF marker
        let bad5 = [0x11, 0x00, 0x00, 0xff];
        assert_eq!(
            lzo1x_decompress_safe(&bad5, &mut out).0,
            LZO_E_INPUT_NOT_CONSUMED
        );
    }
}
