// SPDX-License-Identifier: GPL-2.0-only
//! LZO1X safe decompression matching Linux `lib/lzo/lzo1x_decompress_safe.c`.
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

const M2_MAX_OFFSET: usize = 0x0800;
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
    *t += (offset << 8) - offset + base + usize::from(extra);
    Ok(())
}

fn copy_literal_run(c: &mut Cursor<'_>, mut t: usize) -> Result<(), i32> {
    if !c.have_op(t) {
        return Err(LZO_E_OUTPUT_OVERRUN);
    }
    if !c.have_ip(t + 3) {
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
    if !c.have_ip(next + 3) {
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
                t += 3;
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
}
