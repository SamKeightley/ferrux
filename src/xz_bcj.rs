// SPDX-License-Identifier: 0BSD
//! Branch/Call/Jump filter decoder matching Linux `lib/xz/xz_dec_bcj.c`.

use crate::xz_dec::{XzMode, XzRet};
use crate::xz_lzma2::Lzma2;

const BCJ_X86: u8 = 4;
const BCJ_POWERPC: u8 = 5;
const BCJ_ARM: u8 = 7;
const BCJ_ARMTHUMB: u8 = 8;
const BCJ_SPARC: u8 = 9;
const BCJ_ARM64: u8 = 10;
const BCJ_RISCV: u8 = 11;

/// Linux `struct xz_dec_bcj`.
#[derive(Debug)]
pub struct XzBcj {
    kind: u8,
    ret: XzRet,
    single_call: bool,
    pos: u32,
    x86_prev_mask: u32,
    filtered: usize,
    size: usize,
    buf: [u8; 16],
}

impl XzBcj {
    /// Linux `xz_dec_bcj_create`.
    pub fn new(mode: XzMode) -> Self {
        Self {
            kind: 0,
            ret: XzRet::Ok,
            single_call: mode == XzMode::Single,
            pos: 0,
            x86_prev_mask: 0,
            filtered: 0,
            size: 0,
            buf: [0; 16],
        }
    }

    /// Linux `xz_dec_bcj_reset`.
    pub fn reset(&mut self, id: u8) -> XzRet {
        match id {
            BCJ_X86 | BCJ_POWERPC | BCJ_ARM | BCJ_ARMTHUMB | BCJ_SPARC | BCJ_ARM64 | BCJ_RISCV => {}
            _ => return XzRet::OptionsError,
        }
        self.kind = id;
        self.ret = XzRet::Ok;
        self.pos = 0;
        self.x86_prev_mask = 0;
        self.filtered = 0;
        self.size = 0;
        XzRet::Ok
    }

    /// Linux `xz_dec_bcj_run`.
    pub fn run(
        &mut self,
        lzma2: &mut Lzma2,
        input: &[u8],
        in_pos: &mut usize,
        output: &mut [u8],
        out_pos: &mut usize,
        dict: &mut [u8],
    ) -> XzRet {
        if self.filtered > 0 {
            self.flush(output, out_pos);
            if self.filtered > 0 {
                return XzRet::Ok;
            }
            if self.ret == XzRet::StreamEnd {
                return XzRet::StreamEnd;
            }
        }

        if self.size < output.len() - *out_pos || self.size == 0 {
            let out_start = *out_pos;
            output[*out_pos..*out_pos + self.size].copy_from_slice(&self.buf[..self.size]);
            *out_pos += self.size;

            self.ret = lzma2.run(input, in_pos, output, out_pos, dict);
            if self.ret != XzRet::StreamEnd && (self.ret != XzRet::Ok || self.single_call) {
                return self.ret;
            }

            let mut filtered_pos = out_start;
            self.apply(output, &mut filtered_pos, *out_pos);

            if self.ret == XzRet::StreamEnd {
                return XzRet::StreamEnd;
            }

            self.size = *out_pos - filtered_pos;
            *out_pos -= self.size;
            self.buf[..self.size].copy_from_slice(&output[*out_pos..*out_pos + self.size]);

            if *out_pos + self.size < output.len() {
                return XzRet::Ok;
            }
        }

        if *out_pos < output.len() {
            let mut temp_pos = self.size;
            self.ret = lzma2.run(input, in_pos, &mut self.buf, &mut temp_pos, dict);
            self.size = temp_pos;
            if self.ret != XzRet::Ok && self.ret != XzRet::StreamEnd {
                return self.ret;
            }

            let mut filtered = self.filtered;
            let size = self.size;
            let mut temp = self.buf;
            self.apply(&mut temp, &mut filtered, size);
            self.buf = temp;
            self.filtered = filtered;

            if self.ret == XzRet::StreamEnd {
                self.filtered = self.size;
            }

            self.flush(output, out_pos);
            if self.filtered > 0 {
                return XzRet::Ok;
            }
        }

        self.ret
    }

    fn flush(&mut self, output: &mut [u8], out_pos: &mut usize) {
        let copy = self.filtered.min(output.len() - *out_pos);
        output[*out_pos..*out_pos + copy].copy_from_slice(&self.buf[..copy]);
        *out_pos += copy;
        self.filtered -= copy;
        self.size -= copy;
        self.buf.copy_within(copy..copy + self.size, 0);
    }

    fn apply(&mut self, buf: &mut [u8], pos: &mut usize, size: usize) {
        let filtered = match self.kind {
            BCJ_X86 => bcj_x86(self, &mut buf[*pos..size]),
            BCJ_POWERPC => bcj_powerpc(self, &mut buf[*pos..size]),
            BCJ_ARM => bcj_arm(self, &mut buf[*pos..size]),
            BCJ_ARMTHUMB => bcj_armthumb(self, &mut buf[*pos..size]),
            BCJ_SPARC => bcj_sparc(self, &mut buf[*pos..size]),
            BCJ_ARM64 => bcj_arm64(self, &mut buf[*pos..size]),
            BCJ_RISCV => bcj_riscv(self, &mut buf[*pos..size]),
            _ => 0,
        };
        *pos += filtered;
        self.pos = self.pos.wrapping_add(filtered as u32);
    }
}

fn bcj_x86_test_msbyte(b: u8) -> bool {
    b == 0x00 || b == 0xFF
}

fn bcj_x86(s: &mut XzBcj, buf: &mut [u8]) -> usize {
    const MASK_TO_ALLOWED_STATUS: [bool; 8] = [true, true, true, false, true, false, false, false];
    const MASK_TO_BIT_NUM: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];

    let size = buf.len();
    if size <= 4 {
        return 0;
    }
    let limit = size - 4;
    let mut i = 0usize;
    let mut prev_pos = usize::MAX;
    let mut prev_mask = s.x86_prev_mask;

    while i < limit {
        if buf[i] & 0xFE != 0xE8 {
            i += 1;
            continue;
        }

        let distance = i.wrapping_sub(prev_pos);
        if distance > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (distance - 1)) & 7;
            if prev_mask != 0 {
                let b = buf[i + 4 - MASK_TO_BIT_NUM[prev_mask as usize] as usize];
                if !MASK_TO_ALLOWED_STATUS[prev_mask as usize] || bcj_x86_test_msbyte(b) {
                    prev_pos = i;
                    prev_mask = (prev_mask << 1) | 1;
                    i += 1;
                    continue;
                }
            }
        }

        prev_pos = i;

        if bcj_x86_test_msbyte(buf[i + 4]) {
            let mut src = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let dest = loop {
                let dest = src.wrapping_sub(s.pos.wrapping_add(i as u32).wrapping_add(5));
                if prev_mask == 0 {
                    break dest;
                }
                let j = MASK_TO_BIT_NUM[prev_mask as usize] * 8;
                let b = (dest >> (24 - j)) as u8;
                if !bcj_x86_test_msbyte(b) {
                    break dest;
                }
                src = dest ^ ((1u32 << (32 - j)) - 1);
            };
            let mut dest = dest & 0x01FF_FFFF;
            dest |= 0u32.wrapping_sub(dest & 0x0100_0000);
            buf[i + 1..i + 5].copy_from_slice(&dest.to_le_bytes());
            i += 4;
        } else {
            prev_mask = (prev_mask << 1) | 1;
        }
        i += 1;
    }

    let tail = i.wrapping_sub(prev_pos);
    s.x86_prev_mask = if tail > 3 { 0 } else { prev_mask << (tail - 1) };
    i
}

fn bcj_powerpc(s: &mut XzBcj, buf: &mut [u8]) -> usize {
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if instr & 0xFC00_0003 == 0x4800_0001 {
            instr &= 0x03FF_FFFC;
            instr = instr.wrapping_sub(s.pos.wrapping_add(i as u32));
            instr &= 0x03FF_FFFC;
            instr |= 0x4800_0001;
            buf[i..i + 4].copy_from_slice(&instr.to_be_bytes());
        }
        i += 4;
    }
    i
}

fn bcj_arm(s: &mut XzBcj, buf: &mut [u8]) -> usize {
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        if buf[i + 3] == 0xEB {
            let mut addr =
                u32::from(buf[i]) | (u32::from(buf[i + 1]) << 8) | (u32::from(buf[i + 2]) << 16);
            addr <<= 2;
            addr = addr.wrapping_sub(s.pos.wrapping_add(i as u32).wrapping_add(8));
            addr >>= 2;
            buf[i] = addr as u8;
            buf[i + 1] = (addr >> 8) as u8;
            buf[i + 2] = (addr >> 16) as u8;
        }
        i += 4;
    }
    i
}

fn bcj_armthumb(s: &mut XzBcj, buf: &mut [u8]) -> usize {
    let size = buf.len();
    if size < 4 {
        return 0;
    }
    let limit = size - 4;
    let mut i = 0usize;
    while i <= limit {
        if buf[i + 1] & 0xF8 == 0xF0 && buf[i + 3] & 0xF8 == 0xF8 {
            let mut addr = ((u32::from(buf[i + 1]) & 0x07) << 19)
                | (u32::from(buf[i]) << 11)
                | ((u32::from(buf[i + 3]) & 0x07) << 8)
                | u32::from(buf[i + 2]);
            addr <<= 1;
            addr = addr.wrapping_sub(s.pos.wrapping_add(i as u32).wrapping_add(4));
            addr >>= 1;
            buf[i + 1] = 0xF0 | ((addr >> 19) as u8 & 0x07);
            buf[i] = (addr >> 11) as u8;
            buf[i + 3] = 0xF8 | ((addr >> 8) as u8 & 0x07);
            buf[i + 2] = addr as u8;
            i += 2;
        }
        i += 2;
    }
    i
}

fn bcj_sparc(s: &mut XzBcj, buf: &mut [u8]) -> usize {
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if instr >> 22 == 0x100 || instr >> 22 == 0x1FF {
            instr <<= 2;
            instr = instr.wrapping_sub(s.pos.wrapping_add(i as u32));
            instr >>= 2;
            instr = (0x4000_0000u32.wrapping_sub(instr & 0x40_0000))
                | 0x4000_0000
                | (instr & 0x3F_FFFF);
            buf[i..i + 4].copy_from_slice(&instr.to_be_bytes());
        }
        i += 4;
    }
    i
}

fn bcj_arm64(s: &mut XzBcj, buf: &mut [u8]) -> usize {
    let size = buf.len() & !3;
    let mut i = 0usize;
    while i < size {
        let mut instr = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if instr >> 26 == 0x25 {
            let addr = instr.wrapping_sub(s.pos.wrapping_add(i as u32) >> 2);
            instr = 0x9400_0000 | (addr & 0x03FF_FFFF);
            buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
        } else if instr & 0x9F00_0000 == 0x9000_0000 {
            let mut addr = ((instr >> 29) & 3) | ((instr >> 3) & 0x001F_FFFC);
            if (addr.wrapping_add(0x0002_0000)) & 0x001C_0000 != 0 {
                i += 4;
                continue;
            }
            addr = addr.wrapping_sub(s.pos.wrapping_add(i as u32) >> 12);
            instr &= 0x9000_001F;
            instr |= (addr & 3) << 29;
            instr |= (addr & 0x0003_FFFC) << 3;
            instr |= 0u32.wrapping_sub(addr & 0x0002_0000) & 0x00E0_0000;
            buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
        }
        i += 4;
    }
    i
}

fn bcj_riscv(s: &mut XzBcj, buf: &mut [u8]) -> usize {
    let size = buf.len();
    if size < 8 {
        return 0;
    }
    let limit = size - 8;
    let mut i = 0usize;
    while i <= limit {
        let instr = u32::from(buf[i]);
        if instr == 0xEF {
            let b1 = u32::from(buf[i + 1]);
            if b1 & 0x0D != 0 {
                i += 2;
                continue;
            }
            let b2 = u32::from(buf[i + 2]);
            let b3 = u32::from(buf[i + 3]);
            let mut addr = ((b1 & 0xF0) << 13) | (b2 << 9) | (b3 << 1);
            addr = addr.wrapping_sub(s.pos.wrapping_add(i as u32));
            buf[i + 1] = ((b1 & 0x0F) | ((addr >> 8) & 0xF0)) as u8;
            buf[i + 2] =
                (((addr >> 16) & 0x0F) | ((addr >> 7) & 0x10) | ((addr << 4) & 0xE0)) as u8;
            buf[i + 3] = (((addr >> 4) & 0x7F) | ((addr >> 13) & 0x80)) as u8;
            i += 4;
        } else if instr & 0x7F == 0x17 {
            let mut instr = instr
                | (u32::from(buf[i + 1]) << 8)
                | (u32::from(buf[i + 2]) << 16)
                | (u32::from(buf[i + 3]) << 24);
            let mut instr2;
            if instr & 0xE80 != 0 {
                instr2 = u32::from_le_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
                if ((instr << 8) ^ instr2.wrapping_sub(3)) & 0x000F_8003 != 0 {
                    i += 6;
                    continue;
                }
                let addr = (instr & 0xFFFF_F000).wrapping_add(instr2 >> 20);
                instr = 0x17 | (2 << 7) | (instr2 << 12);
                instr2 = addr;
            } else {
                let instr2_rs1 = instr >> 27;
                if instr.wrapping_sub(0x3117) << 18 >= (instr2_rs1 & 0x1D) {
                    i += 4;
                    continue;
                }
                let mut addr = u32::from_be_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
                addr = addr.wrapping_sub(s.pos.wrapping_add(i as u32));
                instr2 = (instr >> 12) | (addr << 20);
                instr = 0x17 | (instr2_rs1 << 7) | (addr.wrapping_add(0x800) & 0xFFFF_F000);
            }
            buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
            buf[i + 4..i + 8].copy_from_slice(&instr2.to_le_bytes());
            i += 8;
        } else {
            i += 2;
        }
    }
    i
}
