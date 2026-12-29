// SPDX-License-Identifier: LGPL-2.1-or-later
//! Bzip2 decompression matching Linux `lib/decompress_bunzip2.c`.
//!
//! `bunzip2` returns the number of bytes written. The caller supplies the
//! Burrows-Wheeler buffer, whose length must be at least the block size named
//! by the `BZh` header.

use crate::crc32::crc32_be;

/// Linux `RETVAL_NOT_BZIP_DATA`.
pub const RETVAL_NOT_BZIP_DATA: i32 = -2;
/// Linux `RETVAL_UNEXPECTED_INPUT_EOF`.
pub const RETVAL_UNEXPECTED_INPUT_EOF: i32 = -3;
/// Linux `RETVAL_UNEXPECTED_OUTPUT_EOF`.
pub const RETVAL_UNEXPECTED_OUTPUT_EOF: i32 = -4;
/// Linux `RETVAL_DATA_ERROR`.
pub const RETVAL_DATA_ERROR: i32 = -5;
/// Linux `RETVAL_OUT_OF_MEMORY`.
pub const RETVAL_OUT_OF_MEMORY: i32 = -6;
/// Linux `RETVAL_OBSOLETE_INPUT`.
pub const RETVAL_OBSOLETE_INPUT: i32 = -7;

const MAX_GROUPS: usize = 6;
const GROUP_SIZE: i32 = 50;
const MAX_HUFCODE_BITS: usize = 20;
const MAX_SYMBOLS: usize = 258;

struct Group {
    limit: [i32; MAX_HUFCODE_BITS + 2],
    base: [i32; MAX_HUFCODE_BITS + 1],
    permute: [usize; MAX_SYMBOLS],
    min_len: i32,
    max_len: i32,
}

struct Bunzip<'a> {
    input: &'a [u8],
    pos: usize,
    bit_count: u32,
    bits: u32,
    header_crc: u32,
    total_crc: u32,
    dbuf: &'a mut [u32],
    dbuf_size: usize,
    dbuf_count: usize,
    orig_ptr: usize,
    selectors: [u8; 32768],
    groups: [Group; MAX_GROUPS],
    byte_count: [i32; 256],
    sym_to_byte: [u8; 256],
    mtf: [u8; 256],
}

/// Linux `bunzip2` for an in-memory stream.
///
/// `dbuf` must hold one `u32` per byte of the header block size. On success the
/// return value is the decompressed length.
pub fn bunzip2(input: &[u8], output: &mut [u8], dbuf: &mut [u32]) -> Result<usize, i32> {
    let mut state = Bunzip::new(input, dbuf);
    let header = state.get_bits(32)?;
    if !(0x425A_6831..=0x425A_6839).contains(&header) {
        return Err(RETVAL_NOT_BZIP_DATA);
    }
    state.dbuf_size = 100_000 * (header - 0x425A_6830) as usize;
    if state.dbuf.len() < state.dbuf_size {
        return Err(RETVAL_OUT_OF_MEMORY);
    }
    let mut written = 0usize;
    loop {
        if state.read_block_header()? {
            if state.header_crc != state.total_crc {
                return Err(RETVAL_DATA_ERROR);
            }
            return Ok(written);
        }
        written = state.write_block(output, written)?;
    }
}

impl Group {
    const fn empty() -> Self {
        Self {
            limit: [0; MAX_HUFCODE_BITS + 2],
            base: [0; MAX_HUFCODE_BITS + 1],
            permute: [0; MAX_SYMBOLS],
            min_len: 0,
            max_len: 0,
        }
    }
}

impl<'a> Bunzip<'a> {
    fn new(input: &'a [u8], dbuf: &'a mut [u32]) -> Self {
        Self {
            input,
            pos: 0,
            bit_count: 0,
            bits: 0,
            header_crc: 0,
            total_crc: 0,
            dbuf,
            dbuf_size: 0,
            dbuf_count: 0,
            orig_ptr: 0,
            selectors: [0; 32768],
            groups: [const { Group::empty() }; MAX_GROUPS],
            byte_count: [0; 256],
            sym_to_byte: [0; 256],
            mtf: [0; 256],
        }
    }

    fn get_bits(&mut self, mut wanted: u32) -> Result<u32, i32> {
        let mut bits = 0u32;
        while self.bit_count < wanted {
            if self.pos == self.input.len() {
                return Err(RETVAL_UNEXPECTED_INPUT_EOF);
            }
            if self.bit_count >= 24 {
                bits = self.bits & mask(self.bit_count);
                wanted -= self.bit_count;
                bits <<= wanted;
                self.bit_count = 0;
            }
            self.bits = (self.bits << 8) | u32::from(self.input[self.pos]);
            self.pos += 1;
            self.bit_count += 8;
        }
        self.bit_count -= wanted;
        bits |= (self.bits >> self.bit_count) & mask(wanted);
        Ok(bits)
    }

    /// Returns true when the stream end marker was read.
    fn read_block_header(&mut self) -> Result<bool, i32> {
        let first = self.get_bits(24)?;
        let second = self.get_bits(24)?;
        self.header_crc = self.get_bits(32)?;
        if first == 0x177245 && second == 0x385090 {
            return Ok(true);
        }
        if first != 0x314159 || second != 0x265359 {
            return Err(RETVAL_NOT_BZIP_DATA);
        }
        if self.get_bits(1)? != 0 {
            return Err(RETVAL_OBSOLETE_INPUT);
        }
        self.orig_ptr = self.get_bits(24)? as usize;
        if self.orig_ptr >= self.dbuf_size {
            return Err(RETVAL_DATA_ERROR);
        }
        let sym_total = self.read_symbol_map()?;
        let group_count = self.get_bits(3)? as usize;
        if !(2..=MAX_GROUPS).contains(&group_count) {
            return Err(RETVAL_DATA_ERROR);
        }
        let selector_count = self.get_bits(15)? as usize;
        if selector_count == 0 || selector_count > self.selectors.len() {
            return Err(RETVAL_DATA_ERROR);
        }
        self.read_selectors(group_count, selector_count)?;
        let mut group = 0usize;
        while group < group_count {
            self.read_group(group, sym_total + 2)?;
            group += 1;
        }
        self.decode_symbols(sym_total, selector_count)?;
        self.build_bwt()?;
        Ok(false)
    }

    fn read_symbol_map(&mut self) -> Result<usize, i32> {
        let used = self.get_bits(16)?;
        let mut total = 0usize;
        let mut row = 0u32;
        while row < 16 {
            if used & (1 << (15 - row)) != 0 {
                let bits = self.get_bits(16)?;
                let mut col = 0u32;
                while col < 16 {
                    if bits & (1 << (15 - col)) != 0 {
                        if total >= 256 {
                            return Err(RETVAL_DATA_ERROR);
                        }
                        self.sym_to_byte[total] = (16 * row + col) as u8;
                        total += 1;
                    }
                    col += 1;
                }
            }
            row += 1;
        }
        Ok(total)
    }

    fn read_selectors(&mut self, groups: usize, count: usize) -> Result<(), i32> {
        let mut order = [0u8; MAX_GROUPS];
        let mut i = 0usize;
        while i < groups {
            order[i] = i as u8;
            i += 1;
        }
        let mut n = 0usize;
        while n < count {
            let mut index = 0usize;
            while self.get_bits(1)? != 0 {
                index += 1;
                if index >= groups {
                    return Err(RETVAL_DATA_ERROR);
                }
            }
            let value = order[index];
            while index > 0 {
                order[index] = order[index - 1];
                index -= 1;
            }
            order[0] = value;
            self.selectors[n] = value;
            n += 1;
        }
        Ok(())
    }

    fn read_group(&mut self, group: usize, sym_count: usize) -> Result<(), i32> {
        let mut length = [0u8; MAX_SYMBOLS];
        let mut level = self.get_bits(5)? as i32 - 1;
        let mut symbol = 0usize;
        while symbol < sym_count {
            loop {
                if !(0..=(MAX_HUFCODE_BITS as i32 - 1)).contains(&level) {
                    return Err(RETVAL_DATA_ERROR);
                }
                let pair = self.get_bits(2)?;
                if pair < 2 {
                    self.bit_count += 1;
                    break;
                }
                level += (((pair + 1) & 2) as i32) - 1;
            }
            length[symbol] = (level + 1) as u8;
            symbol += 1;
        }
        self.build_group(group, &length, sym_count)
    }

    fn build_group(
        &mut self,
        group: usize,
        length: &[u8; MAX_SYMBOLS],
        sym_count: usize,
    ) -> Result<(), i32> {
        let mut min_len = i32::from(length[0]);
        let mut max_len = min_len;
        let mut i = 1usize;
        while i < sym_count {
            let len = i32::from(length[i]);
            min_len = min_len.min(len);
            max_len = max_len.max(len);
            i += 1;
        }
        if min_len < 1 || max_len > MAX_HUFCODE_BITS as i32 {
            return Err(RETVAL_DATA_ERROR);
        }
        let table = &mut self.groups[group];
        table.min_len = min_len;
        table.max_len = max_len;
        let mut counts = [0i32; MAX_HUFCODE_BITS + 1];
        let mut next = 0usize;
        let mut len = min_len;
        while len <= max_len {
            let mut sym = 0usize;
            while sym < sym_count {
                if i32::from(length[sym]) == len {
                    table.permute[next] = sym;
                    next += 1;
                }
                sym += 1;
            }
            len += 1;
        }
        i = 0;
        while i < sym_count {
            counts[length[i] as usize] += 1;
            i += 1;
        }
        let mut pp = 0i32;
        let mut seen = 0i32;
        len = min_len;
        while len < max_len {
            pp += counts[len as usize];
            table.limit[(len - 1) as usize] = (pp << (max_len - len)) - 1;
            pp <<= 1;
            seen += counts[len as usize];
            table.base[len as usize] = pp - seen;
            len += 1;
        }
        table.limit[max_len as usize] = i32::MAX;
        table.limit[(max_len - 1) as usize] = pp + counts[max_len as usize] - 1;
        table.base[(min_len - 1) as usize] = 0;
        Ok(())
    }

    fn decode_symbols(&mut self, sym_total: usize, selector_count: usize) -> Result<(), i32> {
        self.byte_count = [0; 256];
        let mut i = 0usize;
        while i < 256 {
            self.mtf[i] = i as u8;
            i += 1;
        }
        let mut run = 0i32;
        let mut run_pos = 0i32;
        let mut left = 0i32;
        let mut selector = 0usize;
        let mut group = 0usize;
        self.dbuf_count = 0;
        loop {
            if left == 0 {
                left = GROUP_SIZE;
                if selector >= selector_count {
                    return Err(RETVAL_DATA_ERROR);
                }
                group = usize::from(self.selectors[selector]);
                if group >= MAX_GROUPS {
                    return Err(RETVAL_DATA_ERROR);
                }
                selector += 1;
            }
            left -= 1;
            let next = self.read_symbol(group)?;
            if next <= 1 {
                if run_pos == 0 {
                    run_pos = 1;
                    run = 0;
                }
                run += run_pos << next;
                if run as usize >= self.dbuf_size {
                    return Err(RETVAL_DATA_ERROR);
                }
                run_pos <<= 1;
                continue;
            }
            if run_pos != 0 {
                self.emit_run(run)?;
                run_pos = 0;
            }
            if next > sym_total as i32 {
                break;
            }
            self.emit_literal(next)?;
        }
        Ok(())
    }

    fn read_symbol(&mut self, group: usize) -> Result<i32, i32> {
        let max_len = self.groups[group].max_len;
        let min_len = self.groups[group].min_len;
        let bits = self.get_bits(max_len as u32)? as i32;
        let mut len = min_len;
        while bits > self.groups[group].limit[(len - 1) as usize] {
            len += 1;
            if len > max_len {
                return Err(RETVAL_DATA_ERROR);
            }
        }
        self.bit_count += (max_len - len) as u32;
        let index = (bits >> (max_len - len)) - self.groups[group].base[(len - 1) as usize];
        if index < 0 || index as usize >= MAX_SYMBOLS {
            return Err(RETVAL_DATA_ERROR);
        }
        Ok(self.groups[group].permute[index as usize] as i32)
    }

    fn emit_run(&mut self, run: i32) -> Result<(), i32> {
        if self.dbuf_count + run as usize > self.dbuf_size {
            return Err(RETVAL_DATA_ERROR);
        }
        let byte = self.sym_to_byte[self.mtf[0] as usize];
        self.byte_count[byte as usize] += run;
        let mut left = run;
        while left > 0 {
            self.dbuf[self.dbuf_count] = u32::from(byte);
            self.dbuf_count += 1;
            left -= 1;
        }
        Ok(())
    }

    fn emit_literal(&mut self, next: i32) -> Result<(), i32> {
        if self.dbuf_count >= self.dbuf_size || next < 1 {
            return Err(RETVAL_DATA_ERROR);
        }
        let mut index = (next - 1) as usize;
        let symbol = self.mtf[index];
        while index > 0 {
            self.mtf[index] = self.mtf[index - 1];
            index -= 1;
        }
        self.mtf[0] = symbol;
        let byte = self.sym_to_byte[symbol as usize];
        self.byte_count[byte as usize] += 1;
        self.dbuf[self.dbuf_count] = u32::from(byte);
        self.dbuf_count += 1;
        Ok(())
    }

    fn build_bwt(&mut self) -> Result<(), i32> {
        let mut sum = 0i32;
        let mut i = 0usize;
        while i < 256 {
            let count = self.byte_count[i];
            self.byte_count[i] = sum;
            sum += count;
            i += 1;
        }
        i = 0;
        while i < self.dbuf_count {
            let byte = (self.dbuf[i] & 0xff) as usize;
            let slot = self.byte_count[byte] as usize;
            if slot >= self.dbuf_count {
                return Err(RETVAL_DATA_ERROR);
            }
            self.dbuf[slot] |= (i as u32) << 8;
            self.byte_count[byte] += 1;
            i += 1;
        }
        if self.dbuf_count > 0 && self.orig_ptr >= self.dbuf_count {
            return Err(RETVAL_DATA_ERROR);
        }
        Ok(())
    }

    fn write_block(&mut self, output: &mut [u8], mut written: usize) -> Result<usize, i32> {
        if self.dbuf_count == 0 {
            return self.finish_block(written, 0xffff_ffff);
        }
        let mut pos = self.dbuf[self.orig_ptr];
        let mut current = (pos & 0xff) as u8;
        pos >>= 8;
        let mut countdown = 5i32;
        let mut copies = 0i32;
        let mut left = self.dbuf_count;
        let mut crc = 0xffff_ffffu32;
        loop {
            if !self.advance_bwt(
                &mut pos,
                &mut current,
                &mut countdown,
                &mut copies,
                &mut left,
            )? {
                break;
            }
            loop {
                if written >= output.len() {
                    return Err(RETVAL_UNEXPECTED_OUTPUT_EOF);
                }
                output[written] = current;
                written += 1;
                crc = crc32_be(crc, &[current]);
                if copies == 0 {
                    break;
                }
                copies -= 1;
            }
        }
        self.finish_block(written, crc)
    }

    fn advance_bwt(
        &self,
        pos: &mut u32,
        current: &mut u8,
        countdown: &mut i32,
        copies: &mut i32,
        left: &mut usize,
    ) -> Result<bool, i32> {
        loop {
            if *left == 0 {
                return Ok(false);
            }
            *left -= 1;
            let previous = *current;
            let packed = self.dbuf[*pos as usize];
            *current = (packed & 0xff) as u8;
            *pos = packed >> 8;
            *countdown -= 1;
            if *countdown != 0 {
                if *current != previous {
                    *countdown = 4;
                }
                return Ok(true);
            }
            *copies = i32::from(*current);
            *current = previous;
            *countdown = 5;
            if *copies == 0 {
                continue;
            }
            *copies -= 1;
            return Ok(true);
        }
    }

    fn finish_block(&mut self, written: usize, crc: u32) -> Result<usize, i32> {
        let block_crc = !crc;
        self.total_crc = self.total_crc.rotate_left(1) ^ block_crc;
        if block_crc != self.header_crc {
            return Err(RETVAL_DATA_ERROR);
        }
        Ok(written)
    }
}

fn mask(bits: u32) -> u32 {
    if bits >= 32 {
        u32::MAX
    } else {
        (1u32 << bits) - 1
    }
}

#[cfg(test)]
#[path = "bunzip2_tests.rs"]
mod tests;
