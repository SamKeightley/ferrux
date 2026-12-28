// SPDX-License-Identifier: 0BSD
//! XZ stream decoder matching Linux `lib/xz/xz_dec_stream.c`.

use crate::crc32::crc32_le;
use crate::xz_lzma2::Lzma2;

/// Linux `XZ_SINGLE`.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum XzMode {
    /// Decode the whole stream in one call. The output buffer is the dictionary.
    Single,
    /// Multi-call mode with a caller-provided dictionary.
    Prealloc,
}

/// Linux `enum xz_ret`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XzRet {
    /// More input or output space is required.
    Ok,
    /// Decoding finished successfully.
    StreamEnd,
    /// Dictionary is larger than the caller allowed.
    MemlimitError,
    /// Stream header magic is wrong.
    FormatError,
    /// Header is valid but requests an unsupported option.
    OptionsError,
    /// Compressed data is corrupt.
    DataError,
    /// No progress is possible.
    BufError,
}

const VLI_UNKNOWN: u64 = u64::MAX;
const HEADER_MAGIC: &[u8] = b"\xfd7zXZ\0";

#[derive(Clone, Copy, Default)]
struct Hash {
    unpadded: u64,
    uncompressed: u64,
    crc32: u32,
}

impl Hash {
    fn update(&mut self) {
        let mut bytes = [0u8; 24];
        bytes[..8].copy_from_slice(&self.unpadded.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.uncompressed.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.crc32.to_le_bytes());
        self.crc32 = xz_crc32(&bytes, self.crc32);
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
enum Seq {
    StreamHeader,
    BlockStart,
    BlockHeader,
    BlockUncompress,
    BlockPadding,
    BlockCheck,
    Index,
    IndexPadding,
    IndexCrc32,
    StreamFooter,
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
enum IndexSeq {
    Count,
    Unpadded,
    Uncompressed,
}

/// XZ decoder matching Linux `struct xz_dec`.
pub struct XzDec {
    mode: XzMode,
    seq: Seq,
    pos: u32,
    vli: u64,
    crc32: u32,
    check_type: u8,
    allow_buf_error: bool,
    block_compressed: u64,
    block_uncompressed: u64,
    block_header_size: u32,
    observed_compressed: u64,
    observed_uncompressed: u64,
    block_count: u64,
    block_hash: Hash,
    index_seq: IndexSeq,
    index_size: u64,
    index_count: u64,
    index_hash: Hash,
    temp: [u8; 1024],
    temp_pos: usize,
    temp_size: usize,
    lzma2: Lzma2,
}

impl XzDec {
    /// Linux `xz_dec_init` without allocation. `dict_max` is ignored in single-call mode.
    pub fn new(mode: XzMode, dict_max: u32) -> Self {
        let mut dec = Self {
            mode,
            seq: Seq::StreamHeader,
            pos: 0,
            vli: 0,
            crc32: 0,
            check_type: 0,
            allow_buf_error: false,
            block_compressed: VLI_UNKNOWN,
            block_uncompressed: VLI_UNKNOWN,
            block_header_size: 0,
            observed_compressed: 0,
            observed_uncompressed: 0,
            block_count: 0,
            block_hash: Hash::default(),
            index_seq: IndexSeq::Count,
            index_size: 0,
            index_count: 0,
            index_hash: Hash::default(),
            temp: [0; 1024],
            temp_pos: 0,
            temp_size: 12,
            lzma2: Lzma2::new(mode, dict_max),
        };
        dec.reset();
        dec
    }

    /// Linux `xz_dec_reset`.
    pub fn reset(&mut self) {
        self.seq = Seq::StreamHeader;
        self.allow_buf_error = false;
        self.pos = 0;
        self.crc32 = 0;
        self.block_count = 0;
        self.block_hash = Hash::default();
        self.index_seq = IndexSeq::Count;
        self.index_size = 0;
        self.index_count = 0;
        self.index_hash = Hash::default();
        self.temp_pos = 0;
        self.temp_size = 12;
    }

    /// Linux `xz_dec_run`.
    pub fn run(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        output: &mut [u8],
        out_pos: &mut usize,
        dict: &mut [u8],
    ) -> XzRet {
        if self.mode == XzMode::Single {
            self.reset();
        }
        let in_start = *in_pos;
        let out_start = *out_pos;
        let mut ret = self.dec_main(input, in_pos, output, out_pos, dict);
        if self.mode == XzMode::Single {
            if ret == XzRet::Ok {
                ret = if *in_pos == input.len() {
                    XzRet::DataError
                } else {
                    XzRet::BufError
                };
            }
            if ret != XzRet::StreamEnd {
                *in_pos = in_start;
                *out_pos = out_start;
            }
        } else if ret == XzRet::Ok && in_start == *in_pos && out_start == *out_pos {
            if self.allow_buf_error {
                ret = XzRet::BufError;
            }
            self.allow_buf_error = true;
        } else {
            self.allow_buf_error = false;
        }
        ret
    }

    fn fill_temp(&mut self, input: &[u8], in_pos: &mut usize) -> bool {
        let copy = (input.len() - *in_pos).min(self.temp_size - self.temp_pos);
        self.temp[self.temp_pos..self.temp_pos + copy]
            .copy_from_slice(&input[*in_pos..*in_pos + copy]);
        *in_pos += copy;
        self.temp_pos += copy;
        if self.temp_pos == self.temp_size {
            self.temp_pos = 0;
            true
        } else {
            false
        }
    }

    fn dec_vli(&mut self, input: &[u8], in_pos: &mut usize) -> XzRet {
        if self.pos == 0 {
            self.vli = 0;
        }
        while *in_pos < input.len() {
            let byte = input[*in_pos];
            *in_pos += 1;
            self.vli |= u64::from(byte & 0x7F) << self.pos;
            if byte & 0x80 == 0 {
                if byte == 0 && self.pos != 0 {
                    return XzRet::DataError;
                }
                self.pos = 0;
                return XzRet::StreamEnd;
            }
            self.pos += 7;
            if self.pos == 7 * 9 {
                return XzRet::DataError;
            }
        }
        XzRet::Ok
    }

    fn dec_main(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        output: &mut [u8],
        out_pos: &mut usize,
        dict: &mut [u8],
    ) -> XzRet {
        loop {
            match self.seq {
                Seq::StreamHeader => {
                    if !self.fill_temp(input, in_pos) {
                        return XzRet::Ok;
                    }
                    self.seq = Seq::BlockStart;
                    let ret = self.stream_header();
                    if ret != XzRet::Ok {
                        return ret;
                    }
                }
                Seq::BlockStart => {
                    if *in_pos == input.len() {
                        return XzRet::Ok;
                    }
                    if input[*in_pos] == 0 {
                        self.crc32 = xz_crc32(&input[*in_pos..*in_pos + 1], self.crc32);
                        self.index_size = 1;
                        *in_pos += 1;
                        self.seq = Seq::Index;
                        self.index_seq = IndexSeq::Count;
                    } else {
                        self.block_header_size = (u32::from(input[*in_pos]) + 1) * 4;
                        self.temp_size = self.block_header_size as usize;
                        self.temp_pos = 0;
                        self.seq = Seq::BlockHeader;
                    }
                }
                Seq::BlockHeader => {
                    if !self.fill_temp(input, in_pos) {
                        return XzRet::Ok;
                    }
                    let ret = self.block_header();
                    if ret != XzRet::Ok {
                        return ret;
                    }
                    self.seq = Seq::BlockUncompress;
                }
                Seq::BlockUncompress => {
                    let in_start = *in_pos;
                    let out_start = *out_pos;
                    let ret = self.lzma2.run(input, in_pos, output, out_pos, dict);
                    self.observed_compressed += (*in_pos - in_start) as u64;
                    self.observed_uncompressed += (*out_pos - out_start) as u64;
                    if self.observed_compressed > self.block_compressed
                        || self.observed_uncompressed > self.block_uncompressed
                    {
                        return XzRet::DataError;
                    }
                    if self.check_type == 1 {
                        self.crc32 = xz_crc32(&output[out_start..*out_pos], self.crc32);
                    }
                    if ret != XzRet::StreamEnd {
                        return ret;
                    }
                    if self.block_compressed != VLI_UNKNOWN
                        && self.block_compressed != self.observed_compressed
                    {
                        return XzRet::DataError;
                    }
                    if self.block_uncompressed != VLI_UNKNOWN
                        && self.block_uncompressed != self.observed_uncompressed
                    {
                        return XzRet::DataError;
                    }
                    self.block_hash.unpadded +=
                        u64::from(self.block_header_size) + self.observed_compressed;
                    if self.check_type == 1 {
                        self.block_hash.unpadded += 4;
                    }
                    self.block_hash.uncompressed += self.observed_uncompressed;
                    self.block_hash.update();
                    self.block_count += 1;
                    self.seq = Seq::BlockPadding;
                }
                Seq::BlockPadding => {
                    while self.observed_compressed & 3 != 0 {
                        if *in_pos == input.len() {
                            return XzRet::Ok;
                        }
                        if input[*in_pos] != 0 {
                            return XzRet::DataError;
                        }
                        *in_pos += 1;
                        self.observed_compressed += 1;
                    }
                    self.seq = Seq::BlockCheck;
                }
                Seq::BlockCheck => {
                    if self.check_type == 1 {
                        let ret = self.crc32_validate(input, in_pos);
                        if ret != XzRet::StreamEnd {
                            return ret;
                        }
                    }
                    self.seq = Seq::BlockStart;
                }
                Seq::Index => {
                    let ret = self.dec_index(input, in_pos);
                    if ret != XzRet::StreamEnd {
                        return ret;
                    }
                    self.seq = Seq::IndexPadding;
                }
                Seq::IndexPadding => {
                    while self.index_size & 3 != 0 {
                        if *in_pos == input.len() {
                            return XzRet::Ok;
                        }
                        if input[*in_pos] != 0 {
                            return XzRet::DataError;
                        }
                        self.crc32 = xz_crc32(&input[*in_pos..*in_pos + 1], self.crc32);
                        *in_pos += 1;
                        self.index_size += 1;
                    }
                    if self.block_hash.unpadded != self.index_hash.unpadded
                        || self.block_hash.uncompressed != self.index_hash.uncompressed
                        || self.block_hash.crc32 != self.index_hash.crc32
                    {
                        return XzRet::DataError;
                    }
                    self.seq = Seq::IndexCrc32;
                }
                Seq::IndexCrc32 => {
                    let ret = self.crc32_validate(input, in_pos);
                    if ret != XzRet::StreamEnd {
                        return ret;
                    }
                    self.temp_size = 12;
                    self.seq = Seq::StreamFooter;
                }
                Seq::StreamFooter => {
                    if !self.fill_temp(input, in_pos) {
                        return XzRet::Ok;
                    }
                    return self.stream_footer();
                }
            }
        }
    }

    fn dec_index(&mut self, input: &[u8], in_pos: &mut usize) -> XzRet {
        loop {
            let before = *in_pos;
            let ret = self.dec_vli(input, in_pos);
            self.index_size += (*in_pos - before) as u64;
            self.crc32 = xz_crc32(&input[before..*in_pos], self.crc32);
            if ret != XzRet::StreamEnd {
                return ret;
            }
            match self.index_seq {
                IndexSeq::Count => {
                    self.index_count = self.vli;
                    if self.index_count != self.block_count {
                        return XzRet::DataError;
                    }
                    self.index_seq = IndexSeq::Unpadded;
                }
                IndexSeq::Unpadded => {
                    self.index_hash.unpadded += self.vli;
                    self.index_seq = IndexSeq::Uncompressed;
                }
                IndexSeq::Uncompressed => {
                    self.index_hash.uncompressed += self.vli;
                    self.index_hash.update();
                    self.index_count -= 1;
                    self.index_seq = IndexSeq::Unpadded;
                }
            }
            if self.index_count == 0 {
                return XzRet::StreamEnd;
            }
        }
    }

    fn crc32_validate(&mut self, input: &[u8], in_pos: &mut usize) -> XzRet {
        loop {
            if *in_pos == input.len() {
                return XzRet::Ok;
            }
            if ((self.crc32 >> self.pos) & 0xFF) as u8 != input[*in_pos] {
                return XzRet::DataError;
            }
            *in_pos += 1;
            self.pos += 8;
            if self.pos >= 32 {
                self.crc32 = 0;
                self.pos = 0;
                return XzRet::StreamEnd;
            }
        }
    }

    fn stream_header(&mut self) -> XzRet {
        if self.temp[..6] != *HEADER_MAGIC {
            return XzRet::FormatError;
        }
        let expect = u32::from_le_bytes([self.temp[8], self.temp[9], self.temp[10], self.temp[11]]);
        if xz_crc32(&self.temp[6..8], 0) != expect {
            return XzRet::DataError;
        }
        if self.temp[6] != 0 {
            return XzRet::OptionsError;
        }
        if self.temp[7] > 15 {
            return XzRet::OptionsError;
        }
        self.check_type = self.temp[7];
        if self.check_type > 1 {
            return XzRet::OptionsError;
        }
        XzRet::Ok
    }

    fn stream_footer(&self) -> XzRet {
        if self.temp[10..12] != *b"YZ" {
            return XzRet::DataError;
        }
        let expect = u32::from_le_bytes([self.temp[0], self.temp[1], self.temp[2], self.temp[3]]);
        if xz_crc32(&self.temp[4..10], 0) != expect {
            return XzRet::DataError;
        }
        let backward = u32::from_le_bytes([self.temp[4], self.temp[5], self.temp[6], self.temp[7]]);
        if (self.index_size >> 2) != u64::from(backward) {
            return XzRet::DataError;
        }
        if self.temp[8] != 0 || self.temp[9] != self.check_type {
            return XzRet::DataError;
        }
        XzRet::StreamEnd
    }

    fn block_header(&mut self) -> XzRet {
        self.temp_size -= 4;
        let expect = u32::from_le_bytes([
            self.temp[self.temp_size],
            self.temp[self.temp_size + 1],
            self.temp[self.temp_size + 2],
            self.temp[self.temp_size + 3],
        ]);
        if xz_crc32(&self.temp[..self.temp_size], 0) != expect {
            return XzRet::DataError;
        }
        if self.temp[1] & 0x3F != 0 {
            return XzRet::OptionsError;
        }
        let mut pos = 2usize;
        if self.temp[1] & 0x40 != 0 {
            if self.vli_from_temp(&mut pos) != XzRet::StreamEnd {
                return XzRet::DataError;
            }
            self.block_compressed = self.vli;
        } else {
            self.block_compressed = VLI_UNKNOWN;
        }
        if self.temp[1] & 0x80 != 0 {
            if self.vli_from_temp(&mut pos) != XzRet::StreamEnd {
                return XzRet::DataError;
            }
            self.block_uncompressed = self.vli;
        } else {
            self.block_uncompressed = VLI_UNKNOWN;
        }
        if self.temp_size - pos < 2 {
            return XzRet::DataError;
        }
        if self.temp[pos] != 0x21 {
            return XzRet::OptionsError;
        }
        pos += 1;
        if self.temp[pos] != 0x01 {
            return XzRet::OptionsError;
        }
        pos += 1;
        if self.temp_size - pos < 1 {
            return XzRet::DataError;
        }
        let ret = self.lzma2.reset(self.temp[pos]);
        if ret != XzRet::Ok {
            return ret;
        }
        pos += 1;
        while pos < self.temp_size {
            if self.temp[pos] != 0 {
                return XzRet::OptionsError;
            }
            pos += 1;
        }
        self.observed_compressed = 0;
        self.observed_uncompressed = 0;
        XzRet::Ok
    }

    fn vli_from_temp(&mut self, pos: &mut usize) -> XzRet {
        let temp = self.temp;
        let size = self.temp_size;
        self.dec_vli(&temp[..size], pos)
    }
}

fn xz_crc32(buf: &[u8], crc: u32) -> u32 {
    !crc32_le(!crc, buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &[u8] = b"Join us now and share the software Join us now and share the software ";
    const XZ: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x00\x21\x01\x16\x00\x00\x00\x74\x2f\xe5\xa3\xe0\x00\x45\x00\x28\x5d\x00\x25\x1b\xc9\x27\x0d\x04\xf1\x69\xbb\xb9\xaf\x24\xaf\x9b\x97\x08\x28\x68\x5f\xf8\x04\x84\x79\x15\xea\xed\xeb\x0e\x94\xb0\xc8\x10\xcd\x06\x3d\xc4\x48\xf8\x00\x00\x00\xd2\x46\x44\x93\x00\x01\x40\x46\x8b\x1e\x40\x4f\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
    const XZ_SMALL_DICT: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x00\x21\x01\x00\x00\x00\x00\x37\x27\x97\xd6\xe0\x00\x45\x00\x28\x5d\x00\x25\x1b\xc9\x27\x0d\x04\xf1\x69\xbb\xb9\xaf\x24\xaf\x9b\x97\x08\x28\x68\x5f\xf8\x04\x84\x79\x15\xea\xed\xeb\x0e\x94\xb0\xc8\x10\xcd\x06\x3d\xc4\x48\xf8\x00\x00\x00\xd2\x46\x44\x93\x00\x01\x40\x46\x8b\x1e\x40\x4f\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";

    #[test]
    fn xz_dec_matches_python_crc32_stream() {
        assert_eq!(XZ.len(), 96);
        let mut dec = XzDec::new(XzMode::Single, 0);
        let mut input_pos = 0usize;
        let mut out = [0u8; 128];
        let mut out_pos = 0usize;
        let mut dict = [0u8; 1];
        let ret = dec.run(XZ, &mut input_pos, &mut out, &mut out_pos, &mut dict);
        assert_eq!(ret, XzRet::StreamEnd);
        assert_eq!(&out[..out_pos], PLAIN);
    }

    #[test]
    fn xz_dec_rejects_bad_magic_and_truncation() {
        let mut dec = XzDec::new(XzMode::Single, 0);
        let mut input_pos = 0usize;
        let mut out = [0u8; 128];
        let mut out_pos = 0usize;
        let mut dict = [0u8; 1];
        let ret = dec.run(
            b"not an xz stream",
            &mut input_pos,
            &mut out,
            &mut out_pos,
            &mut dict,
        );
        assert_eq!(ret, XzRet::FormatError);

        let mut input_pos = 0usize;
        let mut out_pos = 0usize;
        let ret = dec.run(&XZ[..20], &mut input_pos, &mut out, &mut out_pos, &mut dict);
        assert_eq!(ret, XzRet::DataError);
    }

    #[test]
    fn xz_dec_prealloc_resumes_across_small_buffers() {
        let mut dec = XzDec::new(XzMode::Prealloc, 4096);
        let mut dict = [0u8; 4096];
        let mut out = [0u8; 70];
        let mut in_at = 0usize;
        let mut out_at = 0usize;
        loop {
            let in_end = (in_at + 8).min(XZ_SMALL_DICT.len());
            let out_end = (out_at + 11).min(out.len());
            let mut in_pos = 0usize;
            let mut out_pos = 0usize;
            let ret = dec.run(
                &XZ_SMALL_DICT[in_at..in_end],
                &mut in_pos,
                &mut out[out_at..out_end],
                &mut out_pos,
                &mut dict,
            );
            in_at += in_pos;
            out_at += out_pos;
            if ret == XzRet::StreamEnd {
                break;
            }
            assert!(ret == XzRet::Ok || ret == XzRet::BufError);
        }
        assert_eq!(&out[..out_at], PLAIN);
    }
}
