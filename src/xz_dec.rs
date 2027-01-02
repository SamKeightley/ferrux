// SPDX-License-Identifier: 0BSD
//! XZ stream decoder matching Linux `lib/xz/xz_dec_stream.c`.

use crate::crc32::crc32_le;
use crate::sha256::{SHA256_DIGEST_SIZE, Sha256Ctx, sha256_final, sha256_init, sha256_update};
use crate::xz_bcj::XzBcj;
use crate::xz_lzma2::Lzma2;

/// Linux `XZ_SINGLE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
    crc64: u64,
    sha256: Sha256Ctx,
    check: [u8; SHA256_DIGEST_SIZE],
    check_type: u8,
    bcj_active: bool,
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
    bcj: XzBcj,
}

impl core::fmt::Debug for XzDec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XzDec")
            .field("mode", &self.mode)
            .field("seq", &self.seq)
            .field("pos", &self.pos)
            .field("check_type", &self.check_type)
            .field("bcj_active", &self.bcj_active)
            .finish_non_exhaustive()
    }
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
            crc64: 0,
            sha256: sha256_init(),
            check: [0; SHA256_DIGEST_SIZE],
            check_type: 0,
            bcj_active: false,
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
            bcj: XzBcj::new(mode),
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
            if self.pos >= 7 * 9 {
                return XzRet::DataError;
            }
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
            if self.pos >= 7 * 9 {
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
                    let ret = if self.bcj_active {
                        self.bcj
                            .run(&mut self.lzma2, input, in_pos, output, out_pos, dict)
                    } else {
                        self.lzma2.run(input, in_pos, output, out_pos, dict)
                    };
                    self.observed_compressed += (*in_pos - in_start) as u64;
                    self.observed_uncompressed += (*out_pos - out_start) as u64;
                    if self.observed_compressed > self.block_compressed
                        || self.observed_uncompressed > self.block_uncompressed
                    {
                        return XzRet::DataError;
                    }
                    self.update_check(&output[out_start..*out_pos]);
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
                    self.block_hash.unpadded = self
                        .block_hash
                        .unpadded
                        .wrapping_add(u64::from(self.block_header_size) + self.observed_compressed)
                        .wrapping_add(check_size(self.check_type) as u64);
                    self.block_hash.uncompressed = self
                        .block_hash
                        .uncompressed
                        .wrapping_add(self.observed_uncompressed);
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
                    self.prepare_check();
                    self.pos = 0;
                    self.seq = Seq::BlockCheck;
                }
                Seq::BlockCheck => {
                    let ret = self.check_validate(input, in_pos);
                    if ret != XzRet::StreamEnd {
                        return ret;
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
                    self.index_hash.unpadded = self.index_hash.unpadded.wrapping_add(self.vli);
                    self.index_seq = IndexSeq::Uncompressed;
                }
                IndexSeq::Uncompressed => {
                    self.index_hash.uncompressed =
                        self.index_hash.uncompressed.wrapping_add(self.vli);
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
        if check_size(self.check_type) == 0 && self.check_type != 0 {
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
        if self.temp[1] & 0x3E != 0 {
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
        self.bcj_active = self.temp[1] & 0x01 != 0;
        if self.bcj_active {
            if self.temp_size - pos < 2 {
                return XzRet::OptionsError;
            }
            let ret = self.bcj.reset(self.temp[pos]);
            pos += 1;
            if ret != XzRet::Ok {
                return ret;
            }
            if self.temp[pos] != 0 {
                return XzRet::OptionsError;
            }
            pos += 1;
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
        self.crc32 = 0;
        self.crc64 = 0;
        self.sha256 = sha256_init();
        XzRet::Ok
    }

    fn update_check(&mut self, data: &[u8]) {
        match self.check_type {
            1 => self.crc32 = xz_crc32(data, self.crc32),
            4 => self.crc64 = xz_crc64(data, self.crc64),
            10 => sha256_update(&mut self.sha256, data),
            _ => {}
        }
    }

    fn prepare_check(&mut self) {
        match self.check_type {
            4 => self.check[..8].copy_from_slice(&self.crc64.to_le_bytes()),
            10 => {
                let mut digest = [0u8; SHA256_DIGEST_SIZE];
                sha256_final(&mut self.sha256, &mut digest);
                self.check = digest;
            }
            _ => {}
        }
    }

    fn check_validate(&mut self, input: &[u8], in_pos: &mut usize) -> XzRet {
        let size = check_size(self.check_type);
        if size == 0 {
            return XzRet::StreamEnd;
        }
        if self.check_type == 1 {
            return self.crc32_validate(input, in_pos);
        }
        loop {
            if *in_pos == input.len() {
                return XzRet::Ok;
            }
            if self.check[self.pos as usize] != input[*in_pos] {
                return XzRet::DataError;
            }
            *in_pos += 1;
            self.pos += 1;
            if self.pos as usize >= size {
                self.pos = 0;
                self.crc32 = 0;
                return XzRet::StreamEnd;
            }
        }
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

fn check_size(check_type: u8) -> usize {
    match check_type {
        0 => 0,
        1 => 4,
        4 => 8,
        10 => 32,
        _ => 0,
    }
}

const fn crc64_xz_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xC96C_5795_D787_0F42
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC64_XZ_TABLE: [u64; 256] = crc64_xz_table();

fn xz_crc64(buf: &[u8], mut crc: u64) -> u64 {
    crc = !crc;
    for &byte in buf {
        crc = CRC64_XZ_TABLE[((crc as u8) ^ byte) as usize] ^ (crc >> 8);
    }
    !crc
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

    fn decode_single(stream: &[u8], out: &mut [u8]) -> (XzRet, usize) {
        let mut dec = XzDec::new(XzMode::Single, 0);
        let mut input_pos = 0usize;
        let mut out_pos = 0usize;
        let mut dict = [0u8; 1];
        let ret = dec.run(stream, &mut input_pos, out, &mut out_pos, &mut dict);
        (ret, out_pos)
    }

    const XZ_CRC64: &[u8] = b"\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4\x46\x02\x00\x21\x01\x16\x00\x00\x00\x74\x2f\xe5\xa3\xe0\x00\x45\x00\x28\x5d\x00\x25\x1b\xc9\x27\x0d\x04\xf1\x69\xbb\xb9\xaf\x24\xaf\x9b\x97\x08\x28\x68\x5f\xf8\x04\x84\x79\x15\xea\xed\xeb\x0e\x94\xb0\xc8\x10\xcd\x06\x3d\xc4\x48\xf8\x00\x00\x00\x77\xd6\xd8\xc3\x2c\x4e\x68\x0e\x00\x01\x44\x46\x8f\xdb\x2c\x2b\x1f\xb6\xf3\x7d\x01\x00\x00\x00\x00\x04\x59\x5a";
    const XZ_SHA256: &[u8] = b"\xfd7zXZ\x00\x00\x0a\xe1\xfb\x0c\xa1\x02\x00\x21\x01\x16\x00\x00\x00\x74\x2f\xe5\xa3\xe0\x00\x45\x00\x28\x5d\x00\x25\x1b\xc9\x27\x0d\x04\xf1\x69\xbb\xb9\xaf\x24\xaf\x9b\x97\x08\x28\x68\x5f\xf8\x04\x84\x79\x15\xea\xed\xeb\x0e\x94\xb0\xc8\x10\xcd\x06\x3d\xc4\x48\xf8\x00\x00\x00\x8b\x71\x20\x9c\x19\x7e\xad\x77\xf7\xec\x96\xda\x03\x52\x7c\x70\x84\x37\xb4\xd4\x19\x9c\xb0\xac\x94\xe0\x35\x67\xdc\x00\xa8\x11\x00\x01\x5c\x46\xd6\x43\x37\xa9\x18\x9b\x4b\x9a\x01\x00\x00\x00\x00\x0a\x59\x5a";
    const XZ_NONE: &[u8] = b"\xfd7zXZ\x00\x00\x00\xff\x12\xd9\x41\x02\x00\x21\x01\x16\x00\x00\x00\x74\x2f\xe5\xa3\xe0\x00\x45\x00\x28\x5d\x00\x25\x1b\xc9\x27\x0d\x04\xf1\x69\xbb\xb9\xaf\x24\xaf\x9b\x97\x08\x28\x68\x5f\xf8\x04\x84\x79\x15\xea\xed\xeb\x0e\x94\xb0\xc8\x10\xcd\x06\x3d\xc4\x48\xf8\x00\x00\x00\x00\x01\x3c\x46\x71\x28\xca\xcc\x06\x72\x9e\x7a\x01\x00\x00\x00\x00\x00\x59\x5a";
    const XZ_X86: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x01\x04\x00\x21\x01\x00\x00\xda\x33\xad\x03\xe0\x00\x50\x00\x30\x5d\x00\x74\x05\x3c\x19\x38\xb7\x16\x02\x55\x5a\x16\xd9\x77\xd7\x12\x54\x8b\xb4\xb3\x9f\xad\xef\xc4\xdf\x1c\x6e\x7e\x9e\x6b\xac\xb7\xac\x46\x2c\x5a\x5d\xf6\x68\x4b\x9e\xa1\xd3\x68\xfe\xcf\x53\x00\x00\x00\x9c\xc8\x90\xff\x00\x01\x48\x51\x44\x11\x4a\x04\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
    const PLAIN_X86: &[u8] = b"\xe8\x10\x00\x00\x00\x90\xe9\x20\x00\x00\x00Join us now and share the software Join us now and share the software ";
    const XZ_POWERPC: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x01\x05\x00\x21\x01\x16\x00\xa8\x55\x69\xd4\xe0\x00\x51\x00\x32\x5d\x00\x24\x00\x2c\x0a\x63\x08\xaa\x65\x9e\x89\x64\x56\xf8\xd5\x4e\x4b\xb2\x34\x9d\xc9\xca\x74\xa3\x31\xf5\x4a\x43\x98\x81\x92\xa9\x85\x36\x8c\xc3\x84\xda\x32\xb8\x6b\xd6\xb9\x2b\xd3\x48\x6e\x69\x0f\x00\x00\x00\x00\x00\xa2\x65\x8c\xbb\x00\x01\x4a\x52\x7c\x22\x75\xaf\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
    const PLAIN_POWERPC: &[u8] = b"\x48\x00\x00\x05\x60\x00\x00\x00\x48\x00\x01\x01Join us now and share the software Join us now and share the software ";
    const XZ_ARM: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x01\x07\x00\x21\x01\x16\x00\xa3\xf4\xa1\x99\xe0\x00\x51\x00\x32\x5d\x00\x01\x80\x91\xe1\x14\x75\x93\xa2\x4b\xe4\x90\xd9\x2b\x47\xcf\xf2\x12\x50\x03\xa9\xc7\xda\xf2\x8d\xf8\xf7\x8d\x75\x57\x7d\x4e\x63\xf3\xcf\x19\xe6\x65\xc4\x24\x57\x56\x12\x75\x31\x2d\xfa\x84\x40\x00\x00\x00\x00\x00\xec\xee\x57\x85\x00\x01\x4a\x52\x7c\x22\x75\xaf\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
    const PLAIN_ARM: &[u8] = b"\x01\x02\x03\xeb\x00\x00\x00\x00\x10\x00\x00\xebJoin us now and share the software Join us now and share the software ";
    const XZ_ARMTHUMB: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x01\x08\x00\x21\x01\x16\x00\x76\x46\xf7\x68\xe0\x00\x4f\x00\x32\x5d\x00\x00\x3c\x21\x48\xf2\xe5\x01\x06\xd6\x82\x1e\x85\xa5\x4b\xf3\xef\x91\x18\xfa\x4b\x5e\xfd\x6d\x9b\x88\xd0\x5a\x2c\x35\xce\x10\xdd\x23\x08\x19\x38\x85\x89\x13\xa6\x95\xa1\x77\x34\x23\xec\xf3\xe6\x80\x00\x00\x00\x00\xf4\xfb\x23\x39\x00\x01\x4a\x50\x50\x43\x7b\x41\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
    const PLAIN_ARMTHUMB: &[u8] = b"\x00\xf0\x10\xf8\x00\x00\x04\xf0\x20\xf8Join us now and share the software Join us now and share the software ";
    const XZ_SPARC: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x01\x09\x00\x21\x01\x16\x00\xd3\x95\xab\xa3\xe0\x00\x51\x00\x31\x5d\x00\x20\x00\x2c\x08\x01\x00\x3b\xde\xb0\x62\x8c\x3f\x7a\x9b\x7f\xf4\x6d\xb6\x99\x86\x71\x5f\xaf\x3b\xda\xfa\xfe\xcb\x23\x31\xab\x56\x89\xdf\xe0\x63\xb0\x91\xe4\x4a\x5d\x8e\x13\x91\xab\x1d\x7f\x00\x00\x00\x00\x00\x00\xba\x7c\x72\xa1\x00\x01\x49\x52\xbf\x71\x58\x84\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
    const PLAIN_SPARC: &[u8] = b"\x40\x00\x00\x04\x01\x00\x00\x00\x7f\xff\xff\xffJoin us now and share the software Join us now and share the software ";
    const XZ_ARM64: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x03\xc1\x3f\x58\x0a\x00\x21\x01\x08\x00\x00\x00\xf0\x16\xfa\x99\xe0\x00\x57\x00\x37\x5d\x00\x0f\x88\xc2\x80\xc7\xa0\x5c\x3e\xfb\x35\x49\x01\x10\x4e\x3d\x89\xab\xf0\x24\x70\xa0\xf3\xee\x39\x3b\x43\x35\xc3\x22\xdc\x66\xcb\xa3\xd4\x15\xb5\xe2\x0c\x94\x68\x76\xee\x12\x57\xbb\x32\x50\x16\xde\x5b\xae\x00\x00\x00\x00\x00\x00\xb9\x42\x55\xb6\x00\x01\x53\x58\x7a\x62\xa0\xd4\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
    const PLAIN_ARM64: &[u8] = b"\x1f\x20\x03\xd5\x08\x00\x00\x94\x00\x00\x00\xb0\x1f\x20\x03\xd5Join us now and share the software Join us now and share the software \x00\x00";
    const XZ_RISCV: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x03\xc1\x3e\x56\x0b\x00\x21\x01\x08\x00\x00\x00\xc2\xa6\x50\x72\xe0\x00\x55\x00\x36\x5d\x00\x09\x80\x33\x5e\x2e\x14\xc7\x6f\xd1\x93\xc3\xae\x02\x7b\x43\xdf\x8f\xcd\x77\x05\xa0\x44\xbc\xe0\x9b\x75\x8c\x3e\x6e\xd5\x3f\xe7\x78\x25\x73\x39\x63\x00\xf1\x70\x1c\xf7\x3e\xa2\x43\x3a\x9a\x30\xec\xb5\xa1\x20\x00\x00\x00\x00\x00\x78\x4b\x7d\xc8\x00\x01\x52\x56\x3c\x7e\x03\x2a\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
    const PLAIN_RISCV: &[u8] = b"\x13\x00\x00\x00\xef\x00\x80\x00\x97\x00\x00\x00\xe7\x80\x00\x00Join us now and share the software Join us now and share the software ";
    const XZ_IA64: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x01\x06\x00\x21\x01\x16\x00\x06\x27\xfd\x52\xe0\x00\x45\x00\x28\x5d\x00\x25\x1b\xc9\x27\x0d\x04\xf1\x69\xbb\xb9\xaf\x24\xaf\x9b\x97\x08\x28\x68\x5f\xf8\x04\x84\x79\x15\xea\xed\xeb\x0e\x94\xb0\xc8\x10\xcd\x06\x3d\xc4\x48\xf8\x00\x00\x00\xd2\x46\x44\x93\x00\x01\x40\x46\x8b\x1e\x40\x4f\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";

    #[test]
    fn xz_dec_verifies_crc64_sha256_and_none_checks() {
        assert_eq!(xz_crc64(b"123456789", 0), 0x995d_c9bb_df19_39fa);
        let mut out = [0u8; 128];
        let (ret, n) = decode_single(XZ_CRC64, &mut out);
        assert_eq!(ret, XzRet::StreamEnd);
        assert_eq!(&out[..n], PLAIN);

        let (ret, n) = decode_single(XZ_SHA256, &mut out);
        assert_eq!(ret, XzRet::StreamEnd);
        assert_eq!(&out[..n], PLAIN);

        let (ret, n) = decode_single(XZ_NONE, &mut out);
        assert_eq!(ret, XzRet::StreamEnd);
        assert_eq!(&out[..n], PLAIN);

        let mut bad = [0u8; 100];
        bad.copy_from_slice(XZ_CRC64);
        bad[80] ^= 1;
        let (ret, _) = decode_single(&bad, &mut out);
        assert_eq!(ret, XzRet::DataError);
    }

    #[test]
    fn xz_dec_applies_linux_bcj_filters() {
        let cases: [(&[u8], &[u8]); 7] = [
            (XZ_X86, PLAIN_X86),
            (XZ_POWERPC, PLAIN_POWERPC),
            (XZ_ARM, PLAIN_ARM),
            (XZ_ARMTHUMB, PLAIN_ARMTHUMB),
            (XZ_SPARC, PLAIN_SPARC),
            (XZ_ARM64, PLAIN_ARM64),
            (XZ_RISCV, PLAIN_RISCV),
        ];
        let mut out = [0u8; 128];
        for (stream, plain) in cases {
            let (ret, n) = decode_single(stream, &mut out);
            assert_eq!(ret, XzRet::StreamEnd);
            assert_eq!(&out[..n], plain);
        }

        let (ret, _) = decode_single(XZ_IA64, &mut out);
        assert_eq!(ret, XzRet::OptionsError);
    }

    #[test]
    fn xz_dec_bcj_prealloc_resumes_across_small_buffers() {
        let mut dec = XzDec::new(XzMode::Prealloc, 4096);
        let mut dict = [0u8; 4096];
        let mut out = [0u8; 81];
        let mut in_at = 0usize;
        let mut out_at = 0usize;
        loop {
            let in_end = (in_at + 7).min(XZ_X86.len());
            let out_end = (out_at + 5).min(out.len());
            let mut in_pos = 0usize;
            let mut out_pos = 0usize;
            let ret = dec.run(
                &XZ_X86[in_at..in_end],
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
        assert_eq!(&out[..out_at], PLAIN_X86);
    }

    #[test]
    fn xz_dec_single_mode_handles_multi_block_stream() {
        // Build a valid 2-block XZ stream (check_type = None) by repeating the single block
        // from XZ_NONE (bytes 12..72 = 60 bytes: 12-byte header + 48-byte LZMA2 + 0 pad).
        let block = &XZ_NONE[12..72];
        let mut stream = [0u8; 256];
        let mut pos = 0usize;
        // Stream header from XZ_NONE (12 bytes)
        stream[pos..pos + 12].copy_from_slice(&XZ_NONE[..12]);
        pos += 12;
        // Block 1
        stream[pos..pos + block.len()].copy_from_slice(block);
        pos += block.len();
        // Block 2
        stream[pos..pos + block.len()].copy_from_slice(block);
        pos += block.len();
        // Index: 0x00, count=2, (unpadded=60, uncompressed=70) x 2, pad to 4 bytes, crc32
        // Wait: in XZ_NONE, unpadded = 12 (hdr) + 48 (lzma2) = 60 (0x3c), uncompressed = 70 (0x46).
        let idx_start = pos;
        stream[pos] = 0x00;
        pos += 1;
        stream[pos] = 0x02; // 2 blocks
        pos += 1;
        for _ in 0..2 {
            stream[pos] = 0x3c; // unpadded = 60
            stream[pos + 1] = 0x46; // uncompressed = 70
            pos += 2;
        }
        while (pos - idx_start) & 3 != 0 {
            stream[pos] = 0;
            pos += 1;
        }
        let idx_crc = xz_crc32(&stream[idx_start..pos], 0);
        stream[pos..pos + 4].copy_from_slice(&idx_crc.to_le_bytes());
        pos += 4;
        let index_size = pos - idx_start;
        // Stream footer: crc32(backward_size + flags), backward_size = (index_size / 4) - 1, flags=[0,0], "YZ"
        let mut footer_body = [0u8; 6];
        let backward = ((index_size >> 2) - 1) as u32;
        footer_body[..4].copy_from_slice(&backward.to_le_bytes());
        footer_body[4] = 0;
        footer_body[5] = 0;
        let footer_crc = xz_crc32(&footer_body, 0);
        stream[pos..pos + 4].copy_from_slice(&footer_crc.to_le_bytes());
        pos += 4;
        stream[pos..pos + 6].copy_from_slice(&footer_body);
        pos += 6;
        stream[pos..pos + 2].copy_from_slice(b"YZ");
        pos += 2;

        let mut out = [0u8; 256];
        let (ret, n) = decode_single(&stream[..pos], &mut out);
        assert_eq!(ret, XzRet::StreamEnd);
        assert_eq!(n, PLAIN.len() * 2);
        assert_eq!(&out[..PLAIN.len()], PLAIN);
        assert_eq!(&out[PLAIN.len()..n], PLAIN);
    }

    #[test]
    fn xz_dec_rejects_nonzero_rc_init_byte_and_overlong_vli() {
        // Non-zero range-coder init byte (XZ[30] is 0x00, mutate to 0x01).
        let mut bad_rc = [0u8; 96];
        bad_rc.copy_from_slice(XZ);
        assert_eq!(bad_rc[30], 0x00);
        bad_rc[30] = 0x01;
        let mut out = [0u8; 128];
        let (ret, _) = decode_single(&bad_rc, &mut out);
        assert_eq!(ret, XzRet::DataError);

        // Overlong VLI (10 continuation bytes) must return DataError without shift panic,
        // even if dec_vli is called again afterwards.
        let mut dec = XzDec::new(XzMode::Prealloc, 4096);
        let overlong = [0x81u8; 12];
        let mut pos = 0usize;
        assert_eq!(dec.dec_vli(&overlong, &mut pos), XzRet::DataError);
        assert_eq!(dec.dec_vli(&overlong, &mut pos), XzRet::DataError);
    }
}
