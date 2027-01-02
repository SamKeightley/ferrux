// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux::bunzip2::bunzip2;
use ferrux::decompress::{DecompressWorkspace, decompress};
use ferrux::lz4::{lz4_compress_bound, lz4_compress_default, lz4_decompress_safe};
use ferrux::lzo::{lzo1x_1_compress, lzo1x_decompress_safe};
use ferrux::sw842::sw842_decompress;
use ferrux::xz_dec::{XzDec, XzMode, XzRet};
use ferrux::zlib_inflate::{Z_FINISH, Z_NO_FLUSH, Z_OK, ZInflate};
use ferrux::zstd::{zstd_decompress, zstd_is_error};
use ferrux::zstd_stream::{
    ZstdInBuffer, ZstdOutBuffer, zstd_decompress_stream, zstd_init_dstream, zstd_reset_dstream,
};

const CASES: usize = 500;
const OUT_CAP: usize = 4096;

const GZIP_SEED: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x0a\xcb\x48\xcd\xc9\xc9\x57\x48\xaf\xca\x2c\x00\x00\x19\x6a\xd2\xdf\x0a\x00\x00\x00";
const ZLIB_SEED: &[u8] =
    b"\x78\x9c\xcb\x48\xcd\xc9\xc9\x57\x48\xaf\xca\x2c\x00\x00\x16\x39\x04\x19";
const RAW_DEFLATE_SEED: &[u8] = b"\xcb\x48\xcd\xc9\xc9\x57\x48\xaf\xca\x2c\x00\x00";
const BZIP2_SEED: &[u8] = b"\x42\x5a\x68\x31\x31\x41\x59\x26\x53\x59\xc7\x0a\xcc\x90\x00\x00\x02\x19\x80\x40\x00\x10\x00\x12\x65\xc2\x10\x20\x00\x31\x03\x40\xd0\x20\x01\xa6\x9a\x1e\xe4\xe0\x2d\xdc\x7c\x5d\xc9\x14\xe1\x42\x43\x1c\x2b\x32\x40";
const LZMA_SEED: &[u8] = b"\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x34\x19\x49\xee\x8d\xe9\x16\xfd\x57\x57\x31\x29\x26\xa6\x23\x2d\xff\xfc\x5a\xa0\x00";
const XZ_SEED: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x00\x21\x01\x16\x00\x00\x00\x74\x2f\xe5\xa3\xe0\x00\x45\x00\x28\x5d\x00\x25\x1b\xc9\x27\x0d\x04\xf1\x69\xbb\xb9\xaf\x24\xaf\x9b\x97\x08\x28\x68\x5f\xf8\x04\x84\x79\x15\xea\xed\xeb\x0e\x94\xb0\xc8\x10\xcd\x06\x3d\xc4\x48\xf8\x00\x00\x00\xd2\x46\x44\x93\x00\x01\x40\x46\x8b\x1e\x40\x4f\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
const ZSTD_SEED: &[u8] = b"\x28\xb5\x2f\xfd\x04\x50\xf5\x00\x00\xb8\x54\x68\x65\x20\x61\x6c\x67\x6f\x72\x69\x74\x68\x6d\x20\x69\x73\x20\x7a\x73\x74\x64\x2e\x20\x01\x00\x55\x73\x36\x01\x6b\xf4\x13\x35";
const LZO_FRAME_SEED: &[u8] = b"\x89\x4c\x5a\x4f\x00\x0d\x0a\x1a\x0a\x09\x40\x20\x50\x09\x40\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x23\x00\x00\x00\x23\x00\x00\x00\x00\x68\x65\x6c\x6c\x6f\x20\x6c\x7a\x6f\x20\x70\x61\x79\x6c\x6f\x61\x64\x20\x68\x65\x6c\x6c\x6f\x20\x6c\x7a\x6f\x20\x70\x61\x79\x6c\x6f\x61\x64\x00\x00\x00\x00";
const SW842_SEEDS: [&[u8]; 3] = [
    &[0xe6, 0x40, 0x3c, 0x00, 0x00, 0x00, 0x00],
    &[
        0xe7, 0x68, 0x08, 0x10, 0x18, 0x20, 0x2f, 0xa9, 0x67, 0xfc, 0x07, 0xc0,
    ],
    &[0xe6, 0xc0, 0xf0, 0x00, 0x00, 0x00, 0x00],
];

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let val = self.next_u64();
        let b = u64::try_from(bound).unwrap_or(u64::MAX);
        let rem = val.checked_rem(b).unwrap_or(0);
        usize::try_from(rem).unwrap_or(0)
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn mutate_input(&mut self, seed: &[u8], case: usize, preserve_prefix: usize) -> Vec<u8> {
        if (case & 7) == 7 {
            let len = self.next_usize(192);
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                raw.push(self.next_byte());
            }
            return raw;
        }
        let mut buf = seed.to_vec();
        match case & 3 {
            0 => {
                // Flip 1..=6 bytes (often keeping magic prefix intact so inner decoder runs).
                let flips = self.next_usize(6).saturating_add(1);
                let start = if (self.next_u64() & 1) == 0 && buf.len() > preserve_prefix {
                    preserve_prefix
                } else {
                    0
                };
                for _ in 0..flips {
                    if buf.len() <= start {
                        break;
                    }
                    let span = buf.len().saturating_sub(start);
                    let off = start.saturating_add(self.next_usize(span));
                    if let Some(slot) = buf.get_mut(off) {
                        *slot ^= self.next_byte();
                    }
                }
            }
            1 => {
                // Truncate at arbitrary byte offset.
                let cut = self.next_usize(buf.len().saturating_add(1));
                buf.truncate(cut);
            }
            2 => {
                // Inject boundary bytes (0x00, 0xFF, 0x7F, 0x80).
                let flips = self.next_usize(4).saturating_add(1);
                let start = if buf.len() > preserve_prefix {
                    preserve_prefix
                } else {
                    0
                };
                for _ in 0..flips {
                    if buf.len() <= start {
                        break;
                    }
                    let span = buf.len().saturating_sub(start);
                    let off = start.saturating_add(self.next_usize(span));
                    let edge = match self.next_u64() & 3 {
                        0 => 0x00,
                        1 => 0xFF,
                        2 => 0x7F,
                        _ => 0x80,
                    };
                    if let Some(slot) = buf.get_mut(off) {
                        *slot = edge;
                    }
                }
            }
            _ => {
                // Append trailing garbage.
                let extra = self.next_usize(48).saturating_add(1);
                for _ in 0..extra {
                    buf.push(self.next_byte());
                }
            }
        }
        buf
    }
}

#[test]
fn adversarial_zstd_decompress_never_panics() {
    let mut rng = XorShift64::new(0x257D_0000_0000_4B10);
    let mut out = vec![0u8; OUT_CAP];

    for case in 0..CASES {
        let input = rng.mutate_input(ZSTD_SEED, case, 4);
        let cap = if (case & 15) == 0 {
            rng.next_usize(64)
        } else {
            out.len()
        };
        if let Some(dst) = out.get_mut(..cap) {
            let res = zstd_decompress(dst, &input);
            if !zstd_is_error(res) {
                assert!(res <= dst.len());
            }
        }
    }
}

#[test]
fn adversarial_zstd_decompress_stream_never_panics() {
    let mut rng = XorShift64::new(0x257D_578E_0000_4B11);
    let mut ws = vec![0u8; 8192];
    let mut out = vec![0u8; OUT_CAP];

    let stream_opt = zstd_init_dstream(&mut ws, &[]);
    assert!(stream_opt.is_some());
    let Some(mut stream) = stream_opt else {
        return;
    };

    for case in 0..CASES {
        let _ = zstd_reset_dstream(&mut stream);
        let input = rng.mutate_input(ZSTD_SEED, case, 4);
        let chunk_size = rng.next_usize(17).saturating_add(1);
        let mut cursor = 0usize;
        let mut steps = 0usize;

        while cursor <= input.len() && steps < 64 {
            steps = steps.saturating_add(1);
            let end = cursor.saturating_add(chunk_size).min(input.len());
            let slice = input.get(cursor..end).unwrap_or(&[]);
            let mut in_buf = ZstdInBuffer { src: slice, pos: 0 };
            let mut out_buf = ZstdOutBuffer {
                dst: &mut out,
                pos: 0,
            };
            let ret = zstd_decompress_stream(&mut stream, &mut out_buf, &mut in_buf);
            assert!(out_buf.pos <= out.len());
            if ret == 0 || zstd_is_error(ret) {
                break;
            }
            if end == input.len() && in_buf.pos == slice.len() {
                break;
            }
            cursor = cursor.saturating_add(in_buf.pos.max(1)).min(input.len());
        }
    }
}

#[test]
fn adversarial_zlib_inflate_never_panics() {
    let mut rng = XorShift64::new(0x211B_0000_0000_4B12);
    let mut st = Box::new(ZInflate::new());
    let mut out = vec![0u8; OUT_CAP];
    let modes: [(i32, &[u8], usize); 3] = [
        (15, ZLIB_SEED, 2),
        (-15, RAW_DEFLATE_SEED, 0),
        (-9, RAW_DEFLATE_SEED, 0),
    ];

    for case in 0..CASES {
        let mode_idx = case.checked_rem(modes.len()).unwrap_or(0);
        let (wbits, seed, prefix) = modes.get(mode_idx).copied().unwrap_or((15, ZLIB_SEED, 2));
        assert_eq!(st.init2(wbits), Z_OK);
        let input = rng.mutate_input(seed, case, prefix);
        let flush = if (case & 1) == 0 {
            Z_FINISH
        } else {
            Z_NO_FLUSH
        };
        let cap = if (case & 15) == 0 {
            rng.next_usize(32)
        } else {
            out.len()
        };
        if let Some(dst) = out.get_mut(..cap) {
            let (_ret, consumed, written) = st.inflate(&input, dst, flush);
            assert!(consumed <= input.len());
            assert!(written <= dst.len());
        }
    }
}

#[test]
fn adversarial_xz_dec_never_panics() {
    let mut rng = XorShift64::new(0x0058_2DEC_0000_4B13);
    let mut single = Box::new(XzDec::new(XzMode::Single, 0));
    let mut prealloc = Box::new(XzDec::new(XzMode::Prealloc, 4096));
    let mut dict = vec![0u8; 4096];
    let mut out = vec![0u8; OUT_CAP];

    for case in 0..CASES {
        let input = rng.mutate_input(XZ_SEED, case, 6);
        let mut in_pos = 0usize;
        let mut out_pos = 0usize;

        if (case & 1) == 0 {
            single.reset();
            let _ = single.run(&input, &mut in_pos, &mut out, &mut out_pos, &mut dict);
            assert!(in_pos <= input.len());
            assert!(out_pos <= out.len());
        } else {
            prealloc.reset();
            let mut steps = 0usize;
            while steps < 32 {
                steps = steps.saturating_add(1);
                let prev_in = in_pos;
                let prev_out = out_pos;
                let ret = prealloc.run(&input, &mut in_pos, &mut out, &mut out_pos, &mut dict);
                assert!(in_pos <= input.len());
                assert!(out_pos <= out.len());
                if ret != XzRet::Ok || (in_pos == prev_in && out_pos == prev_out) {
                    break;
                }
            }
        }
    }
}

#[test]
fn adversarial_lz4_decompress_safe_never_panics() {
    let plain = b"ferrux adversarial lz4 seed payload ferrux adversarial lz4 seed payload!";
    let bound = lz4_compress_bound(plain.len());
    let mut packed = vec![0u8; bound];
    let packed_len = lz4_compress_default(plain, &mut packed);
    assert!(packed_len > 0);
    let seed = packed.get(..packed_len).unwrap_or(&[]).to_vec();

    let mut rng = XorShift64::new(0x1240_0000_0000_4B14);
    let mut out = vec![0u8; OUT_CAP];

    for case in 0..CASES {
        let input = rng.mutate_input(&seed, case, 0);
        let cap = if (case & 15) == 0 {
            rng.next_usize(32)
        } else {
            out.len()
        };
        if let Some(dst) = out.get_mut(..cap) {
            let ret = lz4_decompress_safe(&input, dst);
            if ret >= 0 {
                let written = usize::try_from(ret).unwrap_or(usize::MAX);
                assert!(written <= dst.len());
            }
        }
    }
}

#[test]
fn adversarial_lzo1x_decompress_safe_never_panics() {
    let plain = b"ferrux adversarial lzo1x seed payload ferrux adversarial lzo1x seed payload!";
    let mut packed = vec![0u8; 256];
    let (code, packed_len) = lzo1x_1_compress(plain, &mut packed);
    assert_eq!(code, 0);
    let seed = packed.get(..packed_len).unwrap_or(&[]).to_vec();

    let mut rng = XorShift64::new(0x1201_0000_0000_4B15);
    let mut out = vec![0u8; OUT_CAP];

    for case in 0..CASES {
        let input = rng.mutate_input(&seed, case, 0);
        let cap = if (case & 15) == 0 {
            rng.next_usize(32)
        } else {
            out.len()
        };
        if let Some(dst) = out.get_mut(..cap) {
            let (_status, written) = lzo1x_decompress_safe(&input, dst);
            assert!(written <= dst.len());
        }
    }
}

#[test]
fn adversarial_bunzip2_never_panics() {
    let mut rng = XorShift64::new(0xB219_2000_0000_4B16);
    let mut dbuf = vec![0u32; 100_000];
    let mut out = vec![0u8; OUT_CAP];

    for case in 0..CASES {
        let input = rng.mutate_input(BZIP2_SEED, case, 4);
        let cap = if (case & 15) == 0 {
            rng.next_usize(32)
        } else {
            out.len()
        };
        if let Some(dst) = out.get_mut(..cap)
            && let Ok(written) = bunzip2(&input, dst, &mut dbuf)
        {
            assert!(written <= dst.len());
        }
    }
}

#[test]
fn adversarial_sw842_decompress_never_panics() {
    let mut rng = XorShift64::new(0x0842_0000_0000_4B17);
    let mut out = vec![0u8; OUT_CAP];

    for case in 0..CASES {
        let seed_idx = case.checked_rem(SW842_SEEDS.len()).unwrap_or(0);
        let seed = SW842_SEEDS.get(seed_idx).copied().unwrap_or(&[]);
        let input = rng.mutate_input(seed, case, 0);
        let cap = if (case & 15) == 0 {
            rng.next_usize(32)
        } else {
            out.len()
        };
        if let Some(dst) = out.get_mut(..cap)
            && let Ok(written) = sw842_decompress(&input, dst)
        {
            assert!(written <= dst.len());
        }
    }
}

#[test]
fn adversarial_decompress_dispatcher_never_panics() {
    // Build a valid LZ4 legacy frame seed too.
    let plain = b"hello unlz4 adversarial";
    let mut lz4_packed = vec![0u8; lz4_compress_bound(plain.len())];
    let packed_len = lz4_compress_default(plain, &mut lz4_packed);
    assert!(packed_len > 0);
    let mut lz4_frame = Vec::with_capacity(8usize.saturating_add(packed_len));
    lz4_frame.extend_from_slice(&0x184C_2102u32.to_le_bytes());
    lz4_frame.extend_from_slice(&(packed_len as u32).to_le_bytes());
    lz4_frame.extend_from_slice(lz4_packed.get(..packed_len).unwrap_or(&[]));

    let seeds: [&[u8]; 7] = [
        GZIP_SEED,
        BZIP2_SEED,
        LZMA_SEED,
        XZ_SEED,
        LZO_FRAME_SEED,
        &lz4_frame,
        ZSTD_SEED,
    ];

    let mut rng = XorShift64::new(0xDEC0_0000_0000_4B18);
    let mut bzip2_ws = vec![0u32; 100_000];
    let mut lzma_ws = vec![0u16; 8192];
    let mut xz_ws = vec![0u8; 4096];
    let mut out = vec![0u8; OUT_CAP];

    for case in 0..CASES {
        let seed_idx = case.checked_rem(seeds.len()).unwrap_or(0);
        let seed = seeds.get(seed_idx).copied().unwrap_or(&[]);
        let input = rng.mutate_input(seed, case, 2);
        let mut ws = DecompressWorkspace {
            bzip2: &mut bzip2_ws,
            lzma: &mut lzma_ws,
            xz: &mut xz_ws,
        };
        if let Ok(written) = decompress(&input, &mut out, &mut ws) {
            assert!(written <= out.len());
        }
    }
}
