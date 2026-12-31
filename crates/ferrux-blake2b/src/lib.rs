//! Deterministic, zero-allocation RFC 7693 BLAKE2b-512 cryptographic hash.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// BLAKE2b input block size in bytes (`128`).
pub const BLOCK_LEN: usize = 128;

/// BLAKE2b-512 digest size in bytes (`64`).
pub const DIGEST_LEN: usize = 64;

/// Maximum supported key length in bytes (`64`).
pub const MAX_KEY_LEN: usize = 64;

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn get_u64(arr: &[u64; 16], idx: usize) -> u64 {
    arr.get(idx).copied().unwrap_or(0)
}

fn set_u64(arr: &mut [u64; 16], idx: usize, val: u64) {
    if let Some(slot) = arr.get_mut(idx) {
        *slot = val;
    }
}

fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    let mut va = get_u64(v, a).wrapping_add(get_u64(v, b)).wrapping_add(x);
    let mut vd = (get_u64(v, d) ^ va).rotate_right(32);
    let mut vc = get_u64(v, c).wrapping_add(vd);
    let mut vb = (get_u64(v, b) ^ vc).rotate_right(24);
    va = va.wrapping_add(vb).wrapping_add(y);
    vd = (vd ^ va).rotate_right(16);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(63);
    set_u64(v, a, va);
    set_u64(v, b, vb);
    set_u64(v, c, vc);
    set_u64(v, d, vd);
}

fn load_block_words(block: &[u8; BLOCK_LEN]) -> [u64; 16] {
    let mut m = [0u64; 16];
    for (i, slot) in m.iter_mut().enumerate() {
        let start = i.wrapping_mul(8);
        let end = start.wrapping_add(8);
        if let Some(slice) = block.get(start..end)
            && let Ok(bytes) = <[u8; 8]>::try_from(slice)
        {
            *slot = u64::from_le_bytes(bytes);
        }
    }
    m
}

fn compress(h: &mut [u64; 8], block: &[u8; BLOCK_LEN], t: u128, last: bool) {
    let m = load_block_words(block);
    let mut v = [0u64; 16];
    if let Some(dst) = v.get_mut(..8) {
        dst.copy_from_slice(h);
    }
    if let Some(dst) = v.get_mut(8..16) {
        dst.copy_from_slice(&IV);
    }
    let v12 = get_u64(&v, 12) ^ (t as u64);
    let v13 = get_u64(&v, 13) ^ ((t >> 64) as u64);
    set_u64(&mut v, 12, v12);
    set_u64(&mut v, 13, v13);
    if last {
        let v14 = !get_u64(&v, 14);
        set_u64(&mut v, 14, v14);
    }

    for s in &SIGMA {
        let ms = |i: usize| -> u64 {
            let idx = s.get(i).copied().unwrap_or(0);
            get_u64(&m, idx)
        };
        g(&mut v, 0, 4, 8, 12, ms(0), ms(1));
        g(&mut v, 1, 5, 9, 13, ms(2), ms(3));
        g(&mut v, 2, 6, 10, 14, ms(4), ms(5));
        g(&mut v, 3, 7, 11, 15, ms(6), ms(7));
        g(&mut v, 0, 5, 10, 15, ms(8), ms(9));
        g(&mut v, 1, 6, 11, 12, ms(10), ms(11));
        g(&mut v, 2, 7, 8, 13, ms(12), ms(13));
        g(&mut v, 3, 4, 9, 14, ms(14), ms(15));
    }

    for (i, slot) in h.iter_mut().enumerate() {
        *slot ^= get_u64(&v, i) ^ get_u64(&v, i.wrapping_add(8));
    }
}

/// Streaming RFC 7693 BLAKE2b-512 hasher.
#[derive(Clone, Debug)]
pub struct Blake2b {
    h: [u64; 8],
    t: u128,
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
}

impl Default for Blake2b {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2b {
    /// Create a new unkeyed BLAKE2b-512 hasher.
    pub const fn new() -> Self {
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ (DIGEST_LEN as u64);
        Self {
            h,
            t: 0,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
        }
    }

    /// Create a new keyed BLAKE2b-512 hasher, validating `key.len() <= 64`.
    pub fn new_keyed(key: &[u8]) -> Result<Self, Errno> {
        if key.len() > MAX_KEY_LEN {
            return Err(Errno::Einval);
        }
        if key.is_empty() {
            return Ok(Self::new());
        }
        let mut h = IV;
        let key_len_u64 = key.len() as u64;
        h[0] ^= 0x0101_0000 ^ (key_len_u64 << 8) ^ (DIGEST_LEN as u64);
        let mut buf = [0u8; BLOCK_LEN];
        if let Some(dst) = buf.get_mut(..key.len()) {
            dst.copy_from_slice(key);
        }
        Ok(Self {
            h,
            t: 0,
            buf,
            buf_len: BLOCK_LEN,
        })
    }

    /// Reset this hasher back to the initial unkeyed BLAKE2b-512 state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Absorb `input` bytes into the hasher state.
    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buf_len == BLOCK_LEN {
                self.t = self.t.wrapping_add(BLOCK_LEN as u128);
                compress(&mut self.h, &self.buf, self.t, false);
                self.buf_len = 0;
            }
            let space = BLOCK_LEN.saturating_sub(self.buf_len);
            let take = if input.len() < space {
                input.len()
            } else {
                space
            };
            let end = self.buf_len.saturating_add(take);
            if let (Some(dst), Some(src)) = (self.buf.get_mut(self.buf_len..end), input.get(..take))
            {
                dst.copy_from_slice(src);
            }
            self.buf_len = end;
            input = input.get(take..).unwrap_or(&[]);
        }
    }

    /// Finalize the hash and return the 64-byte BLAKE2b-512 digest.
    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        self.t = self.t.wrapping_add(self.buf_len as u128);
        if let Some(tail) = self.buf.get_mut(self.buf_len..) {
            tail.fill(0);
        }
        compress(&mut self.h, &self.buf, self.t, true);

        let mut out = [0u8; DIGEST_LEN];
        for (i, &word) in self.h.iter().enumerate() {
            let start = i.wrapping_mul(8);
            let end = start.wrapping_add(8);
            if let Some(dst) = out.get_mut(start..end) {
                dst.copy_from_slice(&word.to_le_bytes());
            }
        }
        out
    }
}

/// Compute the one-shot unkeyed BLAKE2b-512 digest of `data`.
pub fn blake2b_512(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hasher = Blake2b::new();
    hasher.update(data);
    hasher.finalize()
}
