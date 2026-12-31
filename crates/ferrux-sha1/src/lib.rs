//! Deterministic, zero-allocation FIPS 180-4 SHA-1 hash implementation
//! (for legacy protocol checksums, Git object IDs, and WebSocket handshakes).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

const INIT_STATE: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    let (word_chunks, _) = block.as_chunks::<4>();
    for (slot, chunk) in w.iter_mut().zip(word_chunks.iter()) {
        *slot = u32::from_be_bytes(*chunk);
    }

    for i in 16usize..80 {
        let w3 = w.get(i.wrapping_sub(3)).copied().unwrap_or(0);
        let w8 = w.get(i.wrapping_sub(8)).copied().unwrap_or(0);
        let w14 = w.get(i.wrapping_sub(14)).copied().unwrap_or(0);
        let w16 = w.get(i.wrapping_sub(16)).copied().unwrap_or(0);
        let val = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
        if let Some(slot) = w.get_mut(i) {
            *slot = val;
        }
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, wi) in w.iter().copied().enumerate() {
        let (f, k) = if i < 20 {
            ((b & c) | ((!b) & d), 0x5a82_7999u32)
        } else if i < 40 {
            (b ^ c ^ d, 0x6ed9_eba1u32)
        } else if i < 60 {
            ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32)
        } else {
            (b ^ c ^ d, 0xca62_c1d6u32)
        };

        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    let [s0, s1, s2, s3, s4] = state;
    *s0 = s0.wrapping_add(a);
    *s1 = s1.wrapping_add(b);
    *s2 = s2.wrapping_add(c);
    *s3 = s3.wrapping_add(d);
    *s4 = s4.wrapping_add(e);
}

/// Streaming FIPS 180-4 SHA-1 hasher.
#[derive(Debug, Clone, Copy)]
pub struct Sha1 {
    state: [u32; 5],
    buffer: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    /// Creates a new SHA-1 hasher initialized to the FIPS 180-4 IV.
    pub const fn new() -> Self {
        Self {
            state: INIT_STATE,
            buffer: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Resets the hasher back to its initial state.
    pub const fn reset(&mut self) {
        self.state = INIT_STATE;
        self.buffer = [0u8; 64];
        self.buf_len = 0;
        self.total_len = 0;
    }

    /// Absorbs `data` into the hasher state.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64usize.saturating_sub(self.buf_len);
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buffer
                    .get_mut(self.buf_len..self.buf_len.wrapping_add(take)),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len = self.buf_len.wrapping_add(take);
            data = data.get(take..).unwrap_or(&[]);

            if self.buf_len == 64 {
                compress(&mut self.state, &self.buffer);
                self.buf_len = 0;
            }
        }

        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            compress(&mut self.state, block);
        }

        if !rem.is_empty() {
            if let Some(dst) = self.buffer.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.buf_len = rem.len();
        }
    }

    /// Finalizes the digest and returns the 20-byte big-endian SHA-1 hash.
    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);

        if let Some(slot) = self.buffer.get_mut(self.buf_len) {
            *slot = 0x80;
        }
        self.buf_len = self.buf_len.wrapping_add(1);

        if self.buf_len > 56 {
            if let Some(tail) = self.buffer.get_mut(self.buf_len..) {
                tail.fill(0);
            }
            compress(&mut self.state, &self.buffer);
            self.buffer.fill(0);
            self.buf_len = 0;
        } else if let Some(mid) = self.buffer.get_mut(self.buf_len..56) {
            mid.fill(0);
        }

        if let Some(len_slot) = self.buffer.get_mut(56..64) {
            len_slot.copy_from_slice(&bit_len.to_be_bytes());
        }
        compress(&mut self.state, &self.buffer);

        let mut out = [0u8; 20];
        let (out_words, _) = out.as_chunks_mut::<4>();
        for (dst, word) in out_words.iter_mut().zip(self.state.iter().copied()) {
            *dst = word.to_be_bytes();
        }
        out
    }
}

/// Computes the one-shot FIPS 180-4 SHA-1 digest of `data`.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize()
}