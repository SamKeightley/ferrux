//! Deterministic, zero-allocation NIST SP 800-38D GHASH (`GF(2^128)` universal hash for AES-GCM).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// NIST SP 800-38D reduction constant `R = 0xE1 || 0^120` in big-endian bit order.
const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

/// Multiplies two elements in `GF(2^128)` using NIST SP 800-38D Algorithm 1.
#[inline]
const fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = y;
    let mut i: u32 = 0;
    while i < 128 {
        if ((x >> (127u32.saturating_sub(i))) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= R;
        }
        i = i.saturating_add(1);
    }
    z
}

/// Streaming NIST SP 800-38D GHASH accumulator over 128-bit blocks.
#[derive(Debug, Clone, Copy)]
pub struct GHash {
    h: u128,
    y: u128,
}

impl GHash {
    /// Initializes a new GHASH instance with hash subkey `h`.
    #[must_use]
    pub const fn new(h: &[u8; 16]) -> Self {
        Self {
            h: u128::from_be_bytes(*h),
            y: 0,
        }
    }

    /// Absorbs a single 16-byte block: `Y_i = (Y_{i-1} ^ X_i) * H`.
    pub const fn update_block(&mut self, block: &[u8; 16]) {
        let x = u128::from_be_bytes(*block);
        self.y = gf128_mul(self.y ^ x, self.h);
    }

    /// Absorbs arbitrary-length bytes, zero-padding the final partial block to 16 bytes.
    pub fn update_padded(&mut self, data: &[u8]) {
        let (blocks, rem) = data.as_chunks::<16>();
        for block in blocks {
            self.update_block(block);
        }
        if !rem.is_empty() {
            let mut last = [0u8; 16];
            if let Some(dst) = last.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.update_block(&last);
        }
    }

    /// Returns the final 16-byte GHASH digest.
    #[must_use]
    pub const fn finalize(self) -> [u8; 16] {
        self.y.to_be_bytes()
    }
}

/// Computes one-shot `GHASH_H(A, C)` including the 64-bit big-endian bit-length footer block.
#[must_use]
pub fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut state = GHash::new(h);
    state.update_padded(aad);
    state.update_padded(ciphertext);

    let aad_bits = (aad.len() as u64).wrapping_mul(8).to_be_bytes();
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8).to_be_bytes();
    let footer = [
        aad_bits[0],
        aad_bits[1],
        aad_bits[2],
        aad_bits[3],
        aad_bits[4],
        aad_bits[5],
        aad_bits[6],
        aad_bits[7],
        ct_bits[0],
        ct_bits[1],
        ct_bits[2],
        ct_bits[3],
        ct_bits[4],
        ct_bits[5],
        ct_bits[6],
        ct_bits[7],
    ];
    state.update_block(&footer);
    state.finalize()
}
