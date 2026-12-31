//! Deterministic, zero-allocation RFC 8439 ChaCha20 block function, stream cipher, and HChaCha20.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// RFC 8439 "expand 32-byte k" state constants in little-endian word order.
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
const fn quarter_round(mut a: u32, mut b: u32, mut c: u32, mut d: u32) -> (u32, u32, u32, u32) {
    a = a.wrapping_add(b);
    d ^= a;
    d = d.rotate_left(16);

    c = c.wrapping_add(d);
    b ^= c;
    b = b.rotate_left(12);

    a = a.wrapping_add(b);
    d ^= a;
    d = d.rotate_left(8);

    c = c.wrapping_add(d);
    b ^= c;
    b = b.rotate_left(7);

    (a, b, c, d)
}

#[inline]
const fn chacha20_rounds(mut s: [u32; 16]) -> [u32; 16] {
    let mut i: usize = 0;
    while i < 10 {
        // Column rounds
        (s[0], s[4], s[8], s[12]) = quarter_round(s[0], s[4], s[8], s[12]);
        (s[1], s[5], s[9], s[13]) = quarter_round(s[1], s[5], s[9], s[13]);
        (s[2], s[6], s[10], s[14]) = quarter_round(s[2], s[6], s[10], s[14]);
        (s[3], s[7], s[11], s[15]) = quarter_round(s[3], s[7], s[11], s[15]);
        // Diagonal rounds
        (s[0], s[5], s[10], s[15]) = quarter_round(s[0], s[5], s[10], s[15]);
        (s[1], s[6], s[11], s[12]) = quarter_round(s[1], s[6], s[11], s[12]);
        (s[2], s[7], s[8], s[13]) = quarter_round(s[2], s[7], s[8], s[13]);
        (s[3], s[4], s[9], s[14]) = quarter_round(s[3], s[4], s[9], s[14]);
        i = i.saturating_add(1);
    }
    s
}

#[inline]
const fn load_key(key: &[u8; 32]) -> [u32; 8] {
    let k = *key;
    [
        u32::from_le_bytes([k[0], k[1], k[2], k[3]]),
        u32::from_le_bytes([k[4], k[5], k[6], k[7]]),
        u32::from_le_bytes([k[8], k[9], k[10], k[11]]),
        u32::from_le_bytes([k[12], k[13], k[14], k[15]]),
        u32::from_le_bytes([k[16], k[17], k[18], k[19]]),
        u32::from_le_bytes([k[20], k[21], k[22], k[23]]),
        u32::from_le_bytes([k[24], k[25], k[26], k[27]]),
        u32::from_le_bytes([k[28], k[29], k[30], k[31]]),
    ]
}

/// Generates a single 64-byte RFC 8439 ChaCha20 keystream block.
#[must_use]
pub const fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let k = load_key(key);
    let n = *nonce;
    let init = [
        CONSTANTS[0],
        CONSTANTS[1],
        CONSTANTS[2],
        CONSTANTS[3],
        k[0],
        k[1],
        k[2],
        k[3],
        k[4],
        k[5],
        k[6],
        k[7],
        counter,
        u32::from_le_bytes([n[0], n[1], n[2], n[3]]),
        u32::from_le_bytes([n[4], n[5], n[6], n[7]]),
        u32::from_le_bytes([n[8], n[9], n[10], n[11]]),
    ];

    let w = chacha20_rounds(init);
    let b0 = w[0].wrapping_add(init[0]).to_le_bytes();
    let b1 = w[1].wrapping_add(init[1]).to_le_bytes();
    let b2 = w[2].wrapping_add(init[2]).to_le_bytes();
    let b3 = w[3].wrapping_add(init[3]).to_le_bytes();
    let b4 = w[4].wrapping_add(init[4]).to_le_bytes();
    let b5 = w[5].wrapping_add(init[5]).to_le_bytes();
    let b6 = w[6].wrapping_add(init[6]).to_le_bytes();
    let b7 = w[7].wrapping_add(init[7]).to_le_bytes();
    let b8 = w[8].wrapping_add(init[8]).to_le_bytes();
    let b9 = w[9].wrapping_add(init[9]).to_le_bytes();
    let b10 = w[10].wrapping_add(init[10]).to_le_bytes();
    let b11 = w[11].wrapping_add(init[11]).to_le_bytes();
    let b12 = w[12].wrapping_add(init[12]).to_le_bytes();
    let b13 = w[13].wrapping_add(init[13]).to_le_bytes();
    let b14 = w[14].wrapping_add(init[14]).to_le_bytes();
    let b15 = w[15].wrapping_add(init[15]).to_le_bytes();

    [
        b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3], b3[0],
        b3[1], b3[2], b3[3], b4[0], b4[1], b4[2], b4[3], b5[0], b5[1], b5[2], b5[3], b6[0], b6[1],
        b6[2], b6[3], b7[0], b7[1], b7[2], b7[3], b8[0], b8[1], b8[2], b8[3], b9[0], b9[1], b9[2],
        b9[3], b10[0], b10[1], b10[2], b10[3], b11[0], b11[1], b11[2], b11[3], b12[0], b12[1],
        b12[2], b12[3], b13[0], b13[1], b13[2], b13[3], b14[0], b14[1], b14[2], b14[3], b15[0],
        b15[1], b15[2], b15[3],
    ]
}

/// Encrypts or decrypts `buf` in place using RFC 8439 ChaCha20 starting at `initial_counter`.
pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
    let mut counter = initial_counter;
    let (blocks, rem) = buf.as_chunks_mut::<64>();
    for block in blocks {
        let ks = chacha20_block(key, counter, nonce);
        for (dst, &k) in block.iter_mut().zip(ks.iter()) {
            *dst ^= k;
        }
        counter = counter.wrapping_add(1);
    }
    if !rem.is_empty() {
        let ks = chacha20_block(key, counter, nonce);
        for (dst, &k) in rem.iter_mut().zip(ks.iter()) {
            *dst ^= k;
        }
    }
}

/// Derives a 32-byte subkey using HChaCha20 (XChaCha20 key derivation).
#[must_use]
pub const fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let k = load_key(key);
    let n = *nonce;
    let init = [
        CONSTANTS[0],
        CONSTANTS[1],
        CONSTANTS[2],
        CONSTANTS[3],
        k[0],
        k[1],
        k[2],
        k[3],
        k[4],
        k[5],
        k[6],
        k[7],
        u32::from_le_bytes([n[0], n[1], n[2], n[3]]),
        u32::from_le_bytes([n[4], n[5], n[6], n[7]]),
        u32::from_le_bytes([n[8], n[9], n[10], n[11]]),
        u32::from_le_bytes([n[12], n[13], n[14], n[15]]),
    ];

    let s = chacha20_rounds(init);
    let b0 = s[0].to_le_bytes();
    let b1 = s[1].to_le_bytes();
    let b2 = s[2].to_le_bytes();
    let b3 = s[3].to_le_bytes();
    let b4 = s[12].to_le_bytes();
    let b5 = s[13].to_le_bytes();
    let b6 = s[14].to_le_bytes();
    let b7 = s[15].to_le_bytes();

    [
        b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3], b3[0],
        b3[1], b3[2], b3[3], b4[0], b4[1], b4[2], b4[3], b5[0], b5[1], b5[2], b5[3], b6[0], b6[1],
        b6[2], b6[3], b7[0], b7[1], b7[2], b7[3],
    ]
}
