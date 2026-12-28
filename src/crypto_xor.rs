// SPDX-License-Identifier: GPL-2.0-or-later
//! Crypto XOR helpers matching Linux `lib/crypto/utils.c`.
//!
//! `__crypto_xor` writes `src1 ^ src2` into `dst`. `crypto_xor` XORs `src`
//! into `dst`. `crypto_xor_cpy` writes the XOR of two sources into `dst`.
//! The compared length is the shortest of the provided buffers and `len`.

fn xor_bytes(dst: &mut [u8], src1: &[u8], src2: &[u8], len: usize) {
    let n = len.min(dst.len()).min(src1.len()).min(src2.len());
    let mut offset = 0usize;
    while offset + 8 <= n {
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        a.copy_from_slice(&src1[offset..offset + 8]);
        b.copy_from_slice(&src2[offset..offset + 8]);
        let word = u64::from_le_bytes(a) ^ u64::from_le_bytes(b);
        dst[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
        offset += 8;
    }
    while offset + 4 <= n {
        let mut a = [0u8; 4];
        let mut b = [0u8; 4];
        a.copy_from_slice(&src1[offset..offset + 4]);
        b.copy_from_slice(&src2[offset..offset + 4]);
        let word = u32::from_le_bytes(a) ^ u32::from_le_bytes(b);
        dst[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        offset += 4;
    }
    while offset + 2 <= n {
        let mut a = [0u8; 2];
        let mut b = [0u8; 2];
        a.copy_from_slice(&src1[offset..offset + 2]);
        b.copy_from_slice(&src2[offset..offset + 2]);
        let word = u16::from_le_bytes(a) ^ u16::from_le_bytes(b);
        dst[offset..offset + 2].copy_from_slice(&word.to_le_bytes());
        offset += 2;
    }
    while offset < n {
        dst[offset] = src1[offset] ^ src2[offset];
        offset += 1;
    }
}

/// Linux `__crypto_xor`.
pub fn __crypto_xor(dst: &mut [u8], src1: &[u8], src2: &[u8], len: usize) {
    xor_bytes(dst, src1, src2, len);
}

/// Linux `crypto_xor`. XORs `src` into `dst`.
pub fn crypto_xor(dst: &mut [u8], src: &[u8], size: usize) {
    let n = size.min(dst.len()).min(src.len());
    let mut saved = [0u8; 64];
    let mut offset = 0usize;
    while offset < n {
        let chunk = (n - offset).min(saved.len());
        saved[..chunk].copy_from_slice(&dst[offset..offset + chunk]);
        xor_bytes(
            &mut dst[offset..offset + chunk],
            &saved[..chunk],
            &src[offset..offset + chunk],
            chunk,
        );
        offset += chunk;
    }
}

/// Linux `crypto_xor_cpy`.
pub fn crypto_xor_cpy(dst: &mut [u8], src1: &[u8], src2: &[u8], size: usize) {
    xor_bytes(dst, src1, src2, size);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect_xor(a: &[u8], b: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..a.len() {
            out[i] = a[i] ^ b[i];
        }
        out
    }

    #[test]
    fn crypto_xor_matches_byte_xor_for_many_lengths() {
        let mut src1 = [0u8; 32];
        let mut src2 = [0u8; 32];
        for i in 0..32 {
            src1[i] = (i as u8).wrapping_mul(3);
            src2[i] = (i as u8).wrapping_mul(5).wrapping_add(1);
        }
        for len in [0usize, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32] {
            let want = expect_xor(&src1[..len], &src2[..len]);
            let mut dst = [0u8; 32];
            __crypto_xor(&mut dst, &src1, &src2, len);
            assert_eq!(&dst[..len], &want[..len], "len {len}");
            let mut cpy = [0u8; 32];
            crypto_xor_cpy(&mut cpy, &src1, &src2, len);
            assert_eq!(&cpy[..len], &want[..len], "cpy len {len}");
            let mut inplace = src1;
            crypto_xor(&mut inplace, &src2, len);
            assert_eq!(&inplace[..len], &want[..len], "inplace len {len}");
            assert_eq!(&inplace[len..], &src1[len..], "tail len {len}");
        }
    }

    #[test]
    fn crypto_xor_zero_length_is_a_noop() {
        let mut dst = [0x5au8; 4];
        crypto_xor(&mut dst, &[0xff; 4], 0);
        crypto_xor_cpy(&mut dst, &[1; 4], &[2; 4], 0);
        assert_eq!(dst, [0x5a; 4]);
    }
}
