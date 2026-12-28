// SPDX-License-Identifier: GPL-2.0-only
//! xxHash matching Linux `lib/xxhash.c`.
//!
//! `xxh64` hashes a byte slice with a seed. Streaming uses [`Xxh64State`].

const PRIME64_1: u64 = 11_400_714_785_074_694_791;
const PRIME64_2: u64 = 14_029_467_366_897_019_727;
const PRIME64_3: u64 = 1_609_587_929_392_839_161;
const PRIME64_4: u64 = 9_650_029_242_287_828_579;
const PRIME64_5: u64 = 2_870_177_450_012_600_261;

fn rotl64(x: u64, r: u32) -> u64 {
    x.rotate_left(r)
}

fn le64(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(buf)
}

fn le32(bytes: &[u8]) -> u32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&bytes[..4]);
    u32::from_le_bytes(buf)
}

fn xxh64_round(acc: u64, input: u64) -> u64 {
    let mut acc = acc.wrapping_add(input.wrapping_mul(PRIME64_2));
    acc = rotl64(acc, 31);
    acc.wrapping_mul(PRIME64_1)
}

fn xxh64_merge_round(acc: u64, val: u64) -> u64 {
    let val = xxh64_round(0, val);
    (acc ^ val).wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

fn xxh64_avalanche(mut h64: u64, input: &[u8], total_len: u64) -> u64 {
    h64 = h64.wrapping_add(total_len);
    let mut p = 0;
    let n = input.len();

    while p + 8 <= n {
        let k1 = xxh64_round(0, le64(&input[p..]));
        h64 ^= k1;
        h64 = rotl64(h64, 27)
            .wrapping_mul(PRIME64_1)
            .wrapping_add(PRIME64_4);
        p += 8;
    }

    if p + 4 <= n {
        h64 ^= u64::from(le32(&input[p..])).wrapping_mul(PRIME64_1);
        h64 = rotl64(h64, 23)
            .wrapping_mul(PRIME64_2)
            .wrapping_add(PRIME64_3);
        p += 4;
    }

    while p < n {
        h64 ^= u64::from(input[p]).wrapping_mul(PRIME64_5);
        h64 = rotl64(h64, 11).wrapping_mul(PRIME64_1);
        p += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(PRIME64_3);
    h64 ^= h64 >> 32;
    h64
}

/// Calculate the 64-bit xxHash of `input` with `seed`.
pub fn xxh64(input: &[u8], seed: u64) -> u64 {
    let n = input.len();
    let mut p = 0;
    let h64 = if n >= 32 {
        let limit = n - 32;
        let mut v1 = seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2);
        let mut v2 = seed.wrapping_add(PRIME64_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME64_1);

        loop {
            v1 = xxh64_round(v1, le64(&input[p..]));
            p += 8;
            v2 = xxh64_round(v2, le64(&input[p..]));
            p += 8;
            v3 = xxh64_round(v3, le64(&input[p..]));
            p += 8;
            v4 = xxh64_round(v4, le64(&input[p..]));
            p += 8;
            if p > limit {
                break;
            }
        }

        let mut h64 = rotl64(v1, 1)
            .wrapping_add(rotl64(v2, 7))
            .wrapping_add(rotl64(v3, 12))
            .wrapping_add(rotl64(v4, 18));
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        xxh64_merge_round(h64, v4)
    } else {
        seed.wrapping_add(PRIME64_5)
    };

    xxh64_avalanche(h64, &input[p..], n as u64)
}

/// Private xxh64 streaming state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Xxh64State {
    total_len: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
    mem: [u8; 32],
    memsize: u32,
}

impl Xxh64State {
    /// Reset the state to start a new hashing operation with `seed`.
    pub fn reset(seed: u64) -> Self {
        Self {
            total_len: 0,
            v1: seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2),
            v2: seed.wrapping_add(PRIME64_2),
            v3: seed,
            v4: seed.wrapping_sub(PRIME64_1),
            mem: [0; 32],
            memsize: 0,
        }
    }

    /// Hash `input` and update the state.
    pub fn update(&mut self, input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        let mut p = 0;
        let n = input.len();
        let memsize = self.memsize as usize;

        if memsize + n < 32 {
            self.mem[memsize..memsize + n].copy_from_slice(input);
            self.memsize += n as u32;
            return;
        }

        if memsize > 0 {
            let fill = 32 - memsize;
            self.mem[memsize..].copy_from_slice(&input[..fill]);
            self.v1 = xxh64_round(self.v1, le64(&self.mem[0..]));
            self.v2 = xxh64_round(self.v2, le64(&self.mem[8..]));
            self.v3 = xxh64_round(self.v3, le64(&self.mem[16..]));
            self.v4 = xxh64_round(self.v4, le64(&self.mem[24..]));
            p = fill;
            self.memsize = 0;
        }

        if p + 32 <= n {
            let limit = n - 32;
            let mut v1 = self.v1;
            let mut v2 = self.v2;
            let mut v3 = self.v3;
            let mut v4 = self.v4;
            loop {
                v1 = xxh64_round(v1, le64(&input[p..]));
                p += 8;
                v2 = xxh64_round(v2, le64(&input[p..]));
                p += 8;
                v3 = xxh64_round(v3, le64(&input[p..]));
                p += 8;
                v4 = xxh64_round(v4, le64(&input[p..]));
                p += 8;
                if p > limit {
                    break;
                }
            }
            self.v1 = v1;
            self.v2 = v2;
            self.v3 = v3;
            self.v4 = v4;
        }

        if p < n {
            let rest = n - p;
            self.mem[..rest].copy_from_slice(&input[p..]);
            self.memsize = rest as u32;
        }
    }

    /// Produce the current xxh64 hash. The state is left unchanged.
    pub fn digest(&self) -> u64 {
        let h64 = if self.total_len >= 32 {
            let mut h64 = rotl64(self.v1, 1)
                .wrapping_add(rotl64(self.v2, 7))
                .wrapping_add(rotl64(self.v3, 12))
                .wrapping_add(rotl64(self.v4, 18));
            h64 = xxh64_merge_round(h64, self.v1);
            h64 = xxh64_merge_round(h64, self.v2);
            h64 = xxh64_merge_round(h64, self.v3);
            xxh64_merge_round(h64, self.v4)
        } else {
            self.v3.wrapping_add(PRIME64_5)
        };
        xxh64_avalanche(h64, &self.mem[..self.memsize as usize], self.total_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_LEN: usize = 222;
    const PRIME32: u64 = 2_654_435_761;
    const PRIME64_GEN: u64 = 11_400_714_785_074_694_797;

    fn test_buf() -> [u8; TEST_LEN] {
        let mut buf = [0u8; TEST_LEN];
        let mut byte_gen = PRIME32;
        for slot in &mut buf {
            *slot = (byte_gen >> 56) as u8;
            byte_gen = byte_gen.wrapping_mul(PRIME64_GEN);
        }
        buf
    }

    #[test]
    fn xxh64_matches_linux_kunit_vectors() {
        let buf = test_buf();
        let cases = [
            (0, 0, 0xEF46_DB37_51D8_E999),
            (1, 0, 0xE934_A84A_DB05_2768),
            (3, 0, 0xFF7E_1959_CB50_794A),
            (4, 0, 0x9136_A0DC_A574_57EE),
            (5, 0, 0x9B04_6FB1_397F_09A5),
            (8, 0, 0xCDBC_F538_E71D_1348),
            (14, 0, 0x8282_DCC4_994E_35C8),
            (15, 0, 0x1807_1931_6D62_2D84),
            (16, 0, 0x98C9_0B57_FDFC_B55C),
            (17, 0, 0x0D39_A2D0_51A3_0C2C),
            (31, 0, 0x299B_39A2_90E6_D783),
            (32, 0, 0x18B2_1649_2BB4_4B70),
            (33, 0, 0x55C8_DC3E_578F_5B59),
            (63, 0, 0xA9EF_BE0F_A0F3_F4E7),
            (64, 0, 0xEF55_8F8A_CAC2_B5CD),
            (65, 0, 0xDE0F_20DC_2631_AF7A),
            (100, 0, 0x4BFE_019C_D91D_9EA4),
            (222, 0, 0xB641_AE8C_B691_C174),
            (0, 0x9E37_79B1, 0xAC75_FDA2_929B_17EF),
            (1, 0x9E37_79B1, 0x5014_6076_43A9_B4C3),
            (222, 0x9E37_79B1, 0x20CB_8AB7_AE10_C14A),
            (0, 0x9E37_79B9_7F4A_7C15, 0xC434_9FC9_3C01_0000),
            (222, 0x9E37_79B9_7F4A_7C15, 0x8CDF_13BA_7F24_1D67),
        ];
        for (len, seed, hash) in cases {
            assert_eq!(xxh64(&buf[..len], seed), hash);
        }
    }

    #[test]
    fn streaming_matches_oneshot() {
        let buf = test_buf();
        let seed = 0x9E37_79B1;
        let expect = xxh64(&buf, seed);
        for split in 0..=TEST_LEN {
            let mut state = Xxh64State::reset(seed);
            state.update(&buf[..split]);
            state.update(&buf[split..]);
            assert_eq!(state.digest(), expect);
        }
        let mut state = Xxh64State::reset(seed);
        for byte in buf {
            state.update(&[byte]);
        }
        assert_eq!(state.digest(), expect);
        assert_eq!(state.digest(), expect);
    }
}
