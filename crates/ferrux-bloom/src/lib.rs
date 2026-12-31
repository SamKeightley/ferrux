//! Deterministic, zero-allocation fixed-capacity Bloom filter using Kirsch-Mitzenmacher double hashing.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

const FNV_OFFSET_1: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_1: u64 = 0x0000_0100_0000_01b3;

const FNV_OFFSET_2: u64 = 0x8422_2325_cbf2_9ce4;
const FNV_PRIME_2: u64 = 0x0000_01b3_0000_0101;

fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn hash_pair(item: &[u8]) -> (u64, u64) {
    let mut h1 = FNV_OFFSET_1;
    let mut h2 = FNV_OFFSET_2;
    for &b in item {
        let byte = u64::from(b);
        h1 ^= byte;
        h1 = h1.wrapping_mul(FNV_PRIME_1);
        h2 ^= byte.wrapping_add(0x9E);
        h2 = h2.wrapping_mul(FNV_PRIME_2);
    }
    (mix64(h1), mix64(h2) | 1)
}

/// Fixed-capacity, zero-allocation Bloom filter backed by `WORDS` 64-bit words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BloomFilter<const WORDS: usize> {
    words: [u64; WORDS],
    num_hashes: u8,
}

impl<const WORDS: usize> BloomFilter<WORDS> {
    /// Create a new empty Bloom filter with `num_hashes` clamped to `1..=16`.
    pub const fn new(num_hashes: u8) -> Self {
        let clamped = if num_hashes < 1 {
            1
        } else if num_hashes > 16 {
            16
        } else {
            num_hashes
        };
        Self {
            words: [0u64; WORDS],
            num_hashes: clamped,
        }
    }

    /// Clear all bits in the filter.
    pub fn clear(&mut self) {
        self.words.fill(0);
    }

    /// Total number of bits in the filter (`WORDS * 64`).
    pub const fn bit_count(&self) -> usize {
        WORDS.saturating_mul(64)
    }

    /// Number of bits currently set to `1`.
    pub fn ones_count(&self) -> usize {
        let mut total: usize = 0;
        for &w in &self.words {
            total = total.saturating_add(w.count_ones() as usize);
        }
        total
    }

    /// Returns `true` if no bits are set.
    pub fn is_empty(&self) -> bool {
        self.ones_count() == 0
    }

    /// Configured number of hash probes (`1..=16`).
    pub const fn num_hashes(&self) -> u8 {
        self.num_hashes
    }

    /// Insert `item` into the filter.
    pub fn insert(&mut self, item: &[u8]) {
        let bits = self.bit_count() as u64;
        if bits == 0 {
            return;
        }
        let (h1, h2) = hash_pair(item);
        for i in 0..self.num_hashes {
            let combined = h1.wrapping_add(u64::from(i).wrapping_mul(h2));
            let Some(rem) = combined.checked_rem(bits) else {
                return;
            };
            let bit_idx = rem as usize;
            let word_idx = bit_idx >> 6;
            let bit_mask = 1u64 << (bit_idx & 63);
            if let Some(word) = self.words.get_mut(word_idx) {
                *word |= bit_mask;
            }
        }
    }

    /// Check whether `item` may be present in the filter (zero false negatives).
    pub fn contains(&self, item: &[u8]) -> bool {
        let bits = self.bit_count() as u64;
        if bits == 0 {
            return false;
        }
        let (h1, h2) = hash_pair(item);
        for i in 0..self.num_hashes {
            let combined = h1.wrapping_add(u64::from(i).wrapping_mul(h2));
            let Some(rem) = combined.checked_rem(bits) else {
                return false;
            };
            let bit_idx = rem as usize;
            let word_idx = bit_idx >> 6;
            let bit_mask = 1u64 << (bit_idx & 63);
            let Some(&word) = self.words.get(word_idx) else {
                return false;
            };
            if (word & bit_mask) == 0 {
                return false;
            }
        }
        true
    }

    /// Merge `other` into `self` using bitwise OR.
    pub fn union_with(&mut self, other: &Self) {
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst |= src;
        }
    }
}
