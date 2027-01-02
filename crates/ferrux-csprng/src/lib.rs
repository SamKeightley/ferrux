//! Deterministic, reseedable RFC 8439 ChaCha20 CSPRNG for Ferrux `getrandom(2)`.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap cryptographic
//! pseudorandom number generator with:
//! - RFC 8439 ChaCha20 quarter-round and 20-round block function (wrapping/checked arithmetic only).
//! - Explicit entropy-pool mixing for `seed` / `reseed` operations.
//! - Counter rollover protection preventing silent keystream reuse.
//! - Linux `getrandom(2)` flag handling (`GRND_NONBLOCK`, `GRND_RANDOM`, `GRND_INSECURE`).
//! - Deterministic state snapshots and [`DeterministicHasher`]-based state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use ferrux_types::{DeterministicHasher, Errno};

/// RFC 8439 ChaCha20 state constants (`"expand 32-byte k"` in little-endian words).
pub const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// ChaCha20 key size in bytes (256 bits).
pub const KEY_LEN: usize = 32;

/// RFC 8439 ChaCha20 nonce size in bytes (96 bits).
pub const NONCE_LEN: usize = 12;

/// ChaCha20 output block size in bytes (512 bits).
pub const BLOCK_LEN: usize = 64;

/// Internal entropy pool size in bytes.
pub const POOL_LEN: usize = 64;

/// Domain-separation counter used when deriving a fresh key/nonce from the entropy pool.
const DERIVE_BLOCK_COUNTER: u32 = u32::MAX;

/// Domain-separation nonce used when deriving a fresh key/nonce from the entropy pool.
const DERIVE_NONCE: [u8; NONCE_LEN] = [
    0x46, 0x45, 0x52, 0x52, // "FERR"
    0x55, 0x58, 0x52, 0x4e, // "UXRN"
    0x47, 0x00, 0x00, 0x01, // "G\0\0\x01"
];

/// Linux `GRND_NONBLOCK` flag (`include/uapi/linux/random.h`).
pub const GRND_NONBLOCK: u32 = 0x0001;

/// Linux `GRND_RANDOM` flag (`include/uapi/linux/random.h`).
pub const GRND_RANDOM: u32 = 0x0002;

/// Linux `GRND_INSECURE` flag (`include/uapi/linux/random.h`).
pub const GRND_INSECURE: u32 = 0x0004;

/// Bitmask of all recognized `getrandom(2)` flags.
const GRND_VALID_FLAGS: u32 = GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE;

/// Errors returned by [`ChaCha20Csprng`] and `getrandom(2)` flag validation.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CsprngError {
    /// The generator has not been seeded yet.
    Unseeded,
    /// Unknown flag bits were passed to `getrandom(2)`.
    InvalidFlags(u32),
    /// The 32-bit ChaCha20 block counter is exhausted; reseed is required before emitting more bytes.
    CounterExhausted,
    /// An empty entropy buffer was supplied to [`ChaCha20Csprng::seed`] or [`ChaCha20Csprng::reseed`].
    EmptyEntropy,
}

impl CsprngError {
    /// Maps this CSPRNG error to its corresponding Linux [`Errno`].
    #[must_use]
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::Unseeded => Errno::Eagain,
            Self::InvalidFlags(_) | Self::EmptyEntropy => Errno::Einval,
            Self::CounterExhausted => Errno::Eoverflow,
        }
    }
}

impl fmt::Display for CsprngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unseeded => f.write_str("csprng is not seeded"),
            Self::InvalidFlags(bits) => write!(f, "invalid getrandom flags: {bits:#x}"),
            Self::CounterExhausted => {
                f.write_str("chacha20 block counter exhausted; reseed required")
            }
            Self::EmptyEntropy => f.write_str("entropy input must not be empty"),
        }
    }
}

/// Decoded `getrandom(2)` flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct GetRandomFlags(u32);

impl GetRandomFlags {
    /// Decodes raw `GRND_*` flag bits, rejecting unknown bits with [`CsprngError::InvalidFlags`].
    pub const fn from_raw(raw: u32) -> Result<Self, CsprngError> {
        if (raw & !GRND_VALID_FLAGS) != 0 {
            return Err(CsprngError::InvalidFlags(raw));
        }
        Ok(Self(raw))
    }

    /// Returns the raw validated flag bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if `GRND_NONBLOCK` is set.
    #[must_use]
    pub const fn is_nonblock(self) -> bool {
        (self.0 & GRND_NONBLOCK) != 0
    }

    /// Returns `true` if `GRND_RANDOM` is set.
    #[must_use]
    pub const fn is_random(self) -> bool {
        (self.0 & GRND_RANDOM) != 0
    }

    /// Returns `true` if `GRND_INSECURE` is set.
    #[must_use]
    pub const fn is_insecure(self) -> bool {
        (self.0 & GRND_INSECURE) != 0
    }
}

/// Pure RFC 8439 §2.1 ChaCha20 quarter-round over four 32-bit words.
#[inline]
#[must_use]
pub const fn quarter_round_vals(
    mut a: u32,
    mut b: u32,
    mut c: u32,
    mut d: u32,
) -> (u32, u32, u32, u32) {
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

/// In-place RFC 8439 §2.1 ChaCha20 quarter-round over four mutable 32-bit references.
#[inline]
pub fn chacha20_quarter_round(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
    let (na, nb, nc, nd) = quarter_round_vals(*a, *b, *c, *d);
    *a = na;
    *b = nb;
    *c = nc;
    *d = nd;
}

/// Reads four consecutive bytes in little-endian order into a `u32`.
#[inline]
const fn le_u32(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// RFC 8439 §2.3 ChaCha20 block function.
///
/// Transforms a 256-bit `key`, 32-bit `counter`, and 96-bit `nonce` into a
/// 64-byte pseudorandom block using 20 rounds (10 column + 10 diagonal double-rounds).
#[must_use]
pub fn chacha20_block(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
) -> [u8; BLOCK_LEN] {
    let [c0, c1, c2, c3] = CHACHA20_CONSTANTS;
    let [
        k0,
        k1,
        k2,
        k3,
        k4,
        k5,
        k6,
        k7,
        k8,
        k9,
        k10,
        k11,
        k12,
        k13,
        k14,
        k15,
        k16,
        k17,
        k18,
        k19,
        k20,
        k21,
        k22,
        k23,
        k24,
        k25,
        k26,
        k27,
        k28,
        k29,
        k30,
        k31,
    ] = *key;
    let [n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11] = *nonce;

    let init0 = c0;
    let init1 = c1;
    let init2 = c2;
    let init3 = c3;
    let init4 = le_u32(k0, k1, k2, k3);
    let init5 = le_u32(k4, k5, k6, k7);
    let init6 = le_u32(k8, k9, k10, k11);
    let init7 = le_u32(k12, k13, k14, k15);
    let init8 = le_u32(k16, k17, k18, k19);
    let init9 = le_u32(k20, k21, k22, k23);
    let init10 = le_u32(k24, k25, k26, k27);
    let init11 = le_u32(k28, k29, k30, k31);
    let init12 = counter;
    let init13 = le_u32(n0, n1, n2, n3);
    let init14 = le_u32(n4, n5, n6, n7);
    let init15 = le_u32(n8, n9, n10, n11);

    let mut x0 = init0;
    let mut x1 = init1;
    let mut x2 = init2;
    let mut x3 = init3;
    let mut x4 = init4;
    let mut x5 = init5;
    let mut x6 = init6;
    let mut x7 = init7;
    let mut x8 = init8;
    let mut x9 = init9;
    let mut x10 = init10;
    let mut x11 = init11;
    let mut x12 = init12;
    let mut x13 = init13;
    let mut x14 = init14;
    let mut x15 = init15;

    let mut round = 0u8;
    while round < 10 {
        // Column rounds
        (x0, x4, x8, x12) = quarter_round_vals(x0, x4, x8, x12);
        (x1, x5, x9, x13) = quarter_round_vals(x1, x5, x9, x13);
        (x2, x6, x10, x14) = quarter_round_vals(x2, x6, x10, x14);
        (x3, x7, x11, x15) = quarter_round_vals(x3, x7, x11, x15);
        // Diagonal rounds
        (x0, x5, x10, x15) = quarter_round_vals(x0, x5, x10, x15);
        (x1, x6, x11, x12) = quarter_round_vals(x1, x6, x11, x12);
        (x2, x7, x8, x13) = quarter_round_vals(x2, x7, x8, x13);
        (x3, x4, x9, x14) = quarter_round_vals(x3, x4, x9, x14);
        round = round.wrapping_add(1);
    }

    let words: [u32; 16] = [
        x0.wrapping_add(init0),
        x1.wrapping_add(init1),
        x2.wrapping_add(init2),
        x3.wrapping_add(init3),
        x4.wrapping_add(init4),
        x5.wrapping_add(init5),
        x6.wrapping_add(init6),
        x7.wrapping_add(init7),
        x8.wrapping_add(init8),
        x9.wrapping_add(init9),
        x10.wrapping_add(init10),
        x11.wrapping_add(init11),
        x12.wrapping_add(init12),
        x13.wrapping_add(init13),
        x14.wrapping_add(init14),
        x15.wrapping_add(init15),
    ];

    let mut out = [0u8; BLOCK_LEN];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words.iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Deterministic, value-type snapshot of a [`ChaCha20Csprng`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsprngSnapshot {
    pub key: [u8; KEY_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub counter: u32,
    pub pool: [u8; POOL_LEN],
    pub block_buf: [u8; BLOCK_LEN],
    pub block_offset: usize,
    pub seeded: bool,
    pub reseed_count: u64,
    pub bytes_generated: u64,
}

impl CsprngSnapshot {
    /// Computes a deterministic 64-bit hash over the complete CSPRNG state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&self.key);
        h.write_bytes(&self.nonce);
        h.write_bytes(&self.counter.to_le_bytes());
        h.write_bytes(&self.pool);
        h.write_bytes(&self.block_buf);
        h.write_bytes(&(self.block_offset as u64).to_le_bytes());
        h.write_bytes(&[u8::from(self.seeded)]);
        h.write_bytes(&self.reseed_count.to_le_bytes());
        h.write_bytes(&self.bytes_generated.to_le_bytes());
        h.finish()
    }
}

/// Deterministic, reseedable ChaCha20 CSPRNG suitable for `getrandom(2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaCha20Csprng {
    key: [u8; KEY_LEN],
    nonce: [u8; NONCE_LEN],
    counter: u32,
    pool: [u8; POOL_LEN],
    block_buf: [u8; BLOCK_LEN],
    block_offset: usize,
    seeded: bool,
    reseed_count: u64,
    bytes_generated: u64,
}

impl Default for ChaCha20Csprng {
    fn default() -> Self {
        Self::new()
    }
}

impl ChaCha20Csprng {
    /// Creates a new unseeded CSPRNG with zeroed internal state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            key: [0u8; KEY_LEN],
            nonce: [0u8; NONCE_LEN],
            counter: 0,
            pool: [0u8; POOL_LEN],
            block_buf: [0u8; BLOCK_LEN],
            block_offset: BLOCK_LEN,
            seeded: false,
            reseed_count: 0,
            bytes_generated: 0,
        }
    }

    /// Creates a new CSPRNG seeded from `entropy`.
    pub fn from_seed(entropy: &[u8]) -> Result<Self, CsprngError> {
        let mut rng = Self::new();
        rng.seed(entropy)?;
        Ok(rng)
    }

    /// Restores a CSPRNG from a previously captured [`CsprngSnapshot`].
    #[must_use]
    pub const fn from_snapshot(snapshot: CsprngSnapshot) -> Self {
        Self {
            key: snapshot.key,
            nonce: snapshot.nonce,
            counter: snapshot.counter,
            pool: snapshot.pool,
            block_buf: snapshot.block_buf,
            block_offset: snapshot.block_offset,
            seeded: snapshot.seeded,
            reseed_count: snapshot.reseed_count,
            bytes_generated: snapshot.bytes_generated,
        }
    }

    /// Returns `true` if the generator has been seeded at least once.
    #[must_use]
    pub const fn is_seeded(&self) -> bool {
        self.seeded
    }

    /// Returns the next 32-bit ChaCha20 block counter value to be consumed.
    #[must_use]
    pub const fn counter(&self) -> u32 {
        self.counter
    }

    /// Returns the number of `seed` / `reseed` operations performed.
    #[must_use]
    pub const fn reseed_count(&self) -> u64 {
        self.reseed_count
    }

    /// Returns the total number of output bytes emitted since creation.
    #[must_use]
    pub const fn bytes_generated(&self) -> u64 {
        self.bytes_generated
    }

    /// Returns the number of full ChaCha20 blocks remaining before counter rollover protection triggers.
    ///
    /// Block counter `u32::MAX` is reserved for key/nonce derivation during reseeding.
    #[must_use]
    pub const fn blocks_remaining(&self) -> u32 {
        DERIVE_BLOCK_COUNTER.saturating_sub(self.counter)
    }

    /// Mixes arbitrary bytes into the internal 64-byte entropy pool without activating or reseeding.
    pub fn mix_entropy(&mut self, entropy: &[u8]) {
        let mut len_tag = (entropy.len() as u64).to_le_bytes();
        for (slot, tag_byte) in self.pool.iter_mut().zip(len_tag.iter_mut()) {
            *slot = slot.wrapping_add(*tag_byte).rotate_left(3);
        }

        let mut pool_idx = 0usize;
        for &byte in entropy {
            if let Some(slot) = self.pool.get_mut(pool_idx) {
                *slot = (*slot ^ byte).rotate_left(5).wrapping_add(0x9e);
            }
            pool_idx = pool_idx.wrapping_add(1);
            if pool_idx >= POOL_LEN {
                pool_idx = 0;
                self.compress_pool();
            }
        }
        self.compress_pool();
    }

    /// Seeds the generator from non-empty `entropy`, resetting the block counter to `0`.
    pub fn seed(&mut self, entropy: &[u8]) -> Result<(), CsprngError> {
        if entropy.is_empty() {
            return Err(CsprngError::EmptyEntropy);
        }
        self.pool = [0u8; POOL_LEN];
        self.key = [0u8; KEY_LEN];
        self.nonce = [0u8; NONCE_LEN];
        self.bytes_generated = 0;
        self.mix_entropy(entropy);
        self.derive_key_and_nonce();
        self.seeded = true;
        self.reseed_count = self.reseed_count.saturating_add(1);
        Ok(())
    }

    /// Reseeds the generator by mixing non-empty `entropy` into the existing pool and key state.
    pub fn reseed(&mut self, entropy: &[u8]) -> Result<(), CsprngError> {
        if entropy.is_empty() {
            return Err(CsprngError::EmptyEntropy);
        }
        // Fold current key and reseed generation into the pool so reseeds always diverge.
        let count_bytes = self.reseed_count.to_le_bytes();
        for (slot, kb) in self.pool.iter_mut().zip(self.key.iter()) {
            *slot ^= *kb;
        }
        for (slot, cb) in self.pool.iter_mut().skip(KEY_LEN).zip(count_bytes.iter()) {
            *slot = slot.wrapping_add(*cb);
        }
        self.mix_entropy(entropy);
        self.derive_key_and_nonce();
        self.seeded = true;
        self.reseed_count = self.reseed_count.saturating_add(1);
        Ok(())
    }

    /// Fills `out` with pseudorandom bytes, returning [`CsprngError::Unseeded`] if unseeded
    /// or [`CsprngError::CounterExhausted`] if the block counter hits its rollover limit.
    pub fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CsprngError> {
        if !self.seeded {
            return Err(CsprngError::Unseeded);
        }
        if out.is_empty() {
            return Ok(());
        }

        let mut remaining = out;
        while !remaining.is_empty() {
            if self.block_offset >= BLOCK_LEN {
                self.refill_block()?;
            }
            let Some(src) = self.block_buf.get(self.block_offset..) else {
                self.refill_block()?;
                continue;
            };
            let take = src.len().min(remaining.len());
            let Some((dst_chunk, rest)) = remaining.split_at_mut_checked(take) else {
                break;
            };
            for (d, s) in dst_chunk.iter_mut().zip(src.iter()) {
                *d = *s;
            }
            self.block_offset = self.block_offset.saturating_add(take);
            self.bytes_generated = self.bytes_generated.saturating_add(take as u64);
            remaining = rest;
        }
        Ok(())
    }

    /// Implements Linux `getrandom(2)` semantics against this CSPRNG instance.
    ///
    /// Validates `flags` (`GRND_NONBLOCK`, `GRND_RANDOM`, `GRND_INSECURE`), returns
    /// [`CsprngError::Unseeded`] when the generator has not been seeded, and otherwise
    /// fills `out` and returns the number of bytes written.
    pub fn getrandom(&mut self, out: &mut [u8], flags: u32) -> Result<usize, CsprngError> {
        let parsed = GetRandomFlags::from_raw(flags)?;
        if !self.seeded {
            if parsed.is_nonblock() || parsed.is_random() || !parsed.is_insecure() {
                return Err(CsprngError::Unseeded);
            }
            return Err(CsprngError::Unseeded);
        }
        let len = out.len();
        self.fill_bytes(out)?;
        Ok(len)
    }

    /// Captures a deterministic snapshot of the full generator state.
    #[must_use]
    pub fn snapshot(&self) -> CsprngSnapshot {
        CsprngSnapshot {
            key: self.key,
            nonce: self.nonce,
            counter: self.counter,
            pool: self.pool,
            block_buf: self.block_buf,
            block_offset: self.block_offset,
            seeded: self.seeded,
            reseed_count: self.reseed_count,
            bytes_generated: self.bytes_generated,
        }
    }

    /// Computes a deterministic 64-bit hash of the current generator state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        self.snapshot().hash_state()
    }

    /// Compresses the 64-byte entropy pool in place using the ChaCha20 block function.
    fn compress_pool(&mut self) {
        let mut derive_key = [0u8; KEY_LEN];
        let mut fold_nonce = [0u8; NONCE_LEN];
        for (dst, src) in derive_key.iter_mut().zip(self.pool.iter()) {
            *dst = *src;
        }
        for (dst, src) in fold_nonce.iter_mut().zip(self.pool.iter().skip(KEY_LEN)) {
            *dst = *src;
        }
        let counter_word = match self.pool.get(
            KEY_LEN.saturating_add(NONCE_LEN)..KEY_LEN.saturating_add(NONCE_LEN).saturating_add(4),
        ) {
            Some([a, b, c, d]) => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => 0,
        };
        let mixed = chacha20_block(&derive_key, counter_word, &fold_nonce);
        for (slot, byte) in self.pool.iter_mut().zip(mixed.iter()) {
            *slot ^= *byte;
        }
    }

    /// Derives a fresh `(key, nonce)` pair from the pool and resets the keystream buffer.
    fn derive_key_and_nonce(&mut self) {
        let mut pool_key = [0u8; KEY_LEN];
        for (dst, src) in pool_key.iter_mut().zip(self.pool.iter()) {
            *dst = *src;
        }
        let derived = chacha20_block(&pool_key, DERIVE_BLOCK_COUNTER, &DERIVE_NONCE);
        for (dst, src) in self.key.iter_mut().zip(derived.iter()) {
            *dst = *src;
        }
        for (dst, src) in self.nonce.iter_mut().zip(derived.iter().skip(KEY_LEN)) {
            *dst = *src;
        }
        self.counter = 0;
        self.block_buf = [0u8; BLOCK_LEN];
        self.block_offset = BLOCK_LEN;
    }

    /// Generates the next keystream block while enforcing counter rollover protection.
    fn refill_block(&mut self) -> Result<(), CsprngError> {
        if self.counter == DERIVE_BLOCK_COUNTER {
            return Err(CsprngError::CounterExhausted);
        }
        let next_counter = self
            .counter
            .checked_add(1)
            .ok_or(CsprngError::CounterExhausted)?;
        self.block_buf = chacha20_block(&self.key, self.counter, &self.nonce);
        self.counter = next_counter;
        self.block_offset = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_quarter_round_vector() {
        let mut a = 0x1111_1111u32;
        let mut b = 0x0102_0304u32;
        let mut c = 0x9b8d_6f43u32;
        let mut d = 0x0123_4567u32;
        chacha20_quarter_round(&mut a, &mut b, &mut c, &mut d);
        assert_eq!(a, 0xea2a_92f4);
        assert_eq!(b, 0xcb1c_f8ce);
        assert_eq!(c, 0x4581_472e);
        assert_eq!(d, 0x5881_c4bb);
    }

    #[test]
    fn rfc8439_block_vector() {
        let key: [u8; KEY_LEN] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; NONCE_LEN] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let expected: [u8; BLOCK_LEN] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(chacha20_block(&key, 1, &nonce), expected);
    }

    #[test]
    fn counter_rollover_is_rejected() -> Result<(), CsprngError> {
        let mut rng = ChaCha20Csprng::from_seed(b"rollover-seed")?;
        let mut snap = rng.snapshot();
        snap.counter = DERIVE_BLOCK_COUNTER;
        snap.block_offset = BLOCK_LEN;
        rng = ChaCha20Csprng::from_snapshot(snap);

        let mut buf = [0u8; 16];
        assert_eq!(rng.fill_bytes(&mut buf), Err(CsprngError::CounterExhausted));
        assert_eq!(CsprngError::CounterExhausted.to_errno(), Errno::Eoverflow);
        assert_eq!(rng.blocks_remaining(), 0);

        rng.reseed(b"fresh-entropy")?;
        rng.fill_bytes(&mut buf)?;
        Ok(())
    }

    #[test]
    fn unseeded_returns_error() {
        let mut rng = ChaCha20Csprng::new();
        let mut buf = [0u8; 8];
        assert_eq!(rng.fill_bytes(&mut buf), Err(CsprngError::Unseeded));
        assert_eq!(rng.getrandom(&mut buf, 0), Err(CsprngError::Unseeded));
        assert_eq!(
            rng.getrandom(&mut buf, GRND_NONBLOCK),
            Err(CsprngError::Unseeded)
        );
        assert_eq!(
            rng.getrandom(&mut buf, GRND_RANDOM),
            Err(CsprngError::Unseeded)
        );
        assert_eq!(
            rng.getrandom(&mut buf, GRND_NONBLOCK | GRND_RANDOM),
            Err(CsprngError::Unseeded)
        );
        assert_eq!(CsprngError::Unseeded.to_errno(), Errno::Eagain);
    }

    #[test]
    fn invalid_flags_rejected() {
        let mut rng = ChaCha20Csprng::new();
        let mut buf = [0u8; 4];
        assert_eq!(
            rng.getrandom(&mut buf, 0x8000),
            Err(CsprngError::InvalidFlags(0x8000))
        );
        assert_eq!(CsprngError::InvalidFlags(0x8000).to_errno(), Errno::Einval);
    }
}
