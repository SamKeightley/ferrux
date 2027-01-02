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
use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use ferrux::chacha::{
    CHACHA_IV_SIZE, CHACHA_STATE_WORDS, ChaChaState, chacha_init_bytes,
    chacha20_block as core_chacha20_block,
};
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
    /// Decodes raw `GRND_*` flag bits, rejecting unknown bits and the mutually exclusive
    /// `GRND_INSECURE | GRND_RANDOM` combination with [`CsprngError::InvalidFlags`].
    pub const fn from_raw(raw: u32) -> Result<Self, CsprngError> {
        if (raw & !GRND_VALID_FLAGS) != 0 {
            return Err(CsprngError::InvalidFlags(raw));
        }
        if (raw & (GRND_INSECURE | GRND_RANDOM)) == (GRND_INSECURE | GRND_RANDOM) {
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

fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = black_box(0u8);
    }
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

/// RFC 8439 §2.3 ChaCha20 block function backed by [`ferrux::chacha`].
///
/// Transforms a 256-bit `key`, 32-bit `counter`, and 96-bit `nonce` into a
/// 64-byte pseudorandom block using 20 rounds.
#[must_use]
pub fn chacha20_block(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
) -> [u8; BLOCK_LEN] {
    let [c0, c1, c2, c3] = counter.to_le_bytes();
    let [n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11] = *nonce;
    let iv: [u8; CHACHA_IV_SIZE] = [
        c0, c1, c2, c3, n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11,
    ];
    let mut state = ChaChaState {
        x: [0u32; CHACHA_STATE_WORDS],
    };
    chacha_init_bytes(&mut state, key, &iv);
    let mut out = [0u8; BLOCK_LEN];
    core_chacha20_block(&mut state, &mut out);
    state.zeroize();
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
///
/// Intentionally does **not** implement `Clone` to prevent accidental keystream
/// state duplication across callers or forked contexts.
#[derive(Debug, PartialEq, Eq)]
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

impl Drop for ChaCha20Csprng {
    fn drop(&mut self) {
        zeroize_slice(&mut self.key);
        zeroize_slice(&mut self.nonce);
        zeroize_slice(&mut self.pool);
        zeroize_slice(&mut self.block_buf);
    }
}

impl Default for ChaCha20Csprng {
    fn default() -> Self {
        Self::new()
    }
}

impl ferrux_traits::EntropySource for ChaCha20Csprng {
    fn fill_entropy(&mut self, dst: &mut [u8]) -> Result<(), Errno> {
        self.fill_bytes(dst).map_err(CsprngError::to_errno)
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
            let avail = BLOCK_LEN.saturating_sub(self.block_offset);
            let take = avail.min(remaining.len());
            let Some((dst_chunk, rest)) = remaining.split_at_mut_checked(take) else {
                break;
            };
            let end = self.block_offset.saturating_add(take);
            if let Some(src_mut) = self.block_buf.get_mut(self.block_offset..end) {
                for (d, s) in dst_chunk.iter_mut().zip(src_mut.iter_mut()) {
                    *d = *s;
                    *s = black_box(0u8);
                }
                compiler_fence(Ordering::SeqCst);
            }
            self.block_offset = end;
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

    /// Compresses the full 64-byte entropy pool in place using two ChaCha20 passes
    /// covering both 32-byte halves so every pool bit diffuses across the entire pool.
    fn compress_pool(&mut self) {
        let mut key_lo = [0u8; KEY_LEN];
        let mut key_hi = [0u8; KEY_LEN];
        let mut nonce_a = [0u8; NONCE_LEN];
        let mut nonce_b = [0u8; NONCE_LEN];

        for (dst, src) in key_lo.iter_mut().zip(self.pool.iter()) {
            *dst = *src;
        }
        for (dst, src) in key_hi.iter_mut().zip(self.pool.iter().skip(KEY_LEN)) {
            *dst = *src;
        }
        for (dst, src) in nonce_a.iter_mut().zip(key_hi.iter()) {
            *dst = *src;
        }
        let ctr_a = match key_hi.get(NONCE_LEN..NONCE_LEN.saturating_add(4)) {
            Some([a, b, c, d]) => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => 0,
        };
        let mixed_a = chacha20_block(&key_lo, ctr_a, &nonce_a);
        for (slot, byte) in self.pool.iter_mut().zip(mixed_a.iter()) {
            *slot ^= *byte;
        }

        // Second pass keyed by the upper 32 bytes (now mixed) with nonce/counter from the lower half.
        for (dst, src) in key_hi.iter_mut().zip(self.pool.iter().skip(KEY_LEN)) {
            *dst = *src;
        }
        for (dst, src) in nonce_b.iter_mut().zip(self.pool.iter()) {
            *dst = *src;
        }
        let ctr_b = match self.pool.get(NONCE_LEN..NONCE_LEN.saturating_add(4)) {
            Some([a, b, c, d]) => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => 0,
        };
        let mixed_b = chacha20_block(&key_hi, ctr_b, &nonce_b);
        for (slot, byte) in self.pool.iter_mut().zip(mixed_b.iter()) {
            *slot ^= *byte;
        }

        zeroize_slice(&mut key_lo);
        zeroize_slice(&mut key_hi);
    }

    /// Derives a fresh `(key, nonce)` pair from all 64 bytes of the entropy pool
    /// and resets the keystream buffer.
    fn derive_key_and_nonce(&mut self) {
        self.compress_pool();
        let mut pool_lo = [0u8; KEY_LEN];
        let mut pool_hi = [0u8; KEY_LEN];
        for (dst, src) in pool_lo.iter_mut().zip(self.pool.iter()) {
            *dst = *src;
        }
        for (dst, src) in pool_hi.iter_mut().zip(self.pool.iter().skip(KEY_LEN)) {
            *dst = *src;
        }
        let mut derived_lo = chacha20_block(&pool_lo, DERIVE_BLOCK_COUNTER, &DERIVE_NONCE);
        let mut derived_hi = chacha20_block(
            &pool_hi,
            DERIVE_BLOCK_COUNTER.wrapping_sub(1),
            &DERIVE_NONCE,
        );
        for (dst, (a, b)) in self
            .key
            .iter_mut()
            .zip(derived_lo.iter().zip(derived_hi.iter()))
        {
            *dst = *a ^ *b;
        }
        for (dst, (a, b)) in self.nonce.iter_mut().zip(
            derived_lo
                .iter()
                .skip(KEY_LEN)
                .zip(derived_hi.iter().skip(KEY_LEN)),
        ) {
            *dst = *a ^ *b;
        }
        zeroize_slice(&mut pool_lo);
        zeroize_slice(&mut pool_hi);
        zeroize_slice(&mut derived_lo);
        zeroize_slice(&mut derived_hi);
        self.counter = 0;
        zeroize_slice(&mut self.block_buf);
        self.block_offset = BLOCK_LEN;
    }

    /// Generates the next keystream block using Linux `crng_fast_key_erasure`:
    /// immediately overwrites `self.key` with the first 32 bytes of the ChaCha20
    /// block, scrubs those 32 bytes from `block_buf`, and exposes only bytes
    /// `32..64` as output keystream.
    fn refill_block(&mut self) -> Result<(), CsprngError> {
        if self.counter == DERIVE_BLOCK_COUNTER {
            return Err(CsprngError::CounterExhausted);
        }
        let next_counter = self
            .counter
            .checked_add(1)
            .ok_or(CsprngError::CounterExhausted)?;
        let mut block = chacha20_block(&self.key, self.counter, &self.nonce);
        // Fast key erasure: replace active key with block[0..KEY_LEN] immediately.
        for (k_dst, b_src) in self.key.iter_mut().zip(block.iter()) {
            *k_dst = *b_src;
        }
        zeroize_slice(&mut self.block_buf);
        if let (Some(dst), Some(src)) = (self.block_buf.get_mut(KEY_LEN..), block.get(KEY_LEN..)) {
            dst.copy_from_slice(src);
        }
        zeroize_slice(&mut block);
        self.counter = next_counter;
        self.block_offset = KEY_LEN;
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
