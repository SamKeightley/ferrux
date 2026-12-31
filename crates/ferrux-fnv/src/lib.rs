//! Deterministic, zero-allocation FNV-1 / FNV-1a (32, 64, 128-bit) and MurmurHash3-32 suite.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

const FNV32_OFFSET: u32 = 0x811c_9dc5;
const FNV32_PRIME: u32 = 0x0100_0193;

const FNV64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

const FNV128_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
const FNV128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

/// Streaming 32-bit FNV-1a hasher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fnv1a32 {
    hash: u32,
}

impl Default for Fnv1a32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Fnv1a32 {
    /// Creates a new 32-bit FNV-1a hasher.
    pub const fn new() -> Self {
        Self { hash: FNV32_OFFSET }
    }

    /// Absorbs `data` into the hasher state.
    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.hash ^= b as u32;
            self.hash = self.hash.wrapping_mul(FNV32_PRIME);
        }
    }

    /// Returns the current 32-bit FNV-1a digest.
    pub const fn finish(&self) -> u32 {
        self.hash
    }
}

/// Streaming 64-bit FNV-1a hasher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fnv1a64 {
    hash: u64,
}

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Fnv1a64 {
    /// Creates a new 64-bit FNV-1a hasher.
    pub const fn new() -> Self {
        Self { hash: FNV64_OFFSET }
    }

    /// Absorbs `data` into the hasher state.
    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.hash ^= b as u64;
            self.hash = self.hash.wrapping_mul(FNV64_PRIME);
        }
    }

    /// Returns the current 64-bit FNV-1a digest.
    pub const fn finish(&self) -> u64 {
        self.hash
    }
}

/// Streaming 128-bit FNV-1a hasher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fnv1a128 {
    hash: u128,
}

impl Default for Fnv1a128 {
    fn default() -> Self {
        Self::new()
    }
}

impl Fnv1a128 {
    /// Creates a new 128-bit FNV-1a hasher.
    pub const fn new() -> Self {
        Self {
            hash: FNV128_OFFSET,
        }
    }

    /// Absorbs `data` into the hasher state.
    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.hash ^= b as u128;
            self.hash = self.hash.wrapping_mul(FNV128_PRIME);
        }
    }

    /// Returns the current 128-bit FNV-1a digest.
    pub const fn finish(&self) -> u128 {
        self.hash
    }
}

/// One-shot 32-bit FNV-1a hash.
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut h = Fnv1a32::new();
    h.update(data);
    h.finish()
}

/// One-shot 64-bit FNV-1a hash.
pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h = Fnv1a64::new();
    h.update(data);
    h.finish()
}

/// One-shot 128-bit FNV-1a hash.
pub fn fnv1a_128(data: &[u8]) -> u128 {
    let mut h = Fnv1a128::new();
    h.update(data);
    h.finish()
}

/// One-shot 32-bit FNV-1 hash (multiply before XOR).
pub fn fnv1_32(data: &[u8]) -> u32 {
    let mut hash = FNV32_OFFSET;
    for &b in data {
        hash = hash.wrapping_mul(FNV32_PRIME);
        hash ^= b as u32;
    }
    hash
}

/// One-shot 64-bit FNV-1 hash (multiply before XOR).
pub fn fnv1_64(data: &[u8]) -> u64 {
    let mut hash = FNV64_OFFSET;
    for &b in data {
        hash = hash.wrapping_mul(FNV64_PRIME);
        hash ^= b as u64;
    }
    hash
}

/// Computes MurmurHash3 (`x86_32`) over `data` with the given `seed`.
pub fn murmur3_x86_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;

    let mut h1 = seed;
    let (chunks, rem) = data.as_chunks::<4>();
    for chunk in chunks {
        let mut k1 = u32::from_le_bytes(*chunk);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);

        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }

    let mut k1 = 0u32;
    match *rem {
        [b0] => {
            k1 ^= b0 as u32;
        }
        [b0, b1] => {
            k1 ^= (b1 as u32) << 8;
            k1 ^= b0 as u32;
        }
        [b0, b1, b2] => {
            k1 ^= (b2 as u32) << 16;
            k1 ^= (b1 as u32) << 8;
            k1 ^= b0 as u32;
        }
        _ => {}
    }

    if !rem.is_empty() {
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
    }

    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}