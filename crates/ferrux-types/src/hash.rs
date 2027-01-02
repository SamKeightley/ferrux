// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic state hashing and invariant-checking contracts.

use crate::Errno;

/// Deterministic FNV-1a 64-bit state hasher (zero random seed, reproducible across platforms).
#[derive(Debug, Clone)]
pub struct DeterministicHasher {
    state: u64,
}

impl Default for DeterministicHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicHasher {
    pub const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    pub const PRIME: u64 = 0x0100_0000_01b3;

    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Self::OFFSET_BASIS,
        }
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state ^= u64::from(b);
            self.state = self.state.wrapping_mul(Self::PRIME);
        }
    }

    pub fn write_u8(&mut self, val: u8) {
        self.write_bytes(&[val]);
    }

    pub fn write_u16(&mut self, val: u16) {
        self.write_bytes(&val.to_le_bytes());
    }

    pub fn write_u32(&mut self, val: u32) {
        self.write_bytes(&val.to_le_bytes());
    }

    pub fn write_u64(&mut self, val: u64) {
        self.write_bytes(&val.to_le_bytes());
    }

    pub fn write_u128(&mut self, val: u128) {
        self.write_bytes(&val.to_le_bytes());
    }

    pub fn write_i32(&mut self, val: i32) {
        self.write_bytes(&val.to_le_bytes());
    }

    pub fn write_i64(&mut self, val: i64) {
        self.write_bytes(&val.to_le_bytes());
    }

    /// Encodes `usize` canonically as a little-endian `u64` for cross-architecture determinism.
    pub fn write_usize(&mut self, val: usize) {
        let canonical = u64::try_from(val).unwrap_or(u64::MAX);
        self.write_u64(canonical);
    }

    pub fn write_bool(&mut self, val: bool) {
        self.write_u8(u8::from(val));
    }

    /// Domain-separated byte slice encoding (writes canonical length prefix followed by bytes).
    pub fn write_len_bytes(&mut self, bytes: &[u8]) {
        self.write_usize(bytes.len());
        self.write_bytes(bytes);
    }

    #[must_use]
    pub const fn finish(&self) -> u64 {
        self.state
    }
}

/// Canonical deterministic state hashing contract across all kernel subsystems.
pub trait HashState {
    fn hash_state(&self, h: &mut DeterministicHasher);

    #[must_use]
    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        self.hash_state(&mut h);
        h.finish()
    }
}

/// Structured error returned by [`VerifyInvariants::verify_invariants`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct InvariantError {
    pub subsystem: &'static str,
    pub code: Errno,
    pub detail: &'static str,
}

impl InvariantError {
    #[must_use]
    pub const fn new(subsystem: &'static str, code: Errno, detail: &'static str) -> Self {
        Self {
            subsystem,
            code,
            detail,
        }
    }
}

/// Canonical subsystem invariant verification contract.
pub trait VerifyInvariants {
    fn verify_invariants(&self) -> Result<(), InvariantError>;
}
