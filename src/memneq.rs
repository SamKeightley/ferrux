// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-3-Clause
//! Constant-time memory compare matching Linux `lib/crypto/memneq.c`.
//!
//! `__crypto_memneq` returns zero when the compared bytes are equal and a
//! nonzero value otherwise. `crypto_memneq` returns 0 or 1. Both inputs must
//! be at least `size` bytes.

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

/// Linux `memzero_explicit` for byte slices.
///
/// Overwrites `buf` with zeros using an optimization barrier and compiler fence
/// so dead-store elimination cannot remove the wipe.
#[inline(never)]
pub fn memzero_explicit(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = black_box(0u8);
    }
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// Linux `memzero_explicit` for `u32` slices.
#[inline(never)]
pub fn memzero_explicit_u32(buf: &mut [u32]) {
    for word in buf.iter_mut() {
        *word = black_box(0u32);
    }
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// Linux `memzero_explicit` for `u64` slices.
#[inline(never)]
pub fn memzero_explicit_u64(buf: &mut [u64]) {
    for word in buf.iter_mut() {
        *word = black_box(0u64);
    }
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

fn load_u64(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

fn memneq_16(a: &[u8], b: &[u8]) -> u64 {
    let mut neq = 0u64;
    neq |= load_u64(a, 0) ^ load_u64(b, 0);
    neq = black_box(neq);
    neq |= load_u64(a, 8) ^ load_u64(b, 8);
    black_box(neq)
}

fn memneq_generic(a: &[u8], b: &[u8], size: usize) -> u64 {
    let mut neq = 0u64;
    let mut offset = 0usize;
    let mut left = size;
    while left >= 8 {
        neq |= load_u64(a, offset) ^ load_u64(b, offset);
        neq = black_box(neq);
        offset += 8;
        left -= 8;
    }
    while left > 0 {
        neq |= u64::from(a[offset] ^ b[offset]);
        neq = black_box(neq);
        offset += 1;
        left -= 1;
    }
    neq
}

/// Linux `__crypto_memneq`.
#[inline(never)]
#[must_use]
pub fn __crypto_memneq(a: &[u8], b: &[u8], size: usize) -> u64 {
    let neq = if size == 16 {
        memneq_16(a, b)
    } else {
        memneq_generic(a, b, size)
    };
    black_box(neq)
}

/// Linux `crypto_memneq`. Returns 0 when equal and 1 otherwise.
#[inline(never)]
#[must_use]
pub fn crypto_memneq(a: &[u8], b: &[u8], size: usize) -> i32 {
    let neq = black_box(__crypto_memneq(a, b, size));
    i32::from(neq != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memneq_equal_buffers_return_zero() {
        for size in [0usize, 1, 7, 8, 15, 16, 17, 31, 32] {
            let buf = [0x5au8; 32];
            assert_eq!(__crypto_memneq(&buf, &buf, size), 0, "size {size}");
            assert_eq!(crypto_memneq(&buf, &buf, size), 0, "size {size}");
        }
    }

    #[test]
    fn memneq_detects_a_difference_in_every_byte() {
        for size in [1usize, 8, 15, 16, 17, 32] {
            let left = [0u8; 32];
            for pos in 0..size {
                let mut right = left;
                right[pos] = 1;
                assert_ne!(
                    __crypto_memneq(&left, &right, size),
                    0,
                    "size {size} pos {pos}"
                );
                assert_eq!(
                    crypto_memneq(&left, &right, size),
                    1,
                    "size {size} pos {pos}"
                );
            }
        }
    }

    #[test]
    fn memneq_ignores_bytes_past_size() {
        let left = [1u8, 2, 3, 4];
        let mut right = left;
        right[3] = 9;
        assert_eq!(crypto_memneq(&left, &right, 3), 0);
        assert_eq!(crypto_memneq(&left, &right, 4), 1);
    }

    #[test]
    fn memzero_explicit_clears_buffers() {
        let mut bytes = [0xaau8; 37];
        memzero_explicit(&mut bytes);
        assert_eq!(bytes, [0u8; 37]);

        let mut words32 = [0xdead_beefu32; 16];
        memzero_explicit_u32(&mut words32);
        assert_eq!(words32, [0u32; 16]);

        let mut words64 = [0x0123_4567_89ab_cdefu64; 8];
        memzero_explicit_u64(&mut words64);
        assert_eq!(words64, [0u64; 8]);
    }
}
