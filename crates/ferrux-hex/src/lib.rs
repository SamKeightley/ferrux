//! Deterministic, zero-allocation RFC 4648 Section 8 Hex / Base16 codec and validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// FNV-1a 64-bit offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn nibble_to_hex(nibble: u8, upper: bool) -> u8 {
    match nibble & 0x0f {
        d @ 0..=9 => b'0'.wrapping_add(d),
        d => {
            let base = if upper { b'A' } else { b'a' };
            base.wrapping_add(d.wrapping_sub(10))
        }
    }
}

#[inline]
const fn hex_to_nibble(byte: u8) -> Result<u8, Errno> {
    match byte {
        b'0'..=b'9' => Ok(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Ok(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Ok(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => Err(Errno::Einval),
    }
}

fn encode_with_case(input: &[u8], out: &mut [u8], upper: bool) -> Result<usize, Errno> {
    let required = input.len().checked_mul(2).ok_or(Errno::Eoverflow)?;
    let dst = out.get_mut(..required).ok_or(Errno::Eoverflow)?;
    let (pairs, _) = dst.as_chunks_mut::<2>();
    for (&byte, pair) in input.iter().zip(pairs.iter_mut()) {
        *pair = [
            nibble_to_hex(byte >> 4, upper),
            nibble_to_hex(byte & 0x0f, upper),
        ];
    }
    Ok(required)
}

/// Encodes `input` into lowercase ASCII hexadecimal bytes in `out`.
///
/// Returns the number of bytes written (`input.len() * 2`).
pub fn encode_lower(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    encode_with_case(input, out, false)
}

/// Encodes `input` into uppercase ASCII hexadecimal bytes in `out`.
///
/// Returns the number of bytes written (`input.len() * 2`).
pub fn encode_upper(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    encode_with_case(input, out, true)
}

/// Decodes lowercase, uppercase, or mixed ASCII hexadecimal bytes from `input` into `out`.
///
/// Rejects odd input lengths and non-hex bytes with [`Errno::Einval`], and undersized `out`
/// buffers with [`Errno::Eoverflow`]. Returns the number of decoded bytes written.
pub fn decode(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if !input.len().is_multiple_of(2) {
        return Err(Errno::Einval);
    }
    let required = input.len() / 2;
    let dst = out.get_mut(..required).ok_or(Errno::Eoverflow)?;
    let (pairs, _) = input.as_chunks::<2>();
    for (pair, slot) in pairs.iter().zip(dst.iter_mut()) {
        let hi = hex_to_nibble(pair[0])?;
        let lo = hex_to_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(required)
}

/// Decodes an exact-length ASCII hexadecimal slice into a fixed-size `[u8; N]` array.
///
/// Rejects inputs whose length is not `2 * N` or that contain non-hex bytes with
/// [`Errno::Einval`].
pub fn decode_const<const N: usize>(input: &[u8]) -> Result<[u8; N], Errno> {
    let expected_len = N.checked_mul(2).ok_or(Errno::Einval)?;
    if input.len() != expected_len {
        return Err(Errno::Einval);
    }
    let mut out = [0u8; N];
    let _ = decode(input, &mut out)?;
    Ok(out)
}

/// Computes a deterministic 64-bit FNV-1a hash over `bytes`.
#[must_use]
pub fn hash_state(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}
