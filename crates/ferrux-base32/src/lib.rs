//! Deterministic, zero-allocation RFC 4648 Base32 (Standard & Extended Hex) codec and validator.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const STD_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const HEX_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// RFC 4648 Base32 alphabet selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alphabet {
    /// Standard RFC 4648 Base32 (`A-Z`, `2-7`).
    Standard,
    /// Extended Hex RFC 4648 Base32 (`0-9`, `A-V`).
    Base32Hex,
}

impl Alphabet {
    const fn table(self) -> &'static [u8; 32] {
        match self {
            Self::Standard => STD_ALPHABET,
            Self::Base32Hex => HEX_ALPHABET,
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Standard => 0,
            Self::Base32Hex => 1,
        }
    }

    fn encode_value(self, value: u8) -> Result<u8, Errno> {
        self.table()
            .get(usize::from(value & 0x1F))
            .copied()
            .ok_or(Errno::Einval)
    }

    const fn decode_byte(self, byte: u8) -> Result<u8, Errno> {
        match self {
            Self::Standard => match byte {
                b'A'..=b'Z' => Ok(byte.wrapping_sub(b'A')),
                b'2'..=b'7' => Ok(byte.wrapping_sub(b'2').wrapping_add(26)),
                _ => Err(Errno::Einval),
            },
            Self::Base32Hex => match byte {
                b'0'..=b'9' => Ok(byte.wrapping_sub(b'0')),
                b'A'..=b'V' => Ok(byte.wrapping_sub(b'A').wrapping_add(10)),
                _ => Err(Errno::Einval),
            },
        }
    }
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Compute the exact encoded Base32 byte length for `input_len` input bytes.
pub fn encoded_len(input_len: usize, padded: bool) -> Result<usize, Errno> {
    let full_groups = input_len.checked_div(5).ok_or(Errno::Einval)?;
    let rem = input_len.checked_rem(5).ok_or(Errno::Einval)?;
    let base = full_groups.checked_mul(8).ok_or(Errno::Einval)?;
    let tail = if rem == 0 {
        0
    } else if padded {
        8
    } else {
        match rem {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => return Err(Errno::Einval),
        }
    };
    base.checked_add(tail).ok_or(Errno::Einval)
}

/// Compute an overflow-safe upper bound on decoded byte length for `input_len` encoded bytes.
pub fn max_decoded_len(input_len: usize) -> Result<usize, Errno> {
    let full_groups = input_len.checked_div(8).ok_or(Errno::Einval)?;
    let rem = input_len.checked_rem(8).ok_or(Errno::Einval)?;
    let base = full_groups.checked_mul(5).ok_or(Errno::Einval)?;
    let tail = match rem {
        0 => 0,
        1 | 2 => 1,
        3 | 4 => 2,
        5 => 3,
        6 | 7 => 4,
        _ => return Err(Errno::Einval),
    };
    base.checked_add(tail).ok_or(Errno::Einval)
}

/// Encode `input` into `out` using RFC 4648 Base32, returning bytes written.
pub fn encode(
    alphabet: Alphabet,
    padded: bool,
    input: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let needed = encoded_len(input.len(), padded)?;
    if out.len() < needed {
        return Err(Errno::Einval);
    }

    let mut in_pos: usize = 0;
    let mut out_pos: usize = 0;

    while in_pos < input.len() {
        let rem = input.len().checked_sub(in_pos).ok_or(Errno::Einval)?;
        let take = if rem >= 5 { 5 } else { rem };

        let b0 = input.get(in_pos).copied().unwrap_or(0);
        let b1 = if take > 1 {
            input.get(in_pos.checked_add(1).ok_or(Errno::Einval)?).copied().unwrap_or(0)
        } else {
            0
        };
        let b2 = if take > 2 {
            input.get(in_pos.checked_add(2).ok_or(Errno::Einval)?).copied().unwrap_or(0)
        } else {
            0
        };
        let b3 = if take > 3 {
            input.get(in_pos.checked_add(3).ok_or(Errno::Einval)?).copied().unwrap_or(0)
        } else {
            0
        };
        let b4 = if take > 4 {
            input.get(in_pos.checked_add(4).ok_or(Errno::Einval)?).copied().unwrap_or(0)
        } else {
            0
        };

        let indices: [u8; 8] = [
            b0 >> 3,
            ((b0 & 0x07) << 2) | (b1 >> 6),
            (b1 >> 1) & 0x1F,
            ((b1 & 0x01) << 4) | (b2 >> 4),
            ((b2 & 0x0F) << 1) | (b3 >> 7),
            (b3 >> 2) & 0x1F,
            ((b3 & 0x03) << 3) | (b4 >> 5),
            b4 & 0x1F,
        ];

        let data_chars = match take {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            5 => 8,
            _ => return Err(Errno::Einval),
        };

        for (i, &val) in indices.iter().enumerate() {
            if i < data_chars {
                let dst = out.get_mut(out_pos).ok_or(Errno::Einval)?;
                *dst = alphabet.encode_value(val)?;
                out_pos = out_pos.checked_add(1).ok_or(Errno::Einval)?;
            } else if padded {
                let dst = out.get_mut(out_pos).ok_or(Errno::Einval)?;
                *dst = b'=';
                out_pos = out_pos.checked_add(1).ok_or(Errno::Einval)?;
            }
        }

        in_pos = in_pos.checked_add(take).ok_or(Errno::Einval)?;
    }

    Ok(out_pos)
}

/// Decode RFC 4648 Base32 `input` into `out`, returning bytes written.
///
/// Rejects invalid alphabet characters, malformed padding, invalid block lengths,
/// and non-canonical (non-zero) trailing pad bits.
pub fn decode(
    alphabet: Alphabet,
    padded: bool,
    input: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    if input.is_empty() {
        return Ok(0);
    }

    if padded {
        if input.len().checked_rem(8) != Some(0) {
            return Err(Errno::Einval);
        }
    } else {
        let rem = input.len().checked_rem(8).ok_or(Errno::Einval)?;
        if !matches!(rem, 0 | 2 | 4 | 5 | 7) {
            return Err(Errno::Einval);
        }
    }

    let mut in_pos: usize = 0;
    let mut out_pos: usize = 0;

    while in_pos < input.len() {
        let rem = input.len().checked_sub(in_pos).ok_or(Errno::Einval)?;
        let chunk_len = if rem >= 8 { 8 } else { rem };
        let chunk_end = in_pos.checked_add(chunk_len).ok_or(Errno::Einval)?;
        let chunk = input.get(in_pos..chunk_end).ok_or(Errno::Einval)?;

        let mut pad_count: usize = 0;
        let mut saw_pad = false;
        let mut vals = [0u8; 8];

        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if !padded || chunk_end != input.len() {
                    return Err(Errno::Einval);
                }
                saw_pad = true;
                pad_count = pad_count.checked_add(1).ok_or(Errno::Einval)?;
            } else {
                if saw_pad {
                    return Err(Errno::Einval);
                }
                let dst = vals.get_mut(i).ok_or(Errno::Einval)?;
                *dst = alphabet.decode_byte(b)?;
            }
        }

        let data_chars = chunk_len.checked_sub(pad_count).ok_or(Errno::Einval)?;
        let out_bytes = match data_chars {
            8 => 5,
            7 => {
                if (vals[6] & 0x07) != 0 {
                    return Err(Errno::Einval);
                }
                4
            }
            5 => {
                if (vals[4] & 0x01) != 0 {
                    return Err(Errno::Einval);
                }
                3
            }
            4 => {
                if (vals[3] & 0x0F) != 0 {
                    return Err(Errno::Einval);
                }
                2
            }
            2 => {
                if (vals[1] & 0x03) != 0 {
                    return Err(Errno::Einval);
                }
                1
            }
            _ => return Err(Errno::Einval),
        };

        let decoded = [
            (vals[0] << 3) | (vals[1] >> 2),
            (vals[1] << 6) | (vals[2] << 1) | (vals[3] >> 4),
            (vals[3] << 4) | (vals[4] >> 1),
            (vals[4] << 7) | (vals[5] << 2) | (vals[6] >> 3),
            (vals[6] << 5) | vals[7],
        ];

        for &byte in decoded.iter().take(out_bytes) {
            let dst = out.get_mut(out_pos).ok_or(Errno::Einval)?;
            *dst = byte;
            out_pos = out_pos.checked_add(1).ok_or(Errno::Einval)?;
        }

        in_pos = chunk_end;
    }

    Ok(out_pos)
}

/// Compute a deterministic 64-bit FNV-1a hash of the codec configuration and payload bytes.
pub fn hash_state(alphabet: Alphabet, padded: bool, data: &[u8]) -> u64 {
    let mut h = FNV_OFFSET_BASIS;
    h = fnv1a_update(h, &[alphabet.as_u8(), u8::from(padded)]);
    h = fnv1a_update(h, data);
    h
}