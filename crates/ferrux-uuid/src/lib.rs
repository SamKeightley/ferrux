//! Deterministic, zero-allocation RFC 9562 UUID codec, version/variant inspector, and formatter.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// FNV-1a 64-bit offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// RFC 9562 UUID variant classification decoded from octet 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UuidVariant {
    /// Reserved for NCS backward compatibility (`0xxx`).
    Ncs,
    /// RFC 4122 / RFC 9562 standard variant (`10xx`).
    Rfc4122,
    /// Reserved for Microsoft backward compatibility (`110x`).
    Microsoft,
    /// Reserved for future definition (`111x`).
    Future,
}

/// A 128-bit RFC 9562 UUID stored in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// The Nil UUID (`00000000-0000-0000-0000-000000000000`).
    pub const NIL: Self = Self([0u8; 16]);

    /// The Max UUID (`ffffffff-ffff-ffff-ffff-ffffffffffff`).
    pub const MAX: Self = Self([0xffu8; 16]);

    /// Wraps raw big-endian bytes as a [`Uuid`].
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns a reference to the underlying 16-byte array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Returns `true` if this UUID is [`Self::NIL`].
    #[must_use]
    pub const fn is_nil(&self) -> bool {
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = self.0;
        (a | b | c | d | e | f | g | h | i | j | k | l | m | n | o | p) == 0
    }

    /// Returns `true` if this UUID is [`Self::MAX`].
    #[must_use]
    pub const fn is_max(&self) -> bool {
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = self.0;
        (a & b & c & d & e & f & g & h & i & j & k & l & m & n & o & p) == 0xff
    }

    /// Returns the 4-bit UUID version field (`0..=15`) from octet 6.
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.0[6] >> 4
    }

    /// Returns the UUID variant encoded in octet 8.
    #[must_use]
    pub const fn variant(&self) -> UuidVariant {
        let b = self.0[8];
        if (b & 0x80) == 0 {
            UuidVariant::Ncs
        } else if (b & 0xc0) == 0x80 {
            UuidVariant::Rfc4122
        } else if (b & 0xe0) == 0xc0 {
            UuidVariant::Microsoft
        } else {
            UuidVariant::Future
        }
    }

    /// Constructs an RFC 9562 UUIDv7 from a 48-bit Unix timestamp in milliseconds,
    /// 12-bit `rand_a`, and 62-bit `rand_b`.
    #[must_use]
    pub const fn new_v7(unix_ts_ms: u64, rand_a: u16, rand_b: u64) -> Self {
        let ts = unix_ts_ms.to_be_bytes();
        let a = (0x7000u16 | (rand_a & 0x0fff)).to_be_bytes();
        let b = (0x8000_0000_0000_0000u64 | (rand_b & 0x3fff_ffff_ffff_ffff)).to_be_bytes();
        Self([
            ts[2], ts[3], ts[4], ts[5], ts[6], ts[7], a[0], a[1], b[0], b[1], b[2], b[3], b[4],
            b[5], b[6], b[7],
        ])
    }

    /// Extracts the 48-bit Unix millisecond timestamp if this UUID has version 7.
    #[must_use]
    pub const fn timestamp_ms_v7(&self) -> Option<u64> {
        if self.version() != 7 {
            return None;
        }
        let b = self.0;
        Some(u64::from_be_bytes([0, 0, b[0], b[1], b[2], b[3], b[4], b[5]]))
    }

    /// Parses a canonical 36-byte hyphenated UUID (`8-4-4-4-12`).
    pub fn parse_hyphenated(input: &[u8]) -> Result<Self, Errno> {
        let Ok(arr) = <&[u8; 36]>::try_from(input) else {
            return Err(Errno::Einval);
        };
        if arr[8] != b'-' || arr[13] != b'-' || arr[18] != b'-' || arr[23] != b'-' {
            return Err(Errno::Einval);
        }
        let mut out = [0u8; 16];
        let hex_offsets: [usize; 16] = [
            0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34,
        ];
        for (slot, &off) in out.iter_mut().zip(hex_offsets.iter()) {
            let hi = arr.get(off).copied().ok_or(Errno::Einval)?;
            let lo = arr
                .get(off.saturating_add(1))
                .copied()
                .ok_or(Errno::Einval)?;
            *slot = (hex_to_nibble(hi)? << 4) | hex_to_nibble(lo)?;
        }
        Ok(Self(out))
    }

    /// Formats this UUID as a lowercase 36-byte hyphenated ASCII array.
    #[must_use]
    pub const fn format_hyphenated(&self) -> [u8; 36] {
        let b = self.0;
        [
            nibble_to_hex(b[0] >> 4),
            nibble_to_hex(b[0] & 0x0f),
            nibble_to_hex(b[1] >> 4),
            nibble_to_hex(b[1] & 0x0f),
            nibble_to_hex(b[2] >> 4),
            nibble_to_hex(b[2] & 0x0f),
            nibble_to_hex(b[3] >> 4),
            nibble_to_hex(b[3] & 0x0f),
            b'-',
            nibble_to_hex(b[4] >> 4),
            nibble_to_hex(b[4] & 0x0f),
            nibble_to_hex(b[5] >> 4),
            nibble_to_hex(b[5] & 0x0f),
            b'-',
            nibble_to_hex(b[6] >> 4),
            nibble_to_hex(b[6] & 0x0f),
            nibble_to_hex(b[7] >> 4),
            nibble_to_hex(b[7] & 0x0f),
            b'-',
            nibble_to_hex(b[8] >> 4),
            nibble_to_hex(b[8] & 0x0f),
            nibble_to_hex(b[9] >> 4),
            nibble_to_hex(b[9] & 0x0f),
            b'-',
            nibble_to_hex(b[10] >> 4),
            nibble_to_hex(b[10] & 0x0f),
            nibble_to_hex(b[11] >> 4),
            nibble_to_hex(b[11] & 0x0f),
            nibble_to_hex(b[12] >> 4),
            nibble_to_hex(b[12] & 0x0f),
            nibble_to_hex(b[13] >> 4),
            nibble_to_hex(b[13] & 0x0f),
            nibble_to_hex(b[14] >> 4),
            nibble_to_hex(b[14] & 0x0f),
            nibble_to_hex(b[15] >> 4),
            nibble_to_hex(b[15] & 0x0f),
        ]
    }

    /// Parses a simple 32-byte unhyphenated hexadecimal UUID.
    pub fn parse_simple(input: &[u8]) -> Result<Self, Errno> {
        let Ok(arr) = <&[u8; 32]>::try_from(input) else {
            return Err(Errno::Einval);
        };
        let mut out = [0u8; 16];
        let (pairs, _) = arr.as_chunks::<2>();
        for (pair, slot) in pairs.iter().zip(out.iter_mut()) {
            *slot = (hex_to_nibble(pair[0])? << 4) | hex_to_nibble(pair[1])?;
        }
        Ok(Self(out))
    }

    /// Computes a deterministic 64-bit FNV-1a hash of this UUID.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hash = FNV_OFFSET_BASIS;
        for &b in &self.0 {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash
    }
}

#[inline]
const fn nibble_to_hex(nibble: u8) -> u8 {
    match nibble & 0x0f {
        d @ 0..=9 => b'0'.wrapping_add(d),
        d => b'a'.wrapping_add(d.wrapping_sub(10)),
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
