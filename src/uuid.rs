// SPDX-License-Identifier: GPL-2.0-only
//! Linux `lib/uuid.c` UUID parsing.
//!
//! `uuid_parse` accepts `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`. Only the first
//! 36 characters are checked. Trailing bytes are ignored. A short or malformed
//! string returns `EINVAL`. `guid_parse` uses the same string and stores the
//! first three fields little-endian. `guid_equal` and `uuid_equal` compare all
//! 16 bytes.

use crate::errno::Errno;
use crate::hex::hex_to_bin;

/// Linux `UUID_STRING_LEN`.
pub const UUID_STRING_LEN: usize = 36;

const SI: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
const UUID_INDEX: [usize; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const GUID_INDEX: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];

/// Linux `uuid_is_valid`.
#[must_use]
pub fn uuid_is_valid(uuid: &[u8]) -> bool {
    if uuid.len() < UUID_STRING_LEN {
        return false;
    }
    let mut i = 0usize;
    while i < UUID_STRING_LEN {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if uuid[i] != b'-' {
                return false;
            }
        } else if hex_to_bin(uuid[i]).is_err() {
            return false;
        }
        i += 1;
    }
    true
}

/// Linux `uuid_parse`.
pub fn uuid_parse(uuid: &[u8]) -> Result<[u8; 16], Errno> {
    parse_uuid(uuid, &UUID_INDEX)
}

/// Linux `guid_parse`.
pub fn guid_parse(uuid: &[u8]) -> Result<[u8; 16], Errno> {
    parse_uuid(uuid, &GUID_INDEX)
}

/// Linux `guid_equal`.
#[must_use]
pub fn guid_equal(u1: &[u8; 16], u2: &[u8; 16]) -> bool {
    u1 == u2
}

/// Linux `uuid_equal`.
#[must_use]
pub fn uuid_equal(u1: &[u8; 16], u2: &[u8; 16]) -> bool {
    u1 == u2
}

fn parse_uuid(uuid: &[u8], index: &[usize; 16]) -> Result<[u8; 16], Errno> {
    if !uuid_is_valid(uuid) {
        return Err(Errno::Inval);
    }
    let mut out = [0u8; 16];
    let mut i = 0usize;
    while i < 16 {
        let hi = hex_to_bin(uuid[SI[i]])?;
        let lo = hex_to_bin(uuid[SI[i] + 1])?;
        out[index[i]] = (hi << 4) | lo;
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_parse_reads_canonical_form() {
        let parsed = uuid_parse(b"00112233-4455-6677-8899-aabbccddeeff\0").unwrap();
        assert_eq!(
            parsed,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        let upper = uuid_parse(b"AABBCCDD-EEFF-0011-2233-445566778899").unwrap();
        assert_eq!(upper[0], 0xaa);
        assert_eq!(upper[15], 0x99);
        assert!(uuid_parse(b"00112233-4455-6677-8899-aabbccddeeffXYZ").is_ok());
        assert!(uuid_is_valid(b"00112233-4455-6677-8899-aabbccddeeff"));

        assert_eq!(
            uuid_parse(b"00112233-4455-6677-8899-aabbccddeef\0").unwrap_err(),
            Errno::Inval
        );
        assert_eq!(
            uuid_parse(b"001122334455-6677-8899-aabbccddeeff\0").unwrap_err(),
            Errno::Inval
        );
        assert_eq!(
            uuid_parse(b"00112233-4455-6677-8899-aabbccddeefg\0").unwrap_err(),
            Errno::Inval
        );
        assert!(!uuid_is_valid(b""));
    }

    #[test]
    fn guid_parse_stores_leading_fields_little_endian() {
        let parsed = guid_parse(b"00112233-4455-6677-8899-aabbccddeeff\0").unwrap();
        assert_eq!(
            parsed,
            [
                0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert!(guid_parse(b"00112233-4455-6677-8899-aabbccddeeffXYZ").is_ok());
        assert_eq!(
            guid_parse(b"00112233-4455-6677-8899-aabbccddeefg\0").unwrap_err(),
            Errno::Inval
        );
        assert_eq!(guid_parse(b"").unwrap_err(), Errno::Inval);
    }

    #[test]
    fn guid_and_uuid_equal_compare_all_bytes() {
        let a = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let mut b = a;
        assert!(guid_equal(&a, &b));
        assert!(uuid_equal(&a, &b));
        b[15] = 0;
        assert!(!guid_equal(&a, &b));
        assert!(!uuid_equal(&a, &b));
        assert!(guid_equal(&[0; 16], &[0; 16]));
    }
}
