// SPDX-License-Identifier: GPL-2.0-only
//! Linux `lib/hexdump.c` helpers.
//!
//! `hex_to_bin` converts one ASCII hex digit to `0..=15`. Invalid input
//! returns `EINVAL`. Linux returns `-1` for the same case.

use crate::errno::Errno;

/// Linux `hex_to_bin`.
pub fn hex_to_bin(ch: u8) -> Result<u8, Errno> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'f' => Ok(ch - b'a' + 10),
        b'A'..=b'F' => Ok(ch - b'A' + 10),
        _ => Err(Errno::Inval),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_to_bin_accepts_digits_and_rejects_junk() {
        assert_eq!(hex_to_bin(b'0').unwrap(), 0);
        assert_eq!(hex_to_bin(b'9').unwrap(), 9);
        assert_eq!(hex_to_bin(b'a').unwrap(), 10);
        assert_eq!(hex_to_bin(b'f').unwrap(), 15);
        assert_eq!(hex_to_bin(b'A').unwrap(), 10);
        assert_eq!(hex_to_bin(b'F').unwrap(), 15);
        assert_eq!(hex_to_bin(b'g').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(b'G').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(b'/').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(b':').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(b' ').unwrap_err(), Errno::Inval);
        assert_eq!(hex_to_bin(0).unwrap_err(), Errno::Inval);
    }
}
