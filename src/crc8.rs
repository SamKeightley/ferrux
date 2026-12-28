// SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0
//! Linux CRC-8 helpers from `lib/crc/crc8.c`.
//!
//! `crc8_populate_msb` and `crc8_populate_lsb` fill a 256-entry table for a
//! polynomial. `crc8` then folds bytes through that table.

/// Linux `CRC8_INIT_VALUE`.
pub const CRC8_INIT_VALUE: u8 = 0xff;
/// Linux `CRC8_TABLE_SIZE`.
pub const CRC8_TABLE_SIZE: usize = 256;

/// Linux `CRC8_GOOD_VALUE`.
#[must_use]
pub fn crc8_good_value(table: &[u8; CRC8_TABLE_SIZE]) -> u8 {
    table[0xff]
}

/// Linux `crc8_populate_msb`. Fills `table` for reverse bit order.
pub fn crc8_populate_msb(table: &mut [u8; CRC8_TABLE_SIZE], polynomial: u8) {
    const MSBIT: u8 = 0x80;
    let mut t = MSBIT;
    let mut i = 1usize;

    table[0] = 0;
    while i < CRC8_TABLE_SIZE {
        t = (t << 1) ^ if t & MSBIT != 0 { polynomial } else { 0 };
        for j in 0..i {
            table[i + j] = table[j] ^ t;
        }
        i *= 2;
    }
}

/// Linux `crc8_populate_lsb`. Fills `table` for regular bit order.
pub fn crc8_populate_lsb(table: &mut [u8; CRC8_TABLE_SIZE], polynomial: u8) {
    let mut t = 1u8;
    let mut i = CRC8_TABLE_SIZE >> 1;

    table[0] = 0;
    while i != 0 {
        t = (t >> 1) ^ if t & 1 != 0 { polynomial } else { 0 };
        let mut j = 0usize;
        while j < CRC8_TABLE_SIZE {
            table[i + j] = table[j] ^ t;
            j += 2 * i;
        }
        i >>= 1;
    }
}

/// Linux `crc8`. `crc` is the previous result or `CRC8_INIT_VALUE`.
#[must_use]
pub fn crc8(table: &[u8; CRC8_TABLE_SIZE], data: &[u8], mut crc: u8) -> u8 {
    for &byte in data {
        crc = table[usize::from(crc ^ byte)];
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc8_matches_linux_tables() {
        let mut msb = [0u8; CRC8_TABLE_SIZE];
        let mut lsb = [0u8; CRC8_TABLE_SIZE];
        crc8_populate_msb(&mut msb, 0xd5);
        crc8_populate_lsb(&mut lsb, 0xab);

        assert_eq!(msb[0], 0);
        assert_eq!(msb[1], 0xd5);
        assert_eq!(msb[255], 0xf9);
        assert_eq!(lsb[0], 0);
        assert_eq!(lsb[1], 0xf7);
        assert_eq!(lsb[255], 0x9f);
        assert_eq!(crc8_good_value(&msb), 0xf9);

        assert_eq!(crc8(&msb, b"123456789", CRC8_INIT_VALUE), 124);
        assert_eq!(crc8(&lsb, b"123456789", CRC8_INIT_VALUE), 127);
        assert_eq!(crc8(&msb, b"", CRC8_INIT_VALUE), CRC8_INIT_VALUE);

        let partial = crc8(&msb, b"1234", CRC8_INIT_VALUE);
        assert_eq!(crc8(&msb, b"56789", partial), 124);
    }
}
