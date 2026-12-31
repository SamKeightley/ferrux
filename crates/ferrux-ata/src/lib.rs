//! Deterministic, zero-allocation Linux ATA (`libata`) `IDENTIFY DEVICE`
//! (512-byte) string and checksum parser.
//!
//! Decodes ATA byte-swapped ASCII strings (`serial`, `firmware`, `model`),
//! 48-bit LBA sector counts (words `100..=103`), and word-255 integrity
//! checksums (`0xA5` signature and byte sum mod 256 == 0), plus deterministic
//! FNV-1a state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Byte length of an ATA `IDENTIFY DEVICE` payload.
pub const ATA_IDENTIFY_BYTES: usize = 512;
/// Word count of an ATA `IDENTIFY DEVICE` payload (`16`-bit LE words).
pub const ATA_IDENTIFY_WORDS: usize = 256;
/// Required integrity signature byte stored in word 255 low byte (`bytes[510]`).
pub const ATA_CHECKSUM_SIG: u8 = 0xA5;

/// Maximum byte length of the ATA serial string (words `10..=19`).
pub const ATA_SERIAL_MAX_LEN: usize = 20;
/// Maximum byte length of the ATA firmware string (words `23..=26`).
pub const ATA_FIRMWARE_MAX_LEN: usize = 8;
/// Maximum byte length of the ATA model string (words `27..=46`).
pub const ATA_MODEL_MAX_LEN: usize = 40;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
fn read_word_le(bytes: &[u8], word_idx: usize) -> Result<u16, Errno> {
    let off = word_idx.checked_mul(2).ok_or(Errno::Einval)?;
    let end = off.checked_add(2).ok_or(Errno::Einval)?;
    let slice = bytes.get(off..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

/// Decodes ATA byte-swapped ASCII words into `out`, stripping trailing ASCII
/// spaces (`0x20`).
///
/// Each 16-bit word yields `(word >> 8) as u8` followed by `(word & 0xFF) as u8`.
/// Returns `Errno::Einval` if `out.len() < words.len() * 2`.
pub fn decode_ata_string(words: &[u16], out: &mut [u8]) -> Result<usize, Errno> {
    let needed = words.len().checked_mul(2).ok_or(Errno::Einval)?;
    if out.len() < needed {
        return Err(Errno::Einval);
    }
    let mut pos = 0usize;
    for &w in words {
        let hi = (w >> 8) as u8;
        let lo = (w & 0xFF) as u8;
        let dst_hi = out.get_mut(pos).ok_or(Errno::Einval)?;
        *dst_hi = hi;
        pos = pos.checked_add(1).ok_or(Errno::Einval)?;
        let dst_lo = out.get_mut(pos).ok_or(Errno::Einval)?;
        *dst_lo = lo;
        pos = pos.checked_add(1).ok_or(Errno::Einval)?;
    }
    while pos > 0 {
        let prev = pos.checked_sub(1).ok_or(Errno::Einval)?;
        if out.get(prev) == Some(&b' ') {
            pos = prev;
        } else {
            break;
        }
    }
    Ok(pos)
}

/// Verifies the ATA `IDENTIFY DEVICE` word-255 integrity checksum:
/// - `bytes.len() >= 512`
/// - `bytes[510] == 0xA5` ([`ATA_CHECKSUM_SIG`])
/// - sum of all 512 bytes modulo 256 equals `0`.
#[must_use]
pub fn ata_identify_checksum_ok(bytes: &[u8]) -> bool {
    let Some(frame) = bytes.get(..ATA_IDENTIFY_BYTES) else {
        return false;
    };
    if frame.get(510) != Some(&ATA_CHECKSUM_SIG) {
        return false;
    }
    let mut sum = 0u8;
    for &b in frame {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

/// Writes the word-255 integrity signature (`0xA5`) and computed checksum byte
/// into a 512-byte `IDENTIFY DEVICE` buffer.
pub fn ata_identify_write_checksum(buf: &mut [u8; ATA_IDENTIFY_BYTES]) {
    buf[510] = ATA_CHECKSUM_SIG;
    buf[511] = 0;
    let mut sum = 0u8;
    for &b in buf.iter() {
        sum = sum.wrapping_add(b);
    }
    buf[511] = 0u8.wrapping_sub(sum);
}

/// Parsed fields from a 512-byte ATA `IDENTIFY DEVICE` response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtaIdentify {
    /// Trimmed ASCII serial number buffer (words `10..=19`).
    pub serial: [u8; ATA_SERIAL_MAX_LEN],
    /// Active byte length of `serial`.
    pub serial_len: usize,
    /// Trimmed ASCII firmware revision buffer (words `23..=26`).
    pub firmware: [u8; ATA_FIRMWARE_MAX_LEN],
    /// Active byte length of `firmware`.
    pub firmware_len: usize,
    /// Trimmed ASCII model string buffer (words `27..=46`).
    pub model: [u8; ATA_MODEL_MAX_LEN],
    /// Active byte length of `model`.
    pub model_len: usize,
    /// 48-bit addressable LBA sector count (words `100..=103`).
    pub lba48_sectors: u64,
    /// Whether word 255 signature and checksum validated.
    pub checksum_valid: bool,
}

impl AtaIdentify {
    /// Parses a 512-byte little-endian ATA `IDENTIFY DEVICE` payload.
    ///
    /// Returns `Errno::Einval` if `bytes.len() < 512`.
    pub fn parse(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < ATA_IDENTIFY_BYTES {
            return Err(Errno::Einval);
        }

        let mut serial_words = [0u16; 10];
        for (i, dst) in serial_words.iter_mut().enumerate() {
            let idx = 10usize.checked_add(i).ok_or(Errno::Einval)?;
            *dst = read_word_le(bytes, idx)?;
        }
        let mut serial = [0u8; ATA_SERIAL_MAX_LEN];
        let serial_len = decode_ata_string(&serial_words, &mut serial)?;

        let mut fw_words = [0u16; 4];
        for (i, dst) in fw_words.iter_mut().enumerate() {
            let idx = 23usize.checked_add(i).ok_or(Errno::Einval)?;
            *dst = read_word_le(bytes, idx)?;
        }
        let mut firmware = [0u8; ATA_FIRMWARE_MAX_LEN];
        let firmware_len = decode_ata_string(&fw_words, &mut firmware)?;

        let mut model_words = [0u16; 20];
        for (i, dst) in model_words.iter_mut().enumerate() {
            let idx = 27usize.checked_add(i).ok_or(Errno::Einval)?;
            *dst = read_word_le(bytes, idx)?;
        }
        let mut model = [0u8; ATA_MODEL_MAX_LEN];
        let model_len = decode_ata_string(&model_words, &mut model)?;

        let w100 = u64::from(read_word_le(bytes, 100)?);
        let w101 = u64::from(read_word_le(bytes, 101)?);
        let w102 = u64::from(read_word_le(bytes, 102)?);
        let w103 = u64::from(read_word_le(bytes, 103)?);
        let lba48_sectors = w100 | (w101 << 16) | (w102 << 32) | (w103 << 48);

        Ok(Self {
            serial,
            serial_len,
            firmware,
            firmware_len,
            model,
            model_len,
            lba48_sectors,
            checksum_valid: ata_identify_checksum_ok(bytes),
        })
    }

    /// Returns the trimmed serial number bytes.
    #[must_use]
    pub fn serial_bytes(&self) -> &[u8] {
        self.serial.get(..self.serial_len).unwrap_or(&[])
    }

    /// Returns the trimmed firmware revision bytes.
    #[must_use]
    pub fn firmware_bytes(&self) -> &[u8] {
        self.firmware.get(..self.firmware_len).unwrap_or(&[])
    }

    /// Returns the trimmed model string bytes.
    #[must_use]
    pub fn model_bytes(&self) -> &[u8] {
        self.model.get(..self.model_len).unwrap_or(&[])
    }

    /// Deterministic 64-bit FNV-1a hash of the parsed `IDENTIFY DEVICE` fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, self.serial_bytes());
        h = fnv1a_update(h, &[0]);
        h = fnv1a_update(h, self.firmware_bytes());
        h = fnv1a_update(h, &[0]);
        h = fnv1a_update(h, self.model_bytes());
        h = fnv1a_update(h, &self.lba48_sectors.to_le_bytes());
        fnv1a_update(h, &[u8::from(self.checksum_valid)])
    }
}