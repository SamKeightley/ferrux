use ferrux_ata::{
    ATA_CHECKSUM_SIG, ATA_IDENTIFY_BYTES, AtaIdentify, ata_identify_checksum_ok,
    ata_identify_write_checksum, decode_ata_string,
};
use ferrux_types::Errno;

fn write_ata_str(buf: &mut [u8; ATA_IDENTIFY_BYTES], start_word: usize, word_count: usize, s: &str) {
    let bytes = s.as_bytes();
    for i in 0..word_count {
        let base = i.saturating_mul(2);
        let hi = bytes.get(base).copied().unwrap_or(b' ');
        let lo = bytes.get(base.saturating_add(1)).copied().unwrap_or(b' ');
        let word = (u16::from(hi) << 8) | u16::from(lo);
        let le = word.to_le_bytes();
        let off = start_word.saturating_add(i).saturating_mul(2);
        if let Some(dst) = buf.get_mut(off..off.saturating_add(2)) {
            dst.copy_from_slice(&le);
        }
    }
}

fn build_sample_identify() -> [u8; ATA_IDENTIFY_BYTES] {
    let mut buf = [0u8; ATA_IDENTIFY_BYTES];
    write_ata_str(&mut buf, 10, 10, "FRX-0001");
    write_ata_str(&mut buf, 23, 4, "1.0.4");
    write_ata_str(&mut buf, 27, 20, "Ferrux Virtual SSD");

    // 48-bit LBA sector count: 0x0000_0001_2345_6789
    let lba: u64 = 0x0000_0001_2345_6789;
    let lba_bytes = lba.to_le_bytes();
    buf[200..208].copy_from_slice(&lba_bytes);

    ata_identify_write_checksum(&mut buf);
    buf
}

#[test]
fn byte_swapped_string_decode_and_trimming() {
    let words = [0x4142u16, 0x4320u16, 0x2020u16]; // "ABC   "
    let mut out = [0u8; 6];
    let len = decode_ata_string(&words, &mut out).unwrap();
    assert_eq!(len, 3);
    assert_eq!(out.get(..len), Some(&b"ABC"[..]));

    // Output buffer smaller than words * 2 rejected.
    let mut short = [0u8; 5];
    assert_eq!(decode_ata_string(&words, &mut short), Err(Errno::Einval));
}

#[test]
fn parse_identify_lba48_and_checksum() {
    let buf = build_sample_identify();
    assert_eq!(buf[510], ATA_CHECKSUM_SIG);
    assert!(ata_identify_checksum_ok(&buf));

    let id = AtaIdentify::parse(&buf).unwrap();
    assert_eq!(id.serial_bytes(), b"FRX-0001");
    assert_eq!(id.firmware_bytes(), b"1.0.4");
    assert_eq!(id.model_bytes(), b"Ferrux Virtual SSD");
    assert_eq!(id.lba48_sectors, 0x0000_0001_2345_6789);
    assert!(id.checksum_valid);

    // Tampering with a single byte invalidates the checksum.
    let mut tampered = buf;
    tampered[0] ^= 0x01;
    assert!(!ata_identify_checksum_ok(&tampered));
    let id_bad = AtaIdentify::parse(&tampered).unwrap();
    assert!(!id_bad.checksum_valid);

    // Wrong signature byte invalidates checksum even if sum mod 256 == 0.
    let mut bad_sig = buf;
    bad_sig[510] = 0x5A;
    bad_sig[511] = bad_sig[511].wrapping_add(ATA_CHECKSUM_SIG.wrapping_sub(0x5A));
    assert!(!ata_identify_checksum_ok(&bad_sig));
}

#[test]
fn truncation_rejection() {
    assert_eq!(
        AtaIdentify::parse(&[0u8; ATA_IDENTIFY_BYTES - 1]),
        Err(Errno::Einval)
    );
    assert!(!ata_identify_checksum_ok(&[0u8; ATA_IDENTIFY_BYTES - 1]));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let buf = build_sample_identify();
    let a = AtaIdentify::parse(&buf).unwrap();
    let b = AtaIdentify::parse(&buf).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());

    let mut diff = buf;
    diff[200] ^= 0x01;
    ata_identify_write_checksum(&mut diff);
    let c = AtaIdentify::parse(&diff).unwrap();
    assert_ne!(a.hash_state(), c.hash_state());
}