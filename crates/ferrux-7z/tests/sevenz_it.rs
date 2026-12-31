#![forbid(unsafe_code)]

use ferrux_7z::{SEVENZ_SIG_HEADER_LEN, SignatureHeader, StartHeader, crc32_ieee};
use ferrux_types::Errno;

#[test]
fn crc32_ieee_standard_vector() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
}

#[test]
fn signature_header_roundtrip_and_tamper_detection() -> Result<(), Errno> {
    let start = StartHeader {
        next_header_offset: 1024,
        next_header_size: 128,
        next_header_crc: 0xDEAD_BEEF,
    };
    let hdr = SignatureHeader::new(0, 4, start);
    assert_eq!(hdr.next_header_end()?, 32 + 1024 + 128);

    let mut raw = [0u8; SEVENZ_SIG_HEADER_LEN];
    assert_eq!(hdr.encode(&mut raw)?, SEVENZ_SIG_HEADER_LEN);
    let decoded = SignatureHeader::decode(&raw)?;
    assert_eq!(decoded, hdr);

    // Tamper with magic.
    let mut bad_magic = raw;
    if let Some(b) = bad_magic.get_mut(0) {
        *b ^= 0x01;
    }
    assert_eq!(SignatureHeader::decode(&bad_magic), Err(Errno::Einval));

    // Tamper with major_version.
    let mut bad_ver = raw;
    if let Some(b) = bad_ver.get_mut(6) {
        *b = 1;
    }
    assert_eq!(SignatureHeader::decode(&bad_ver), Err(Errno::Einval));

    // Tamper with start header bytes (CRC-32 mismatch).
    let mut bad_crc = raw;
    if let Some(b) = bad_crc.get_mut(12) {
        *b ^= 0xFF;
    }
    assert_eq!(SignatureHeader::decode(&bad_crc), Err(Errno::Einval));

    // Short buffers.
    assert_eq!(hdr.encode(&mut [0u8; 8]), Err(Errno::Enospc));
    assert_eq!(SignatureHeader::decode(&[0u8; 8]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn next_header_end_overflow_and_hash_state() {
    let overflow_start = StartHeader {
        next_header_offset: u64::MAX - 10,
        next_header_size: 1,
        next_header_crc: 0,
    };
    assert_eq!(overflow_start.next_header_end(), Err(Errno::Eoverflow));

    let s1 = StartHeader {
        next_header_offset: 64,
        next_header_size: 32,
        next_header_crc: 0x1122_3344,
    };
    let s2 = StartHeader {
        next_header_offset: 128,
        ..s1
    };
    let h1 = SignatureHeader::new(0, 4, s1);
    let h2 = SignatureHeader::new(0, 4, s1);
    let h3 = SignatureHeader::new(0, 4, s2);
    assert_eq!(h1.hash_state(), h2.hash_state());
    assert_ne!(h1.hash_state(), h3.hash_state());
}
