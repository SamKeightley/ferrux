use ferrux_ogg::{
    BOS, OGG_BASE_HEADER_LEN, OGG_CAPTURE_PATTERN, OGG_CRC_OFFSET, OGG_MAX_SEGMENTS, OGG_VERSION,
    OggPageHeader, compute_page_crc, verify_page_crc,
};
use ferrux_types::Errno;

fn sample_header() -> OggPageHeader {
    let mut segment_table = [0u8; OGG_MAX_SEGMENTS];
    if let Some(dst) = segment_table.get_mut(..2) {
        dst.copy_from_slice(&[5, 3]);
    }
    OggPageHeader {
        capture_pattern: OGG_CAPTURE_PATTERN,
        version: OGG_VERSION,
        header_type: BOS,
        granule_position: 0,
        bitstream_serial_number: 0x1234_5678,
        page_sequence_number: 0,
        crc_checksum: 0,
        page_segments: 2,
        segment_table,
    }
}

#[test]
fn header_roundtrip_and_payload_len() {
    let hdr = sample_header();
    let mut buf = [0u8; OGG_BASE_HEADER_LEN + 2];
    assert_eq!(hdr.encode(&mut buf), Ok(29));
    assert_eq!(OggPageHeader::decode(&buf), Ok((hdr, 29)));
    assert_eq!(hdr.payload_len(), Ok(8));
}

#[test]
fn crc32_computation_and_tamper_detection() {
    let hdr = sample_header();
    let payload = b"12345abc";
    let mut page = [0u8; OGG_BASE_HEADER_LEN + 2 + 8];
    assert_eq!(hdr.encode(&mut page), Ok(29));
    if let Some(dst) = page.get_mut(29..) {
        dst.copy_from_slice(payload);
    }

    let crc = compute_page_crc(&page);
    assert!(crc.is_ok());
    if let Ok(c) = crc
        && let Some(dst) = page.get_mut(OGG_CRC_OFFSET..OGG_CRC_OFFSET + 4)
    {
        dst.copy_from_slice(&c.to_le_bytes());
    }
    assert_eq!(verify_page_crc(&page), Ok(true));

    // Flip a payload byte -> CRC verification must fail.
    if let Some(b) = page.get_mut(30) {
        *b ^= 0x01;
    }
    assert_eq!(verify_page_crc(&page), Ok(false));
}

#[test]
fn rejects_bad_magic_version_and_truncation() {
    let mut bad_magic = sample_header();
    bad_magic.capture_pattern = *b"BAD!";
    assert_eq!(bad_magic.validate(), Err(Errno::Einval));

    let mut bad_ver = sample_header();
    bad_ver.version = 1;
    assert_eq!(bad_ver.validate(), Err(Errno::Einval));

    let short = [0u8; OGG_BASE_HEADER_LEN - 1];
    assert_eq!(OggPageHeader::decode(&short), Err(Errno::Einval));

    // Declared 2 segments but only 1 byte present.
    let mut buf = [0u8; OGG_BASE_HEADER_LEN + 2];
    assert_eq!(sample_header().encode(&mut buf), Ok(29));
    if let Some(trunc) = buf.get(..OGG_BASE_HEADER_LEN + 1) {
        assert_eq!(OggPageHeader::decode(trunc), Err(Errno::Einval));
    }
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let h1 = sample_header();
    assert_eq!(h1.hash_state(), h1.hash_state());
    assert_ne!(h1.hash_state(), 0);

    let mut h2 = h1;
    h2.page_sequence_number = 1;
    assert_ne!(h1.hash_state(), h2.hash_state());
}
