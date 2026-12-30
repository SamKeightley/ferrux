use ferrux_gpt::{
    GPT_HEADER_SIZE, GPT_MIN_PART_ENTRY_SIZE, GPT_REVISION_1_0, GPT_SIGNATURE, GptHeader,
    crc32_ieee,
};
use ferrux_types::Errno;

fn sample_header() -> GptHeader {
    let mut hdr = GptHeader {
        signature: GPT_SIGNATURE,
        revision: GPT_REVISION_1_0,
        header_size: GPT_HEADER_SIZE as u32,
        header_crc32: 0,
        my_lba: 1,
        alt_lba: 2047,
        first_usable_lba: 34,
        last_usable_lba: 2014,
        disk_guid: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        part_entry_lba: 2,
        num_part_entries: 128,
        sizeof_part_entry: GPT_MIN_PART_ENTRY_SIZE,
        part_entry_array_crc32: 0xDEAD_BEEF,
    };
    hdr.header_crc32 = hdr.compute_crc32();
    hdr
}

#[test]
fn crc32_known_vector_and_tamper_detection() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    let hdr = sample_header();
    let mut buf = [0u8; GPT_HEADER_SIZE];
    assert_eq!(hdr.encode(&mut buf), Ok(GPT_HEADER_SIZE));
    assert!(GptHeader::decode(&buf).is_ok());

    // Flipping a single byte invalidates the header CRC-32.
    if let Some(b) = buf.get_mut(0x50) { *b ^= 0x01; }
    assert_eq!(GptHeader::decode(&buf), Err(Errno::Einval));
}

#[test]
fn gpt_header_roundtrip_and_field_validation() {
    let hdr = sample_header();
    let mut buf = [0u8; GPT_HEADER_SIZE];
    assert_eq!(hdr.encode(&mut buf), Ok(GPT_HEADER_SIZE));
    let decoded = GptHeader::decode(&buf);
    assert_eq!(decoded, Ok(hdr));

    // Short buffer rejected.
    assert_eq!(GptHeader::decode(buf.get(..40).unwrap_or(&[])), Err(Errno::Einval));

    // Bad signature rejected.
    let mut bad_sig = hdr;
    bad_sig.signature = *b"BAD PART";
    assert_eq!(bad_sig.encode(&mut buf), Err(Errno::Einval));

    // header_size < 92 rejected.
    let mut small_hdr = hdr;
    small_hdr.header_size = 64;
    assert_eq!(small_hdr.encode(&mut buf), Err(Errno::Einval));

    // sizeof_part_entry < 128 rejected.
    let mut small_entry = hdr;
    small_entry.sizeof_part_entry = 64;
    assert_eq!(small_entry.encode(&mut buf), Err(Errno::Einval));

    // Inverted usable LBA range rejected.
    let mut bad_lba = hdr;
    bad_lba.first_usable_lba = 500;
    bad_lba.last_usable_lba = 100;
    assert_eq!(bad_lba.encode(&mut buf), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic() {
    let h1 = sample_header();
    let mut h2 = sample_header();
    assert_eq!(h1.state_hash(), h2.state_hash());

    h2.alt_lba = 4095;
    assert_ne!(h1.state_hash(), h2.state_hash());
}
