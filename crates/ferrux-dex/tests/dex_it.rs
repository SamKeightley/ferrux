use ferrux_dex::{
    DEX_ENDIAN_CONSTANT, DEX_HEADER_LEN, DexHeader, adler32, validate_checksum,
};
use ferrux_types::Errno;

fn sample_dex_header() -> DexHeader {
    DexHeader {
        magic: *b"dex\n039\0",
        checksum: 0,
        signature: [0x11; 20],
        file_size: 128,
        header_size: DEX_HEADER_LEN as u32,
        endian_tag: DEX_ENDIAN_CONSTANT,
        link_size: 0,
        link_off: 0,
        map_off: 112,
        string_ids_size: 2,
        string_ids_off: 112,
        type_ids_size: 1,
        type_ids_off: 120,
        class_defs_size: 1,
        class_defs_off: 124,
        data_size: 16,
        data_off: 112,
    }
}

#[test]
fn header_roundtrip_and_checksum_validation() {
    let mut hdr = sample_dex_header();
    let mut image = [0u8; 128];
    image[..DEX_HEADER_LEN].copy_from_slice(&hdr.encode());
    image[DEX_HEADER_LEN..128].copy_from_slice(b"0123456789abcdef");

    let sum = adler32(&image[12..128]);
    image[8..12].copy_from_slice(&sum.to_le_bytes());
    hdr.checksum = sum;

    assert_eq!(DexHeader::decode(&image), Ok(hdr));
    assert_eq!(validate_checksum(&image), Ok(()));
}

#[test]
fn rejects_invalid_magic_endian_header_size_and_checksum() {
    let hdr = sample_dex_header();
    let encoded = hdr.encode();

    assert_eq!(DexHeader::decode(&encoded[..111]), Err(Errno::Einval));

    // Bad magic prefix / non-digit version / missing NUL.
    for bad_magic in [*b"dey\n035\0", *b"dex\n03A\0", *b"dex\n035!"] {
        let mut bad = hdr;
        bad.magic = bad_magic;
        assert_eq!(DexHeader::decode(&bad.encode()), Err(Errno::Einval));
    }

    // Wrong endian tag.
    let mut bad_endian = hdr;
    bad_endian.endian_tag = 0x7856_3412;
    assert_eq!(DexHeader::decode(&bad_endian.encode()), Err(Errno::Einval));

    // Wrong header_size.
    let mut bad_hsz = hdr;
    bad_hsz.header_size = 116;
    assert_eq!(DexHeader::decode(&bad_hsz.encode()), Err(Errno::Einval));

    // file_size < 112.
    let mut small_fsz = hdr;
    small_fsz.file_size = 111;
    assert_eq!(DexHeader::decode(&small_fsz.encode()), Err(Errno::Einval));

    // Truncated image or tampered checksum.
    let mut image = [0u8; 128];
    image[..DEX_HEADER_LEN].copy_from_slice(&encoded);
    let sum = adler32(&image[12..128]);
    image[8..12].copy_from_slice(&sum.to_le_bytes());
    assert_eq!(validate_checksum(&image[..127]), Err(Errno::Einval));

    image[50] ^= 0x01;
    assert_eq!(validate_checksum(&image), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let h1 = sample_dex_header();
    let mut h2 = h1;
    h2.string_ids_size = 3;

    assert_eq!(h1.hash_state(), h1.hash_state());
    assert_ne!(h1.hash_state(), h2.hash_state());
}
