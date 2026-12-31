use ferrux_sha1::{Sha1, sha1};

#[test]
fn fips_180_4_test_vectors() {
    let empty: [u8; 20] = [
        0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18,
        0x90, 0xaf, 0xd8, 0x07, 0x09,
    ];
    let abc: [u8; 20] = [
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2,
        0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
    ];
    let msg_448: [u8; 20] = [
        0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae, 0x4a, 0xa1, 0xf9, 0x51, 0x29,
        0xe5, 0xe5, 0x46, 0x70, 0xf1,
    ];

    assert_eq!(sha1(b""), empty);
    assert_eq!(sha1(b"abc"), abc);
    assert_eq!(
        sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        msg_448
    );
}

#[test]
fn streaming_chunk_invariance_and_reset() {
    let data = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let expected = sha1(data);

    for chunk_size in [1usize, 3, 7, 16, 32, 55, 56, 63, 64, 128] {
        let mut h = Sha1::new();
        for chunk in data.chunks(chunk_size) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), expected);
    }

    // Multi-block boundary check (> 64 bytes).
    let long_data = [b'a'; 130];
    let expected_long = sha1(&long_data);
    let mut h = Sha1::new();
    for chunk in long_data.chunks(17) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), expected_long);

    // Reset restores initial state.
    let mut h = Sha1::new();
    h.update(b"dirty prefix");
    h.reset();
    h.update(b"abc");
    assert_eq!(h.finalize(), sha1(b"abc"));
}