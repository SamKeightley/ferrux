use ferrux_ghash::{GHash, ghash};

#[test]
fn nist_gcm_test_case_2_vector() {
    let h: [u8; 16] = [
        0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b,
        0x2e,
    ];
    let ct: [u8; 16] = [
        0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe,
        0x78,
    ];
    let expected: [u8; 16] = [
        0xf3, 0x8c, 0xbb, 0x1a, 0xd6, 0x92, 0x23, 0xdc, 0xc3, 0x45, 0x7a, 0xe5, 0xb6, 0xb0, 0xf8,
        0x85,
    ];

    assert_eq!(ghash(&h, &[], &ct), expected);
}

#[test]
fn gf128_identity_and_linearity() {
    // In GF(2^128) MSB-first polynomial basis, 1 is 0x80 || 0^15.
    let one: [u8; 16] = [
        0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    let a: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    let b: [u8; 16] = [
        0xaa, 0x55, 0xaa, 0x55, 0x0f, 0xf0, 0x0f, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
        0xf0,
    ];
    let h: [u8; 16] = [
        0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b,
        0x2e,
    ];

    let mut id_hash = GHash::new(&one);
    id_hash.update_block(&a);
    assert_eq!(id_hash.finalize(), a);

    // Distributivity: (a ^ b) * h == (a * h) ^ (b * h).
    let mut ab = [0u8; 16];
    for (slot, (&x, &y)) in ab.iter_mut().zip(a.iter().zip(b.iter())) {
        *slot = x ^ y;
    }

    let mut ha = GHash::new(&h);
    ha.update_block(&a);
    let mut hb = GHash::new(&h);
    hb.update_block(&b);
    let mut hab = GHash::new(&h);
    hab.update_block(&ab);

    let ra = ha.finalize();
    let rb = hb.finalize();
    let mut xor_res = [0u8; 16];
    for (slot, (&x, &y)) in xor_res.iter_mut().zip(ra.iter().zip(rb.iter())) {
        *slot = x ^ y;
    }
    assert_eq!(hab.finalize(), xor_res);
}

#[test]
fn partial_block_zero_padding_and_determinism() {
    let h: [u8; 16] = [
        0xb8, 0x3b, 0x53, 0x37, 0x08, 0xbf, 0x53, 0x5d, 0x0a, 0xa6, 0xe5, 0x29, 0x80, 0xd5, 0x3b,
        0x78,
    ];
    let unpadded = b"hello";
    let mut padded = [0u8; 16];
    padded[..5].copy_from_slice(unpadded);

    let mut g1 = GHash::new(&h);
    g1.update_padded(unpadded);
    let mut g2 = GHash::new(&h);
    g2.update_block(&padded);
    assert_eq!(g1.finalize(), g2.finalize());

    let d1 = ghash(&h, b"header", b"payload-bytes");
    let d2 = ghash(&h, b"header", b"payload-bytes");
    let d3 = ghash(&h, b"header!", b"payload-bytes");
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
}
