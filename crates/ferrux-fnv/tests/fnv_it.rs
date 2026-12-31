use ferrux_fnv::{
    Fnv1a32, Fnv1a64, Fnv1a128, fnv1_32, fnv1_64, fnv1a_32, fnv1a_64, fnv1a_128, murmur3_x86_32,
};

#[test]
fn fnv1a_spec_vectors() {
    assert_eq!(fnv1a_32(b""), 0x811c_9dc5);
    assert_eq!(fnv1a_32(b"a"), 0xe40c_292c);
    assert_eq!(fnv1a_32(b"foobar"), 0xbf9c_f968);

    assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);

    assert_eq!(fnv1a_128(b""), 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d);
    assert_eq!(fnv1a_128(b"a"), 0xd228_cb69_6f1a_8caf_7891_2b70_4e4a_8964);
    assert_eq!(
        fnv1a_128(b"foobar"),
        0x343e_1662_793c_64bf_6f0d_3597_ba44_6f18
    );

    assert_eq!(fnv1_32(b""), 0x811c_9dc5);
    assert_eq!(fnv1_64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1_32(b"a"), 0x050c_5d7e);
    assert_eq!(fnv1_64(b"a"), 0xaf63_bd4c_8601_b7be);
}

#[test]
fn streaming_chunk_invariance() {
    let data = b"foobar";
    for chunk_size in [1usize, 2, 3, 4, 5, 6] {
        let mut h32 = Fnv1a32::new();
        let mut h64 = Fnv1a64::new();
        let mut h128 = Fnv1a128::new();
        for chunk in data.chunks(chunk_size) {
            h32.update(chunk);
            h64.update(chunk);
            h128.update(chunk);
        }
        assert_eq!(h32.finish(), fnv1a_32(data));
        assert_eq!(h64.finish(), fnv1a_64(data));
        assert_eq!(h128.finish(), fnv1a_128(data));
    }
}

#[test]
fn murmur3_x86_32_vectors() {
    assert_eq!(murmur3_x86_32(b"", 0), 0x0000_0000);
    assert_eq!(murmur3_x86_32(b"", 0x9747_b28c), 0xebb6_c228);
    assert_eq!(
        murmur3_x86_32(b"The quick brown fox jumps over the lazy dog", 0x9747_b28c),
        0x2fa8_26cd
    );
}