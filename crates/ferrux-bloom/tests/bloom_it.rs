use ferrux_bloom::BloomFilter;

#[test]
fn clamping_and_empty_state() {
    let f0: BloomFilter<4> = BloomFilter::new(0);
    assert_eq!(f0.num_hashes(), 1);
    assert_eq!(f0.bit_count(), 256);
    assert!(f0.is_empty());
    assert_eq!(f0.ones_count(), 0);
    assert!(!f0.contains(b"missing"));

    let f99: BloomFilter<4> = BloomFilter::new(99);
    assert_eq!(f99.num_hashes(), 16);

    let zero_cap: BloomFilter<0> = BloomFilter::new(4);
    assert_eq!(zero_cap.bit_count(), 0);
    assert!(!zero_cap.contains(b"anything"));
}

#[test]
fn zero_false_negatives_and_bounded_false_positives() {
    // 64 words = 4096 bits, 5 hashes, 200 inserted items.
    let mut bf: BloomFilter<64> = BloomFilter::new(5);
    for i in 0u32..200 {
        bf.insert(&i.to_le_bytes());
    }
    assert!(!bf.is_empty());
    assert!(bf.ones_count() > 0);

    // Zero false negatives.
    for i in 0u32..200 {
        assert!(bf.contains(&i.to_le_bytes()), "false negative for {i}");
    }

    // Bounded false positives on 500 unseen items.
    let mut fp: usize = 0;
    for i in 10_000u32..10_500 {
        if bf.contains(&i.to_le_bytes()) {
            fp = fp.saturating_add(1);
        }
    }
    assert!(fp < 20, "unexpectedly high false positives: {fp}");
}

#[test]
fn clear_union_and_determinism() {
    let mut a: BloomFilter<16> = BloomFilter::new(4);
    let mut b: BloomFilter<16> = BloomFilter::new(4);
    a.insert(b"alpha");
    b.insert(b"beta");

    let mut a_copy: BloomFilter<16> = BloomFilter::new(4);
    a_copy.insert(b"alpha");
    assert_eq!(a, a_copy);

    a.union_with(&b);
    assert!(a.contains(b"alpha"));
    assert!(a.contains(b"beta"));

    a.clear();
    assert!(a.is_empty());
    assert_eq!(a.ones_count(), 0);
    assert!(!a.contains(b"alpha"));
    assert!(!a.contains(b"beta"));
}
