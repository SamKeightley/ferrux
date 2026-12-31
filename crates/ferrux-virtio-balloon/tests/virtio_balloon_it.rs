use ferrux_types::Errno;
use ferrux_virtio_balloon::{
    BALLOON_STAT_LEN, VIRTIO_BALLOON_PAGE_SIZE, VIRTIO_BALLOON_S_MAJFLT, VIRTIO_BALLOON_S_MEMFREE,
    VIRTIO_BALLOON_S_MEMTOT, VIRTIO_BALLOON_S_MINFLT, VIRTIO_BALLOON_S_SWAP_IN,
    VIRTIO_BALLOON_S_SWAP_OUT, VirtioBalloon, VirtioBalloonStat, decode_pfn_le, encode_pfn_le,
};

#[test]
fn inflate_deflate_and_le_codec() -> Result<(), Errno> {
    assert_eq!(VIRTIO_BALLOON_PAGE_SIZE, 4096);
    let mut balloon: VirtioBalloon<8> = VirtioBalloon::new(4);
    assert_eq!(balloon.num_pages(), 4);
    assert_eq!(balloon.actual(), 0);

    // Inflate out of order; active slice stays canonically sorted.
    assert_eq!(balloon.inflate(&[0x30, 0x10, 0x20])?, 3);
    assert_eq!(balloon.active_pfns(), &[0x10, 0x20, 0x30]);
    assert!(balloon.is_inflated(0x20));
    assert!(!balloon.is_inflated(0x40));

    // Inflate via packed 4-byte LE buffer.
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&encode_pfn_le(0x05));
    buf[4..8].copy_from_slice(&encode_pfn_le(0x40));
    assert_eq!(decode_pfn_le(&buf[..4])?, 0x05);
    assert_eq!(balloon.inflate_le(&buf)?, 5);
    assert_eq!(balloon.actual(), 5);
    assert_eq!(balloon.active_pfns(), &[0x05, 0x10, 0x20, 0x30, 0x40]);

    // Deflate via slice and LE buffer.
    assert_eq!(balloon.deflate(&[0x20, 0x05])?, 3);
    assert_eq!(balloon.active_pfns(), &[0x10, 0x30, 0x40]);
    assert_eq!(balloon.deflate_le(&encode_pfn_le(0x30))?, 2);
    assert_eq!(balloon.active_pfns(), &[0x10, 0x40]);

    // Unaligned LE buffers rejected.
    assert_eq!(balloon.inflate_le(&[1, 2, 3]), Err(Errno::Einval));
    assert_eq!(balloon.deflate_le(&[1, 2]), Err(Errno::Einval));
    assert_eq!(decode_pfn_le(&[1, 2, 3]), Err(Errno::Einval));

    // Target update tracked independently of actual.
    balloon.set_num_pages(2);
    assert_eq!(balloon.num_pages(), 2);
    assert_eq!(balloon.actual(), 2);
    assert!(balloon.verify_invariants());
    Ok(())
}

#[test]
fn duplicate_missing_and_capacity_errors_are_atomic() -> Result<(), Errno> {
    let mut balloon: VirtioBalloon<4> = VirtioBalloon::new(4);
    assert_eq!(balloon.inflate(&[10, 20])?, 2);

    // Duplicate against existing PFN leaves state untouched.
    assert_eq!(balloon.inflate(&[30, 10]), Err(Errno::Eexist));
    assert_eq!(balloon.active_pfns(), &[10, 20]);

    // Duplicate inside the same batch leaves state untouched.
    assert_eq!(balloon.inflate(&[30, 30]), Err(Errno::Eexist));
    assert_eq!(balloon.active_pfns(), &[10, 20]);

    // Capacity overflow rejected atomically.
    assert_eq!(balloon.inflate(&[30, 40, 50]), Err(Errno::Enospc));
    assert_eq!(balloon.active_pfns(), &[10, 20]);

    // Missing PFN or duplicate in deflate batch rejected atomically.
    assert_eq!(balloon.deflate(&[10, 99]), Err(Errno::Enoent));
    assert_eq!(balloon.active_pfns(), &[10, 20]);
    assert_eq!(balloon.deflate(&[10, 10]), Err(Errno::Enoent));
    assert_eq!(balloon.active_pfns(), &[10, 20]);

    assert!(balloon.verify_invariants());
    Ok(())
}

#[test]
fn stat_codec_roundtrip_and_truncation() -> Result<(), Errno> {
    let tags = [
        VIRTIO_BALLOON_S_SWAP_IN,
        VIRTIO_BALLOON_S_SWAP_OUT,
        VIRTIO_BALLOON_S_MAJFLT,
        VIRTIO_BALLOON_S_MINFLT,
        VIRTIO_BALLOON_S_MEMFREE,
        VIRTIO_BALLOON_S_MEMTOT,
    ];
    for (idx, &tag) in tags.iter().enumerate() {
        let val = 0x0102_0304_0506_0708u64.wrapping_add(u64::try_from(idx).unwrap_or(0));
        let stat = VirtioBalloonStat::new(tag, val);
        let encoded = stat.encode_le();
        assert_eq!(encoded.len(), BALLOON_STAT_LEN);
        let decoded = VirtioBalloonStat::decode_le(&encoded)?;
        assert_eq!(decoded, stat);
    }
    assert_eq!(VirtioBalloonStat::decode_le(&[0u8; 9]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn hash_state_is_deterministic_and_order_independent() -> Result<(), Errno> {
    let mut a: VirtioBalloon<8> = VirtioBalloon::new(3);
    let mut b: VirtioBalloon<8> = VirtioBalloon::new(3);

    let _ = a.inflate(&[100, 50, 75])?;
    let _ = b.inflate(&[75, 100, 50])?;

    assert_eq!(a.hash_state(), b.hash_state());
    assert_ne!(a.hash_state(), 0);
    assert!(a.verify_invariants());
    assert!(b.verify_invariants());
    Ok(())
}
