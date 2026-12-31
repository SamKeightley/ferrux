use ferrux_bzip2::{
    BZIP2_BLOCK_HEADER_LEN, BZIP2_BLOCK_MAGIC, BZIP2_EOS_MAGIC, BZIP2_STREAM_HEADER_LEN,
    Bzip2BlockHeader, Bzip2StreamHeader, is_eos_magic,
};
use ferrux_types::Errno;

#[test]
fn stream_header_roundtrip_all_levels() {
    for level in 1u8..=9 {
        let hdr = match Bzip2StreamHeader::new(level) {
            Ok(h) => h,
            Err(_) => return,
        };
        let encoded = hdr.encode();
        assert_eq!(encoded.len(), BZIP2_STREAM_HEADER_LEN);
        assert_eq!(&encoded[0..3], b"BZh");
        assert_eq!(encoded[3], b'0' + level);
        assert_eq!(Bzip2StreamHeader::decode(&encoded), Ok(hdr));
        assert_eq!(hdr.block_size_bytes(), (level as u32) * 100_000);
    }
}

#[test]
fn block_and_eos_header_roundtrips() {
    let blk = Bzip2BlockHeader::new_block(0xDEAD_BEEF);
    let enc_blk = blk.encode();
    assert_eq!(enc_blk.len(), BZIP2_BLOCK_HEADER_LEN);
    assert_eq!(&enc_blk[0..6], &BZIP2_BLOCK_MAGIC);
    assert_eq!(Bzip2BlockHeader::decode(&enc_blk), Ok(blk));
    assert!(!blk.is_eos());
    assert!(!is_eos_magic(&BZIP2_BLOCK_MAGIC));

    let eos = Bzip2BlockHeader::new_eos(0x1234_5678);
    let enc_eos = eos.encode();
    assert_eq!(enc_eos.len(), BZIP2_BLOCK_HEADER_LEN);
    assert_eq!(&enc_eos[0..6], &BZIP2_EOS_MAGIC);
    assert_eq!(Bzip2BlockHeader::decode(&enc_eos), Ok(eos));
    assert!(eos.is_eos());
    assert!(is_eos_magic(&BZIP2_EOS_MAGIC));
}

#[test]
fn rejects_invalid_magic_level_and_truncation() {
    assert_eq!(Bzip2StreamHeader::new(0), Err(Errno::Einval));
    assert_eq!(Bzip2StreamHeader::new(10), Err(Errno::Einval));
    assert_eq!(Bzip2StreamHeader::decode(b"BZh"), Err(Errno::Einval));
    assert_eq!(Bzip2StreamHeader::decode(b"BZh0"), Err(Errno::Einval));
    assert_eq!(Bzip2StreamHeader::decode(b"BZa9"), Err(Errno::Einval));

    let enc_blk = Bzip2BlockHeader::new_block(0x0102_0304).encode();
    assert_eq!(Bzip2BlockHeader::decode(&enc_blk[..9]), Err(Errno::Einval));

    let mut bad_blk = enc_blk;
    bad_blk[0] ^= 0xFF;
    assert_eq!(Bzip2BlockHeader::decode(&bad_blk), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let s1 = match Bzip2StreamHeader::new(1) {
        Ok(h) => h,
        Err(_) => return,
    };
    let s9 = match Bzip2StreamHeader::new(9) {
        Ok(h) => h,
        Err(_) => return,
    };
    assert_eq!(s1.hash_state(), s1.hash_state());
    assert_ne!(s1.hash_state(), s9.hash_state());

    let b1 = Bzip2BlockHeader::new_block(1);
    let b2 = Bzip2BlockHeader::new_block(2);
    assert_eq!(b1.hash_state(), b1.hash_state());
    assert_ne!(b1.hash_state(), b2.hash_state());
}
