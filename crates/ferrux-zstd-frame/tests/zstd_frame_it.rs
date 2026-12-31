use ferrux_types::Errno;
use ferrux_zstd_frame::{
    ZSTD_BLOCK_HEADER_SIZE, ZSTD_MAGIC, ZSTD_MAX_BLOCK_SIZE, ZSTD_MAX_FRAME_HEADER_SIZE,
    ZstdBlockHeader, ZstdBlockType, ZstdFrameHeader, compute_window_size,
};

#[test]
fn frame_header_roundtrip_windowed_and_single_segment() {
    let mut buf = [0u8; ZSTD_MAX_FRAME_HEADER_SIZE];

    // Windowed frame with checksum, 2-byte dict id, 2-byte FCS (value 1024 -> stored 768)
    let windowed = ZstdFrameHeader {
        frame_content_size_flag: 1,
        single_segment_flag: false,
        content_checksum_flag: true,
        dictionary_id_flag: 2,
        window_descriptor: Some(0x28), // exp=5, mant=0 -> 1 << 15 = 32768
        dictionary_id: Some(0x1234),
        frame_content_size: Some(1024),
    };
    let len_res = windowed.encode(&mut buf);
    assert_eq!(len_res, Ok(10));
    assert_eq!(buf.get(0..4), Some(ZSTD_MAGIC.to_le_bytes().as_slice()));
    assert_eq!(windowed.window_size(), Some(32768));

    let decoded_res = ZstdFrameHeader::decode(&buf);
    assert_eq!(decoded_res, Ok((windowed, 10)));

    // Single-segment frame with 1-byte FCS (fcs_flag=0, single_segment=true)
    let single = ZstdFrameHeader {
        frame_content_size_flag: 0,
        single_segment_flag: true,
        content_checksum_flag: false,
        dictionary_id_flag: 0,
        window_descriptor: None,
        dictionary_id: None,
        frame_content_size: Some(200),
    };
    let single_len = single.encode(&mut buf);
    assert_eq!(single_len, Ok(6));
    assert_eq!(single.window_size(), Some(200));
    assert_eq!(ZstdFrameHeader::decode(&buf), Ok((single, 6)));
}

#[test]
fn frame_header_rejects_bad_magic_and_reserved_bit() {
    // Bad magic
    let bad_magic = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(ZstdFrameHeader::decode(&bad_magic), Err(Errno::Einval));

    // Valid magic, reserved bit (bit 3 = 0x08) set
    let mut bad_desc = [0u8; 8];
    if let Some(m) = bad_desc.get_mut(0..4) {
        m.copy_from_slice(&ZSTD_MAGIC.to_le_bytes());
    }
    if let Some(d) = bad_desc.get_mut(4) {
        *d = 0x08;
    }
    assert_eq!(ZstdFrameHeader::decode(&bad_desc), Err(Errno::Einval));
}

#[test]
fn window_size_calculation() {
    // exp=0, mant=0 -> 1024
    assert_eq!(compute_window_size(0x00), 1024);
    // exp=0, mant=1 -> 1024 + 128 = 1152
    assert_eq!(compute_window_size(0x01), 1152);
    // exp=10, mant=4 -> (1 << 20) + (1 << 17) * 4 = 1.5 MiB
    assert_eq!(compute_window_size((10 << 3) | 4), 1_572_864);
}

#[test]
fn block_header_roundtrip_and_reserved_rejection() {
    for btype in [
        ZstdBlockType::Raw,
        ZstdBlockType::Rle,
        ZstdBlockType::Compressed,
    ] {
        let bh = ZstdBlockHeader {
            last_block: true,
            block_type: btype,
            block_size: 131_072,
        };
        let enc_res = bh.encode();
        assert!(enc_res.is_ok());
        let Ok(enc) = enc_res else {
            return;
        };
        assert_eq!(enc.len(), ZSTD_BLOCK_HEADER_SIZE);
        assert_eq!(ZstdBlockHeader::decode(&enc), Ok(bh));
    }

    // Oversized block_size rejected
    let too_big = ZstdBlockHeader {
        last_block: false,
        block_type: ZstdBlockType::Raw,
        block_size: ZSTD_MAX_BLOCK_SIZE.saturating_add(1),
    };
    assert_eq!(too_big.encode(), Err(Errno::Einval));

    // Reserved block_type (3) rejected
    let reserved_bytes = [0x06, 0x00, 0x00]; // (3 << 1)
    assert_eq!(ZstdBlockHeader::decode(&reserved_bytes), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let fh = ZstdFrameHeader {
        frame_content_size_flag: 0,
        single_segment_flag: false,
        content_checksum_flag: true,
        dictionary_id_flag: 0,
        window_descriptor: Some(0x20),
        dictionary_id: None,
        frame_content_size: None,
    };
    assert_eq!(fh.hash_state(), fh.hash_state());

    let mut changed_fh = fh;
    changed_fh.content_checksum_flag = false;
    assert_ne!(fh.hash_state(), changed_fh.hash_state());

    let bh = ZstdBlockHeader {
        last_block: false,
        block_type: ZstdBlockType::Compressed,
        block_size: 512,
    };
    assert_eq!(bh.hash_state(), bh.hash_state());

    let mut changed_bh = bh;
    changed_bh.last_block = true;
    assert_ne!(bh.hash_state(), changed_bh.hash_state());
}
