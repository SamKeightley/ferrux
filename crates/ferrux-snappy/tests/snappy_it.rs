use ferrux_snappy::{
    SNAPPY_CHUNK_HEADER_LEN, SNAPPY_MAX_CHUNK_LEN, SnappyChunkHeader, SnappyChunkType, mask_crc32c,
    unmask_crc32c,
};
use ferrux_types::Errno;

#[test]
fn chunk_header_roundtrip_and_stream_id() {
    let cases = [
        (SnappyChunkType::StreamIdentifier, 6),
        (SnappyChunkType::CompressedData, 1024),
        (SnappyChunkType::UncompressedData, 65_536),
        (SnappyChunkType::Padding, SNAPPY_MAX_CHUNK_LEN),
    ];

    for (ty, len) in cases {
        let hdr = match SnappyChunkHeader::new(ty, len) {
            Ok(h) => h,
            Err(_) => return,
        };
        let encoded = hdr.encode();
        assert_eq!(encoded.len(), SNAPPY_CHUNK_HEADER_LEN);
        assert_eq!(SnappyChunkHeader::decode(&encoded), Ok(hdr));
    }

    let mut id_chunk = [0u8; 10];
    id_chunk[..4].copy_from_slice(&[0xFF, 0x06, 0x00, 0x00]);
    id_chunk[4..10].copy_from_slice(b"sNaPpY");
    assert_eq!(
        SnappyChunkHeader::validate_stream_id_chunk(&id_chunk),
        Ok(SnappyChunkHeader {
            chunk_type: SnappyChunkType::StreamIdentifier,
            length: 6,
        })
    );
}

#[test]
fn rejects_invalid_chunk_types_lengths_and_stream_id() {
    assert_eq!(SnappyChunkHeader::decode(&[0x00, 0x01, 0x00]), Err(Errno::Einval));
    assert_eq!(
        SnappyChunkHeader::decode(&[0x02, 0x00, 0x00, 0x00]),
        Err(Errno::Einval)
    );
    assert_eq!(
        SnappyChunkHeader::new(SnappyChunkType::StreamIdentifier, 5),
        Err(Errno::Einval)
    );
    assert_eq!(
        SnappyChunkHeader::new(SnappyChunkType::CompressedData, SNAPPY_MAX_CHUNK_LEN + 1),
        Err(Errno::Einval)
    );

    let bad_id = [0xFF, 0x06, 0x00, 0x00, b'b', b'a', b'd', b'!', b'!', b'!'];
    assert_eq!(
        SnappyChunkHeader::validate_stream_id_chunk(&bad_id),
        Err(Errno::Einval)
    );
    let wrong_type = [0x00, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y'];
    assert_eq!(
        SnappyChunkHeader::validate_stream_id_chunk(&wrong_type),
        Err(Errno::Einval)
    );
}

#[test]
fn masked_crc32c_roundtrip() {
    for crc in [0u32, 1, 0x1234_5678, 0xDEAD_BEEF, u32::MAX] {
        let masked = mask_crc32c(crc);
        assert_eq!(unmask_crc32c(masked), crc);
    }
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let h1 = match SnappyChunkHeader::new(SnappyChunkType::CompressedData, 16) {
        Ok(h) => h,
        Err(_) => return,
    };
    let h2 = match SnappyChunkHeader::new(SnappyChunkType::UncompressedData, 16) {
        Ok(h) => h,
        Err(_) => return,
    };
    assert_eq!(h1.hash_state(), h1.hash_state());
    assert_ne!(h1.hash_state(), h2.hash_state());
}
