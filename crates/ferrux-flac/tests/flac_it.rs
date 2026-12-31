use ferrux_flac::{
    FLAC_META_HEADER_LEN, FLAC_STREAMINFO_LEN, FlacMetadataBlockHeader, FlacMetadataBlockType,
    FlacStreamInfo, check_stream_marker,
};
use ferrux_types::Errno;

fn sample_stream_info() -> FlacStreamInfo {
    FlacStreamInfo {
        min_block_size: 4096,
        max_block_size: 4096,
        min_frame_size: 14,
        max_frame_size: 12_345,
        sample_rate: 48_000,
        channels: 2,
        bits_per_sample: 24,
        total_samples: 0x01_2345_6789,
        md5_signature: [0xAB; 16],
    }
}

#[test]
fn marker_and_metadata_header_roundtrip() {
    assert_eq!(check_stream_marker(b"fLaC"), Ok(()));
    assert_eq!(check_stream_marker(b"fLa"), Err(Errno::Einval));
    assert_eq!(check_stream_marker(b"FLAC"), Err(Errno::Einval));

    let hdr = FlacMetadataBlockHeader {
        is_last: true,
        block_type: FlacMetadataBlockType::StreamInfo,
        length: FLAC_STREAMINFO_LEN as u32,
    };
    let encoded = hdr.encode();
    assert_eq!(encoded.len(), FLAC_META_HEADER_LEN);
    assert_eq!(encoded, [0x80, 0x00, 0x00, 34]);
    assert_eq!(FlacMetadataBlockHeader::decode(&encoded), Ok(hdr));

    // Type 127 (forbidden) is rejected.
    assert_eq!(
        FlacMetadataBlockHeader::decode(&[0xFF, 0x00, 0x00, 0x00]),
        Err(Errno::Einval)
    );
    assert_eq!(
        FlacMetadataBlockHeader::decode(&[0x07, 0x00, 0x00, 0x00]),
        Err(Errno::Einval)
    );
}

#[test]
fn streaminfo_roundtrip_and_validation() {
    let info = sample_stream_info();
    let encoded = info.encode();
    assert_eq!(encoded.len(), FLAC_STREAMINFO_LEN);
    assert_eq!(FlacStreamInfo::decode(&encoded), Ok(info));

    // Truncation.
    assert_eq!(FlacStreamInfo::decode(&encoded[..33]), Err(Errno::Einval));

    // Invalid min_block_size / max_block_size.
    let mut bad = info;
    bad.min_block_size = 15;
    assert_eq!(FlacStreamInfo::decode(&bad.encode()), Err(Errno::Einval));

    bad = info;
    bad.max_block_size = info.min_block_size - 1;
    assert_eq!(FlacStreamInfo::decode(&bad.encode()), Err(Errno::Einval));

    // Invalid sample_rate, channels, bits_per_sample.
    bad = info;
    bad.sample_rate = 0;
    assert_eq!(FlacStreamInfo::decode(&bad.encode()), Err(Errno::Einval));

    bad = info;
    bad.channels = 9;
    assert_eq!(bad.validate(), Err(Errno::Einval));

    bad = info;
    bad.bits_per_sample = 3;
    assert_eq!(bad.validate(), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let h1 = FlacMetadataBlockHeader {
        is_last: false,
        block_type: FlacMetadataBlockType::StreamInfo,
        length: 34,
    };
    let mut h2 = h1;
    h2.is_last = true;
    assert_eq!(h1.hash_state(), h1.hash_state());
    assert_ne!(h1.hash_state(), h2.hash_state());

    let s1 = sample_stream_info();
    let mut s2 = s1;
    s2.sample_rate = 96_000;
    assert_eq!(s1.hash_state(), s1.hash_state());
    assert_ne!(s1.hash_state(), s2.hash_state());
}
