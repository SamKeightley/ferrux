use ferrux_types::Errno;
use ferrux_udf::{
    ExtentAd, TAG_ANCHOR_VDP, TAG_IMPLEMENTATION_USE_VD, TAG_LOGICAL_VOLUME_DESCRIPTOR,
    TAG_PARTITION_DESCRIPTOR, TAG_PRIMARY_VOLUME_DESCRIPTOR, TAG_TERMINATING_DESCRIPTOR,
    TAG_VOLUME_DESCRIPTOR_POINTER, UDF_AVDP_SIZE, UDF_TAG_SIZE, UdfAnchorVdp, UdfTag, UdfTagId,
    udf_crc16, udf_tag_checksum,
};

#[test]
fn tag_constants_match_ecma167() {
    assert_eq!(UdfTagId::PrimaryVolumeDescriptor as u16, TAG_PRIMARY_VOLUME_DESCRIPTOR);
    assert_eq!(TAG_PRIMARY_VOLUME_DESCRIPTOR, 1);
    assert_eq!(UdfTagId::AnchorVdp as u16, TAG_ANCHOR_VDP);
    assert_eq!(TAG_ANCHOR_VDP, 2);
    assert_eq!(UdfTagId::VolumeDescriptorPointer as u16, TAG_VOLUME_DESCRIPTOR_POINTER);
    assert_eq!(TAG_VOLUME_DESCRIPTOR_POINTER, 3);
    assert_eq!(UdfTagId::ImplementationUseVd as u16, TAG_IMPLEMENTATION_USE_VD);
    assert_eq!(TAG_IMPLEMENTATION_USE_VD, 4);
    assert_eq!(UdfTagId::PartitionDescriptor as u16, TAG_PARTITION_DESCRIPTOR);
    assert_eq!(TAG_PARTITION_DESCRIPTOR, 5);
    assert_eq!(UdfTagId::LogicalVolumeDescriptor as u16, TAG_LOGICAL_VOLUME_DESCRIPTOR);
    assert_eq!(TAG_LOGICAL_VOLUME_DESCRIPTOR, 6);
    assert_eq!(UdfTagId::TerminatingDescriptor as u16, TAG_TERMINATING_DESCRIPTOR);
    assert_eq!(TAG_TERMINATING_DESCRIPTOR, 8);
}

#[test]
fn tag_checksum_and_roundtrip() {
    let tag = UdfTag {
        tag_id: TAG_PRIMARY_VOLUME_DESCRIPTOR,
        desc_version: 2,
        tag_checksum: 0,
        tag_serial: 1,
        desc_crc: 0x1234,
        desc_crc_len: 496,
        tag_location: 32,
    };

    let encoded = tag.encode();
    assert_eq!(encoded.len(), UDF_TAG_SIZE);
    let expected_sum = udf_tag_checksum(&encoded);
    assert_eq!(encoded.get(4).copied(), Some(expected_sum));

    let decoded = UdfTag::decode(&encoded);
    assert!(decoded.is_ok());
    if let Ok(parsed) = decoded {
        assert_eq!(parsed.tag_id, TAG_PRIMARY_VOLUME_DESCRIPTOR);
        assert_eq!(parsed.desc_version, 2);
        assert_eq!(parsed.tag_checksum, expected_sum);
        assert_eq!(parsed.tag_serial, 1);
        assert_eq!(parsed.desc_crc, 0x1234);
        assert_eq!(parsed.desc_crc_len, 496);
        assert_eq!(parsed.tag_location, 32);
    }

    // Corrupt checksum byte
    let mut bad = encoded;
    if let Some(slot) = bad.get_mut(4) {
        *slot = slot.wrapping_add(1);
    }
    assert_eq!(UdfTag::decode(&bad), Err(Errno::Einval));

    // Short buffer
    if let Some(short) = encoded.get(0..15) {
        assert_eq!(UdfTag::decode(short), Err(Errno::Einval));
    }
}

#[test]
fn crc16_matches_itu_t_standard_vector() {
    assert_eq!(udf_crc16(b"123456789"), 0x31C3);
    assert_eq!(udf_crc16(b""), 0x0000);
}

#[test]
fn avdp_roundtrip_and_validation() {
    let avdp = UdfAnchorVdp {
        tag: UdfTag {
            tag_id: TAG_ANCHOR_VDP,
            desc_version: 2,
            tag_checksum: 0,
            tag_serial: 1,
            desc_crc: 0,
            desc_crc_len: 0,
            tag_location: 256,
        },
        main_vds: ExtentAd {
            length: 32768,
            location: 32,
        },
        reserve_vds: ExtentAd {
            length: 32768,
            location: 64,
        },
    };

    let encoded_res = avdp.encode();
    assert!(encoded_res.is_ok());
    let Ok(encoded) = encoded_res else {
        return;
    };
    assert_eq!(encoded.len(), UDF_AVDP_SIZE);

    let decoded_res = UdfAnchorVdp::decode(&encoded);
    assert!(decoded_res.is_ok());
    let Ok(decoded) = decoded_res else {
        return;
    };
    assert_eq!(decoded.tag.tag_id, TAG_ANCHOR_VDP);
    assert_eq!(decoded.tag.tag_location, 256);
    assert_eq!(decoded.tag.desc_crc_len, 16);
    assert_eq!(decoded.main_vds, avdp.main_vds);
    assert_eq!(decoded.reserve_vds, avdp.reserve_vds);

    // Wrong tag_id on encode
    let mut wrong_tag = avdp;
    wrong_tag.tag.tag_id = TAG_PRIMARY_VOLUME_DESCRIPTOR;
    assert_eq!(wrong_tag.encode(), Err(Errno::Einval));

    // Corrupt payload byte (invalidates CRC)
    let mut bad_crc = encoded;
    if let Some(slot) = bad_crc.get_mut(20) {
        *slot ^= 0xFF;
    }
    assert_eq!(UdfAnchorVdp::decode(&bad_crc), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let base = UdfAnchorVdp {
        tag: UdfTag {
            tag_id: TAG_ANCHOR_VDP,
            desc_version: 2,
            tag_checksum: 0,
            tag_serial: 1,
            desc_crc: 0,
            desc_crc_len: 16,
            tag_location: 256,
        },
        main_vds: ExtentAd {
            length: 32768,
            location: 32,
        },
        reserve_vds: ExtentAd {
            length: 32768,
            location: 64,
        },
    };

    let h1 = base.hash_state();
    let h2 = base.hash_state();
    assert_eq!(h1, h2);

    let mut changed = base;
    changed.reserve_vds.location = 65;
    assert_ne!(h1, changed.hash_state());
}
