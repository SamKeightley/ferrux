use ferrux_types::{DeterministicHasher, Errno};
use ferrux_virtio_net::{
    VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_GSO_UDP, VIRTIO_NET_HDR_V1_LEN, VirtioNetHdr,
};

#[test]
fn le_codec_roundtrip_and_truncation_rejection() {
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
        hdr_len: 54,
        gso_size: 1460,
        csum_start: 34,
        csum_offset: 16,
        num_buffers: 2,
    };

    let encoded = hdr.encode_le();
    assert_eq!(encoded.len(), VIRTIO_NET_HDR_V1_LEN);
    assert_eq!(VirtioNetHdr::decode_le(&encoded), Ok(hdr));
    assert!(hdr.needs_csum());
    assert!(hdr.data_valid());
    assert!(hdr.has_ecn());
    assert_eq!(hdr.gso_base_type(), VIRTIO_NET_HDR_GSO_TCPV4);

    // Truncated buffers rejected
    for len in 0..VIRTIO_NET_HDR_V1_LEN {
        assert_eq!(
            VirtioNetHdr::decode_le(encoded.get(..len).unwrap_or(&[])),
            Err(Errno::Einval)
        );
    }
}

#[test]
fn needs_csum_bounds_validation() {
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: 34,
        csum_offset: 16,
        ..VirtioNetHdr::default()
    };

    // Exact boundary: 34 + 16 + 2 = 52
    assert_eq!(hdr.validate(52), Ok(()));
    assert_eq!(hdr.validate(60), Ok(()));
    // One byte short -> EINVAL
    assert_eq!(hdr.validate(51), Err(Errno::Einval));

    // Arithmetic overflow guard (u16::MAX + u16::MAX + 2)
    let overflow_hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: u16::MAX,
        csum_offset: u16::MAX,
        ..VirtioNetHdr::default()
    };
    assert_eq!(overflow_hdr.validate(usize::MAX), Ok(()));
    assert_eq!(overflow_hdr.validate(100), Err(Errno::Einval));
}

#[test]
fn gso_and_flag_validation_rules() {
    // Unknown flag bit rejected
    let bad_flags = VirtioNetHdr {
        flags: 0x10,
        ..VirtioNetHdr::default()
    };
    assert_eq!(bad_flags.validate(128), Err(Errno::Einval));

    // GSO_ECN without a GSO type rejected
    let bad_ecn = VirtioNetHdr {
        gso_type: VIRTIO_NET_HDR_GSO_NONE | VIRTIO_NET_HDR_GSO_ECN,
        ..VirtioNetHdr::default()
    };
    assert_eq!(bad_ecn.validate(128), Err(Errno::Einval));

    // Unknown GSO type rejected
    let bad_gso = VirtioNetHdr {
        gso_type: 2,
        gso_size: 1400,
        hdr_len: 54,
        ..VirtioNetHdr::default()
    };
    assert_eq!(bad_gso.validate(128), Err(Errno::Einval));

    // Active GSO requires non-zero gso_size and hdr_len <= frame_len
    for gso in [
        VIRTIO_NET_HDR_GSO_TCPV4,
        VIRTIO_NET_HDR_GSO_UDP,
        VIRTIO_NET_HDR_GSO_TCPV6,
    ] {
        let zero_size = VirtioNetHdr {
            gso_type: gso,
            gso_size: 0,
            hdr_len: 54,
            ..VirtioNetHdr::default()
        };
        assert_eq!(zero_size.validate(128), Err(Errno::Einval));

        let valid = VirtioNetHdr {
            gso_type: gso | VIRTIO_NET_HDR_GSO_ECN,
            gso_size: 1400,
            hdr_len: 54,
            ..VirtioNetHdr::default()
        };
        assert_eq!(valid.validate(54), Ok(()));
        assert_eq!(valid.validate(53), Err(Errno::Einval));
    }

    // parse_and_validate splits 12-byte header and payload cleanly
    let mut pkt = [0u8; 66];
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 54,
        gso_size: 1460,
        csum_start: 34,
        csum_offset: 16,
        num_buffers: 1,
    };
    if let Some(dst) = pkt.get_mut(..VIRTIO_NET_HDR_V1_LEN) {
        dst.copy_from_slice(&hdr.encode_le());
    }
    let parsed = VirtioNetHdr::parse_and_validate(&pkt);
    assert_eq!(parsed.map(|(h, f)| (h, f.len())), Ok((hdr, 54)));
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_changes() {
    let h_a = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 54,
        gso_size: 1460,
        csum_start: 34,
        csum_offset: 16,
        num_buffers: 1,
    };
    let h_b = h_a;
    let h_c = VirtioNetHdr {
        num_buffers: 2,
        ..h_a
    };

    let mut d1 = DeterministicHasher::new();
    h_a.hash_state(&mut d1);
    let mut d2 = DeterministicHasher::new();
    h_b.hash_state(&mut d2);
    let mut d3 = DeterministicHasher::new();
    h_c.hash_state(&mut d3);

    assert_eq!(d1.finish(), d2.finish());
    assert_ne!(d1.finish(), d3.finish());
}
