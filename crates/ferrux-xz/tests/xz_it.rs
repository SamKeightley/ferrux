use ferrux_types::Errno;
use ferrux_xz::{
    XZ_FOOTER_MAGIC, XZ_HEADER_FOOTER_LEN, XZ_HEADER_MAGIC, XzCheckType, XzStreamFooter,
    XzStreamHeader,
};

#[test]
fn header_and_footer_roundtrip_all_check_types() {
    for check in [
        XzCheckType::None,
        XzCheckType::Crc32,
        XzCheckType::Crc64,
        XzCheckType::Sha256,
    ] {
        let hdr = XzStreamHeader::new(check);
        let enc_hdr = hdr.encode();
        assert_eq!(enc_hdr.len(), XZ_HEADER_FOOTER_LEN);
        assert_eq!(&enc_hdr[0..6], &XZ_HEADER_MAGIC);
        assert_eq!(XzStreamHeader::decode(&enc_hdr), Ok(hdr));
        assert_eq!(hdr.check_type(), Ok(check));

        let ftr = XzStreamFooter::new(check, 64);
        assert!(ftr.is_ok());
        let ftr = match ftr {
            Ok(f) => f,
            Err(_) => return,
        };
        let enc_ftr = ftr.encode();
        assert_eq!(enc_ftr.len(), XZ_HEADER_FOOTER_LEN);
        assert_eq!(&enc_ftr[10..12], &XZ_FOOTER_MAGIC);
        assert_eq!(XzStreamFooter::decode(&enc_ftr), Ok(ftr));
        assert_eq!(ftr.backward_size(), 64);
        assert_eq!(ftr.check_type(), Ok(check));
    }
}

#[test]
fn rejects_tamper_magic_flags_and_unaligned_backward_size() {
    let hdr = XzStreamHeader::new(XzCheckType::Crc64);
    let enc_hdr = hdr.encode();

    assert_eq!(XzStreamHeader::decode(&enc_hdr[..11]), Err(Errno::Einval));

    let mut bad_magic = enc_hdr;
    bad_magic[0] = 0xFE;
    assert_eq!(XzStreamHeader::decode(&bad_magic), Err(Errno::Einval));

    let mut bad_crc = enc_hdr;
    bad_crc[8] ^= 0x01;
    assert_eq!(XzStreamHeader::decode(&bad_crc), Err(Errno::Einval));

    // Non-zero flags[0] or unknown check ID.
    let bad_flag0 = XzStreamHeader {
        flags: [0x01, 0x04],
        crc32: 0,
    };
    assert_eq!(
        XzStreamHeader::decode(&bad_flag0.encode()),
        Err(Errno::Einval)
    );

    let bad_check = XzStreamHeader {
        flags: [0x00, 0x07],
        crc32: 0,
    };
    assert_eq!(
        XzStreamHeader::decode(&bad_check.encode()),
        Err(Errno::Einval)
    );

    // Footer alignment and tamper checks.
    assert_eq!(XzStreamFooter::new(XzCheckType::Crc32, 0), Err(Errno::Einval));
    assert_eq!(XzStreamFooter::new(XzCheckType::Crc32, 6), Err(Errno::Einval));

    let ftr = match XzStreamFooter::new(XzCheckType::Sha256, 40) {
        Ok(f) => f,
        Err(_) => return,
    };
    let enc_ftr = ftr.encode();
    assert_eq!(XzStreamFooter::decode(&enc_ftr[..11]), Err(Errno::Einval));

    let mut bad_ftr_magic = enc_ftr;
    bad_ftr_magic[11] = b'X';
    assert_eq!(XzStreamFooter::decode(&bad_ftr_magic), Err(Errno::Einval));

    let mut bad_ftr_crc = enc_ftr;
    bad_ftr_crc[4] ^= 0x01;
    assert_eq!(XzStreamFooter::decode(&bad_ftr_crc), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let h1 = XzStreamHeader::new(XzCheckType::Crc32);
    let h2 = XzStreamHeader::new(XzCheckType::Crc64);
    assert_eq!(h1.hash_state(), h1.hash_state());
    assert_ne!(h1.hash_state(), h2.hash_state());

    let f1 = match XzStreamFooter::new(XzCheckType::Crc64, 16) {
        Ok(f) => f,
        Err(_) => return,
    };
    let f2 = match XzStreamFooter::new(XzCheckType::Crc64, 20) {
        Ok(f) => f,
        Err(_) => return,
    };
    assert_eq!(f1.hash_state(), f1.hash_state());
    assert_ne!(f1.hash_state(), f2.hash_state());
}
