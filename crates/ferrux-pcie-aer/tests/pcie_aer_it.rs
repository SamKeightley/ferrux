use ferrux_pcie_aer::{
    AER_COR_BAD_DLLP, AER_COR_BAD_TLP, AER_UNC_COMP_TIME, AER_UNC_DLP, AER_UNC_POISON_TLP,
    AerErrorKind, AerSeverity, AerState, ExtCapHeader, PCIE_EXT_CAP_ID_AER,
};
use ferrux_types::Errno;

#[test]
fn ext_cap_header_roundtrip_and_validation() {
    let hdr = ExtCapHeader::new_aer(2, 0x140).unwrap();
    let bytes = hdr.encode();
    assert_eq!(bytes.len(), 4);
    assert_eq!(ExtCapHeader::decode_aer(&bytes), Ok(hdr));
    assert_eq!(hdr.cap_id, PCIE_EXT_CAP_ID_AER);

    // Truncated buffer rejected.
    assert_eq!(ExtCapHeader::decode_aer(&bytes[..3]), Err(Errno::Einval));
    // Non-AER cap_id rejected.
    let bad_id = 0x0002u32.to_le_bytes();
    assert_eq!(ExtCapHeader::decode_aer(&bad_id), Err(Errno::Einval));
    // Unaligned next_offset rejected.
    assert_eq!(ExtCapHeader::new_aer(1, 0x102), Err(Errno::Einval));
    // Out-of-range version rejected.
    assert_eq!(ExtCapHeader::new_aer(16, 0x100), Err(Errno::Einval));
}

#[test]
fn mask_severity_classification_and_tlp_header_log_latch() {
    let mut aer = AerState::new(2, 0x200).unwrap();
    let tlp1 = [0x4000_0001, 0x0100_000f, 0xfeed_face, 0x0000_1234];
    let tlp2 = [0x4000_0002, 0x0200_000f, 0xdead_beef, 0x0000_5678];

    // Masked error is suppressed.
    aer.uncorr_mask |= AER_UNC_COMP_TIME;
    assert_eq!(
        aer.record_error(AerErrorKind::Uncorrectable {
            bit: AER_UNC_COMP_TIME,
            tlp_header: tlp1,
        }),
        Ok(None)
    );
    assert_eq!(aer.uncorr_status, 0);
    assert!(!aer.header_log_valid);

    // First unmasked uncorrectable error (non-fatal) latches header log & first_error_ptr.
    assert_eq!(
        aer.record_error(AerErrorKind::Uncorrectable {
            bit: AER_UNC_POISON_TLP,
            tlp_header: tlp1,
        }),
        Ok(Some(AerSeverity::UncorrectableNonFatal))
    );
    assert!(aer.header_log_valid);
    assert_eq!(aer.first_error_ptr, 12);
    assert_eq!(aer.header_log, tlp1);

    // Second uncorrectable error (fatal) sets status bit but preserves first header log.
    assert_eq!(
        aer.record_error(AerErrorKind::Uncorrectable {
            bit: AER_UNC_DLP,
            tlp_header: tlp2,
        }),
        Ok(Some(AerSeverity::UncorrectableFatal))
    );
    assert_eq!(aer.uncorr_status, AER_UNC_POISON_TLP | AER_UNC_DLP);
    assert_eq!(aer.first_error_ptr, 12);
    assert_eq!(aer.header_log, tlp1);

    // Invalid multi-bit error mask rejected with EINVAL.
    assert_eq!(
        aer.record_error(AerErrorKind::Correctable {
            bit: AER_COR_BAD_TLP | AER_COR_BAD_DLLP,
        }),
        Err(Errno::Einval)
    );
}

#[test]
fn w1c_status_clearing_resets_header_log_latch() {
    let mut aer = AerState::new(1, 0x000).unwrap();
    let tlp = [1, 2, 3, 4];

    assert_eq!(
        aer.record_error(AerErrorKind::Correctable {
            bit: AER_COR_BAD_TLP,
        }),
        Ok(Some(AerSeverity::Correctable))
    );
    aer.clear_corr_status(AER_COR_BAD_DLLP);
    assert_eq!(aer.corr_status, AER_COR_BAD_TLP);
    aer.clear_corr_status(AER_COR_BAD_TLP);
    assert_eq!(aer.corr_status, 0);

    aer.record_error(AerErrorKind::Uncorrectable {
        bit: AER_UNC_POISON_TLP,
        tlp_header: tlp,
    })
    .unwrap();
    aer.record_error(AerErrorKind::Uncorrectable {
        bit: AER_UNC_DLP,
        tlp_header: [5, 6, 7, 8],
    })
    .unwrap();

    // Clearing a non-first bit keeps the latched header log.
    aer.clear_uncorr_status(AER_UNC_DLP);
    assert!(aer.header_log_valid);
    assert_eq!(aer.uncorr_status, AER_UNC_POISON_TLP);

    // Clearing the first-error bit releases the header log latch.
    aer.clear_uncorr_status(AER_UNC_POISON_TLP);
    assert!(!aer.header_log_valid);
    assert_eq!(aer.uncorr_status, 0);
    assert_eq!(aer.header_log, [0; 4]);
}

#[test]
fn deterministic_hash_state_reflects_aer_mutations() {
    let mut a = AerState::new(2, 0x100).unwrap();
    let mut b = AerState::new(2, 0x100).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());

    a.record_error(AerErrorKind::Correctable {
        bit: AER_COR_BAD_TLP,
    })
    .unwrap();
    assert_ne!(a.hash_state(), b.hash_state());

    b.record_error(AerErrorKind::Correctable {
        bit: AER_COR_BAD_TLP,
    })
    .unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
}
