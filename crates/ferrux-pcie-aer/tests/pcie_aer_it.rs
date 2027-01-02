use ferrux_pcie_aer::{
    AER_COR_BAD_DLLP, AER_COR_BAD_TLP, AER_COR_HDR_LOG_OVR, AER_COR_RCVR, AER_UNC_ACSV,
    AER_UNC_COMP_TIME, AER_UNC_DLP, AER_UNC_MALF_TLP, AER_UNC_POISON_TLP, AerCorrectableKind,
    AerErrorKind, AerSeverity, AerState, AerUncorrectableKind, DecodedCorrectable,
    DecodedUncorrectable, ExtCapHeader, PCIE_AER_CAP_LEN, PCIE_EXT_CAP_ID_AER,
    decode_correctable_errors, decode_uncorrectable_errors,
};
use ferrux_types::Errno;

#[test]
fn ext_cap_header_roundtrip_and_validation() -> Result<(), Errno> {
    let hdr = ExtCapHeader::new_aer(2, 0x140)?;
    let bytes = hdr.encode();
    assert_eq!(bytes.len(), 4);
    assert_eq!(ExtCapHeader::decode_aer(&bytes), Ok(hdr));
    assert_eq!(hdr.cap_id, PCIE_EXT_CAP_ID_AER);

    // Truncated buffer rejected.
    assert_eq!(
        bytes.get(..3).map(ExtCapHeader::decode_aer),
        Some(Err(Errno::Einval))
    );
    // Non-AER cap_id rejected.
    let bad_id = 0x0002u32.to_le_bytes();
    assert_eq!(ExtCapHeader::decode_aer(&bad_id), Err(Errno::Einval));
    // Unaligned next_offset rejected.
    assert_eq!(ExtCapHeader::new_aer(1, 0x102), Err(Errno::Einval));
    // Out-of-range version rejected.
    assert_eq!(ExtCapHeader::new_aer(16, 0x100), Err(Errno::Einval));
    Ok(())
}

#[test]
fn aer_register_block_encode_decode_roundtrip_and_bounds() -> Result<(), Errno> {
    let mut aer = AerState::new(2, 0x200)?;
    let tlp = [0x4000_0001, 0x0100_000f, 0xfeed_face, 0x0000_1234];
    assert_eq!(
        aer.record_error(AerErrorKind::Correctable {
            bit: AER_COR_BAD_TLP,
        }),
        Ok(Some(AerSeverity::Correctable))
    );
    assert_eq!(
        aer.record_error(AerErrorKind::Uncorrectable {
            bit: AER_UNC_POISON_TLP,
            tlp_header: tlp,
        }),
        Ok(Some(AerSeverity::UncorrectableNonFatal))
    );

    let mut buf = [0u8; PCIE_AER_CAP_LEN];
    assert_eq!(aer.encode(&mut buf), Ok(()));
    assert_eq!(AerState::decode(&buf), Ok(aer));

    // Truncated buffers rejected for both decode and encode.
    assert_eq!(
        buf.get(..PCIE_AER_CAP_LEN.saturating_sub(1))
            .map(AerState::decode),
        Some(Err(Errno::Einval))
    );
    let mut short = [0u8; PCIE_AER_CAP_LEN - 1];
    assert_eq!(aer.encode(&mut short), Err(Errno::Einval));

    // Non-AER cap_id rejected.
    if let Some(b) = buf.get_mut(0) {
        *b = 0x02;
    }
    assert_eq!(AerState::decode(&buf), Err(Errno::Einval));
    Ok(())
}

#[test]
fn bounded_correctable_and_uncorrectable_error_iterators() {
    let unc_status = AER_UNC_DLP | AER_UNC_POISON_TLP | AER_UNC_ACSV | (1 << 31);
    let unc_mask = AER_UNC_ACSV;
    let unc_severity = AER_UNC_DLP | AER_UNC_MALF_TLP;

    let decoded_unc: Vec<DecodedUncorrectable> =
        decode_uncorrectable_errors(unc_status, unc_mask, unc_severity).collect();
    assert_eq!(
        decoded_unc,
        vec![
            DecodedUncorrectable {
                bit: AER_UNC_DLP,
                kind: AerUncorrectableKind::DataLinkProtocol,
                severity: AerSeverity::UncorrectableFatal,
            },
            DecodedUncorrectable {
                bit: AER_UNC_POISON_TLP,
                kind: AerUncorrectableKind::PoisonedTlp,
                severity: AerSeverity::UncorrectableNonFatal,
            },
            DecodedUncorrectable {
                bit: 1 << 31,
                kind: AerUncorrectableKind::Unknown(31),
                severity: AerSeverity::UncorrectableNonFatal,
            },
        ]
    );

    let cor_status = AER_COR_RCVR | AER_COR_BAD_DLLP | AER_COR_HDR_LOG_OVR | (1 << 30);
    let cor_mask = AER_COR_BAD_DLLP;
    let decoded_cor: Vec<DecodedCorrectable> =
        decode_correctable_errors(cor_status, cor_mask).collect();
    assert_eq!(
        decoded_cor,
        vec![
            DecodedCorrectable {
                bit: AER_COR_RCVR,
                kind: AerCorrectableKind::ReceiverError,
            },
            DecodedCorrectable {
                bit: AER_COR_HDR_LOG_OVR,
                kind: AerCorrectableKind::HeaderLogOverflow,
            },
            DecodedCorrectable {
                bit: 1 << 30,
                kind: AerCorrectableKind::Unknown(30),
            },
        ]
    );

    assert_eq!(AerUncorrectableKind::from_bit(0), None);
    assert_eq!(
        AerUncorrectableKind::from_bit(AER_UNC_DLP | AER_UNC_POISON_TLP),
        None
    );
    assert_eq!(AerCorrectableKind::from_bit(0), None);
}

#[test]
fn mask_severity_classification_and_tlp_header_log_latch() -> Result<(), Errno> {
    let mut aer = AerState::new(2, 0x200)?;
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
    assert!(!aer.has_fatal());
    assert!(!aer.has_nonfatal());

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
    assert!(!aer.has_fatal());
    assert!(aer.has_nonfatal());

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
    assert!(aer.has_fatal());
    assert!(aer.has_nonfatal());
    assert_eq!(aer.decode_uncorrectable().count(), 2);

    // Invalid multi-bit error mask rejected with EINVAL.
    assert_eq!(
        aer.record_error(AerErrorKind::Correctable {
            bit: AER_COR_BAD_TLP | AER_COR_BAD_DLLP,
        }),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn w1c_status_clearing_resets_header_log_latch() -> Result<(), Errno> {
    let mut aer = AerState::new(1, 0x000)?;
    let tlp = [1, 2, 3, 4];

    assert_eq!(
        aer.record_error(AerErrorKind::Correctable {
            bit: AER_COR_BAD_TLP,
        }),
        Ok(Some(AerSeverity::Correctable))
    );
    aer.clear_corr_status(AER_COR_BAD_DLLP);
    assert_eq!(aer.corr_status, AER_COR_BAD_TLP);
    assert_eq!(aer.active_correctable(), AER_COR_BAD_TLP);
    assert_eq!(aer.decode_correctable().count(), 1);
    aer.clear_corr_status(AER_COR_BAD_TLP);
    assert_eq!(aer.corr_status, 0);

    assert_eq!(
        aer.record_error(AerErrorKind::Uncorrectable {
            bit: AER_UNC_POISON_TLP,
            tlp_header: tlp,
        }),
        Ok(Some(AerSeverity::UncorrectableNonFatal))
    );
    assert_eq!(
        aer.record_error(AerErrorKind::Uncorrectable {
            bit: AER_UNC_DLP,
            tlp_header: [5, 6, 7, 8],
        }),
        Ok(Some(AerSeverity::UncorrectableFatal))
    );

    // Clearing a non-first bit keeps the latched header log.
    aer.clear_uncorr_status(AER_UNC_DLP);
    assert!(aer.header_log_valid);
    assert_eq!(aer.uncorr_status, AER_UNC_POISON_TLP);

    // Clearing the first-error bit releases the header log latch.
    aer.clear_uncorr_status(AER_UNC_POISON_TLP);
    assert!(!aer.header_log_valid);
    assert_eq!(aer.uncorr_status, 0);
    assert_eq!(aer.header_log, [0; 4]);
    Ok(())
}

#[test]
fn deterministic_hash_state_reflects_aer_mutations() -> Result<(), Errno> {
    let mut a = AerState::new(2, 0x100)?;
    let mut b = AerState::new(2, 0x100)?;
    assert_eq!(a.hash_state(), b.hash_state());

    assert_eq!(
        a.record_error(AerErrorKind::Correctable {
            bit: AER_COR_BAD_TLP,
        }),
        Ok(Some(AerSeverity::Correctable))
    );
    assert_ne!(a.hash_state(), b.hash_state());

    assert_eq!(
        b.record_error(AerErrorKind::Correctable {
            bit: AER_COR_BAD_TLP,
        }),
        Ok(Some(AerSeverity::Correctable))
    );
    assert_eq!(a.hash_state(), b.hash_state());
    Ok(())
}
