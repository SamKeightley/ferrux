use ferrux_tpm::{
    PcrBank, TPM_CC_PCR_EXTEND, TPM_DIGEST_SIZE, TPM_HEADER_SIZE, TPM_MAX_CMD_SIZE,
    TPM_MAX_LOCALITY, TPM_PCR_COUNT, TPM_RC_SUCCESS, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS,
    TpmCmdHeader, TpmRspHeader,
};
use ferrux_types::Errno;

#[test]
fn cmd_and_rsp_header_roundtrip_and_rejection() -> Result<(), Errno> {
    let cmd = TpmCmdHeader::new(TPM_ST_NO_SESSIONS, 42, TPM_CC_PCR_EXTEND)?;
    let mut frame = [0u8; 42];
    assert_eq!(cmd.encode(&mut frame)?, TPM_HEADER_SIZE);
    let decoded_cmd = TpmCmdHeader::decode(&frame)?;
    assert_eq!(decoded_cmd, cmd);

    let rsp = TpmRspHeader::new(TPM_ST_SESSIONS, 10, TPM_RC_SUCCESS)?;
    let mut rbuf = [0u8; TPM_HEADER_SIZE];
    assert_eq!(rsp.encode(&mut rbuf)?, TPM_HEADER_SIZE);
    let decoded_rsp = TpmRspHeader::decode(&rbuf)?;
    assert_eq!(decoded_rsp, rsp);

    // Truncated buffer (< 10 bytes) rejected.
    assert_eq!(TpmCmdHeader::decode(&[0u8; 9]), Err(Errno::Einval));
    assert_eq!(TpmRspHeader::decode(&[0u8; 5]), Err(Errno::Einval));

    // Buffer shorter than declared command_size rejected.
    assert_eq!(
        TpmCmdHeader::decode(frame.get(..20).unwrap_or(&[])),
        Err(Errno::Einval)
    );

    // Invalid tag rejected.
    assert_eq!(
        TpmCmdHeader::new(0x1234, 10, TPM_CC_PCR_EXTEND),
        Err(Errno::Einval)
    );
    assert_eq!(
        TpmRspHeader::new(0x0000, 10, TPM_RC_SUCCESS),
        Err(Errno::Einval)
    );

    // Out-of-bounds sizes rejected.
    assert_eq!(
        TpmCmdHeader::new(TPM_ST_NO_SESSIONS, 9, TPM_CC_PCR_EXTEND),
        Err(Errno::Einval)
    );
    let too_big = u32::try_from(TPM_MAX_CMD_SIZE.saturating_add(1)).unwrap_or(u32::MAX);
    assert_eq!(
        TpmRspHeader::new(TPM_ST_NO_SESSIONS, too_big, 0),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn pcr_extend_is_deterministic_and_order_sensitive() -> Result<(), Errno> {
    let d1 = [0x11u8; TPM_DIGEST_SIZE];
    let d2 = [0x22u8; TPM_DIGEST_SIZE];

    let mut bank_a = PcrBank::new();
    let mut bank_b = PcrBank::new();
    let mut bank_rev = PcrBank::new();

    assert_eq!(bank_a.read(0)?, [0u8; TPM_DIGEST_SIZE]);
    assert_eq!(bank_a.extend_count(0)?, 0);

    let a1 = bank_a.extend(0, &d1, 0)?;
    let a2 = bank_a.extend(0, &d2, 0)?;

    let b1 = bank_b.extend(0, &d1, 0)?;
    let b2 = bank_b.extend(0, &d2, 0)?;

    assert_eq!(a1, b1);
    assert_eq!(a2, b2);
    assert_eq!(bank_a.read(0)?, a2);
    assert_eq!(bank_a.extend_count(0)?, 2);
    assert_ne!(a1, a2);
    assert_eq!(bank_a.hash_state(), bank_b.hash_state());

    // Extending in reverse order produces a different digest and hash_state.
    let _ = bank_rev.extend(0, &d2, 0)?;
    let rev2 = bank_rev.extend(0, &d1, 0)?;
    assert_ne!(a2, rev2);
    assert_ne!(bank_a.hash_state(), bank_rev.hash_state());
    Ok(())
}

#[test]
fn locality_access_and_bounds_enforcement() -> Result<(), Errno> {
    let mut bank = PcrBank::new();
    let d = [0xABu8; TPM_DIGEST_SIZE];

    // Out-of-range PCR index or locality -> EINVAL.
    assert_eq!(bank.read(TPM_PCR_COUNT), Err(Errno::Einval));
    assert_eq!(bank.extend(TPM_PCR_COUNT, &d, 0), Err(Errno::Einval));
    assert_eq!(
        bank.extend(0, &d, TPM_MAX_LOCALITY.saturating_add(1)),
        Err(Errno::Einval)
    );
    assert_eq!(
        bank.reset_locality(16, TPM_MAX_LOCALITY.saturating_add(1)),
        Err(Errno::Einval)
    );

    // DRTM PCRs 17..=20 require locality >= 1; 21..=22 require locality >= 2.
    assert_eq!(bank.extend(17, &d, 0), Err(Errno::Eperm));
    assert!(bank.extend(17, &d, 1).is_ok());
    assert_eq!(bank.extend(21, &d, 1), Err(Errno::Eperm));
    assert!(bank.extend(21, &d, 2).is_ok());

    // Static PCR 0 cannot be reset at any locality.
    let _ = bank.extend(0, &d, 0)?;
    for loc in 0..=TPM_MAX_LOCALITY {
        assert_eq!(bank.reset_locality(0, loc), Err(Errno::Eperm));
    }

    // DRTM PCR 17 resets only at locality 4.
    assert_eq!(bank.reset_locality(17, 3), Err(Errno::Eperm));
    bank.reset_locality(17, 4)?;
    assert_eq!(bank.read(17)?, [0u8; TPM_DIGEST_SIZE]);
    assert_eq!(bank.extend_count(17)?, 0);

    // Debug PCR 16 resets at locality 0.
    let _ = bank.extend(16, &d, 0)?;
    bank.reset_locality(16, 0)?;
    assert_eq!(bank.read(16)?, [0u8; TPM_DIGEST_SIZE]);
    Ok(())
}

#[test]
fn hash_state_changes_across_transitions() -> Result<(), Errno> {
    let mut bank = PcrBank::new();
    let h0 = bank.hash_state();
    let _ = bank.extend(23, &[0x55u8; TPM_DIGEST_SIZE], 0)?;
    let h1 = bank.hash_state();
    assert_ne!(h0, h1);
    bank.reset_locality(23, 0)?;
    let h2 = bank.hash_state();
    assert_eq!(h0, h2);
    Ok(())
}
