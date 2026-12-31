use ferrux_peci::{
    PECI_CC_INVALID_REQ, PECI_CC_OUT_OF_RESOURCES, PECI_CC_PARITY_ERROR, PECI_CC_SUCCESS,
    PECI_CC_TIMEOUT, PECI_CMD_GET_DIB, PECI_CMD_GET_TEMP, PECI_CMD_PING, PECI_CMD_RD_IA_MSR,
    PECI_CMD_RD_PKG_CFG, PECI_CMD_WR_PKG_CFG, PeciCmd, PeciCompletionCode, append_fcs, crc8_peci,
    validate_addr, verify_fcs,
};
use ferrux_types::Errno;

#[test]
fn crc8_known_vector_and_tamper_detection() -> Result<(), Errno> {
    // Standard CRC-8/SMBUS (poly 0x07, init 0x00) check vector: "123456789" -> 0xF4.
    let vec = b"123456789";
    assert_eq!(crc8_peci(vec), 0xF4);

    let mut framed = [0u8; 10];
    let n = append_fcs(vec, &mut framed)?;
    assert_eq!(n, 10);
    assert_eq!(verify_fcs(&framed)?, vec);

    // Tamper with a single payload bit -> rejected with EINVAL.
    framed[3] ^= 0x01;
    assert_eq!(verify_fcs(&framed), Err(Errno::Einval));
    assert_eq!(verify_fcs(&[]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn address_opcode_and_completion_code_validation() -> Result<(), Errno> {
    for addr in 0x30..=0x37 {
        assert_eq!(validate_addr(addr), Ok(addr));
    }
    assert_eq!(validate_addr(0x2F), Err(Errno::Einval));
    assert_eq!(validate_addr(0x38), Err(Errno::Einval));

    let codes = [
        (PECI_CC_SUCCESS, PeciCompletionCode::Success, true),
        (PECI_CC_TIMEOUT, PeciCompletionCode::Timeout, false),
        (
            PECI_CC_OUT_OF_RESOURCES,
            PeciCompletionCode::OutOfResources,
            false,
        ),
        (PECI_CC_INVALID_REQ, PeciCompletionCode::InvalidReq, false),
        (PECI_CC_PARITY_ERROR, PeciCompletionCode::ParityError, false),
    ];
    for (raw, expected, is_ok) in codes {
        let cc = PeciCompletionCode::from_raw(raw)?;
        assert_eq!(cc, expected);
        assert_eq!(cc.to_raw(), raw);
        assert_eq!(cc.is_success(), is_ok);
    }
    assert_eq!(PeciCompletionCode::from_raw(0x99), Err(Errno::Einval));
    Ok(())
}

#[test]
fn peci_cmd_roundtrips_and_rejection() -> Result<(), Errno> {
    let mut buf = [0u8; 64];

    let ping = PeciCmd::new(0x30, PECI_CMD_PING, &[], 0)?;
    let n = ping.encode(&mut buf)?;
    assert_eq!(n, 5);
    assert_eq!(PeciCmd::decode(buf.get(..n).ok_or(Errno::Einval)?)?, ping);

    let temp = PeciCmd::new(0x31, PECI_CMD_GET_TEMP, &[], 2)?;
    let n = temp.encode(&mut buf)?;
    assert_eq!(PeciCmd::decode(buf.get(..n).ok_or(Errno::Einval)?)?, temp);

    let dib = PeciCmd::new(0x37, PECI_CMD_GET_DIB, &[], 8)?;
    let n = dib.encode(&mut buf)?;
    assert_eq!(PeciCmd::decode(buf.get(..n).ok_or(Errno::Einval)?)?, dib);

    let rd_pkg = PeciCmd::new(0x32, PECI_CMD_RD_PKG_CFG, &[0x00, 0x05, 0x01, 0x00], 5)?;
    let n = rd_pkg.encode(&mut buf)?;
    let decoded = PeciCmd::decode(buf.get(..n).ok_or(Errno::Einval)?)?;
    assert_eq!(decoded, rd_pkg);
    assert_eq!(decoded.payload(), &[0x00, 0x05, 0x01, 0x00]);

    let wr_pkg = PeciCmd::new(0x33, PECI_CMD_WR_PKG_CFG, &[0x00, 0x02, 0xAA, 0xBB], 1)?;
    let n = wr_pkg.encode(&mut buf)?;
    assert_eq!(PeciCmd::decode(buf.get(..n).ok_or(Errno::Einval)?)?, wr_pkg);

    let rd_msr = PeciCmd::new(0x34, PECI_CMD_RD_IA_MSR, &[0x00, 0x1A, 0x00], 9)?;
    let n = rd_msr.encode(&mut buf)?;
    assert_eq!(PeciCmd::decode(buf.get(..n).ok_or(Errno::Einval)?)?, rd_msr);

    // Tampered FCS rejected.
    if let Some(slot) = buf.get_mut(n.saturating_sub(1)) { *slot ^= 0xFF; }
    assert_eq!(PeciCmd::decode(buf.get(..n).ok_or(Errno::Einval)?), Err(Errno::Einval));

    // Invalid address, opcode, lengths rejected.
    assert_eq!(PeciCmd::new(0x2F, PECI_CMD_PING, &[], 0), Err(Errno::Einval));
    assert_eq!(PeciCmd::new(0x30, 0xEE, &[], 0), Err(Errno::Einval));
    assert_eq!(
        PeciCmd::new(0x30, PECI_CMD_GET_TEMP, &[], 4),
        Err(Errno::Einval)
    );
    assert_eq!(
        PeciCmd::new(0x30, PECI_CMD_WR_PKG_CFG, &[0u8; 33], 1),
        Err(Errno::Einval)
    );
    assert_eq!(
        PeciCmd::new(0x30, PECI_CMD_RD_PKG_CFG, &[], 33),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn hash_state_is_deterministic() -> Result<(), Errno> {
    let a = PeciCmd::new(0x30, PECI_CMD_RD_PKG_CFG, &[1, 2, 3], 5)?;
    let b = PeciCmd::new(0x30, PECI_CMD_RD_PKG_CFG, &[1, 2, 3], 5)?;
    assert_eq!(a.hash_state(), b.hash_state());
    assert_ne!(a.hash_state(), 0);
    Ok(())
}
