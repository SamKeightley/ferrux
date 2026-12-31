#![forbid(unsafe_code)]

use ferrux_memstick::{
    MS_ID_REG_LEN, MS_PARAM_REG_LEN, MS_REG_RW_LEN, MS_REG_SPACE_LEN, MS_TPC_EX_SET_CMD,
    MS_TPC_GET_INT, MS_TPC_READ_LONG_DATA, MS_TPC_READ_REG, MS_TPC_READ_SHORT_DATA, MS_TPC_SET_CMD,
    MS_TPC_SET_RW_REG_ADRS, MS_TPC_WRITE_LONG_DATA, MS_TPC_WRITE_REG, MS_TPC_WRITE_SHORT_DATA,
    MsIdReg, MsParamReg, MsRegRw, is_valid_tpc,
};
use ferrux_types::Errno;

#[test]
fn tpc_constants_and_validity() {
    assert_eq!(MS_TPC_READ_LONG_DATA, 0x02);
    assert_eq!(MS_TPC_READ_SHORT_DATA, 0x03);
    assert_eq!(MS_TPC_READ_REG, 0x04);
    assert_eq!(MS_TPC_GET_INT, 0x07);
    assert_eq!(MS_TPC_SET_RW_REG_ADRS, 0x08);
    assert_eq!(MS_TPC_EX_SET_CMD, 0x09);
    assert_eq!(MS_TPC_WRITE_REG, 0x0b);
    assert_eq!(MS_TPC_WRITE_SHORT_DATA, 0x0c);
    assert_eq!(MS_TPC_WRITE_LONG_DATA, 0x0d);
    assert_eq!(MS_TPC_SET_CMD, 0x0e);

    for tpc in [
        MS_TPC_READ_LONG_DATA,
        MS_TPC_READ_SHORT_DATA,
        MS_TPC_READ_REG,
        MS_TPC_GET_INT,
        MS_TPC_SET_RW_REG_ADRS,
        MS_TPC_EX_SET_CMD,
        MS_TPC_WRITE_REG,
        MS_TPC_WRITE_SHORT_DATA,
        MS_TPC_WRITE_LONG_DATA,
        MS_TPC_SET_CMD,
    ] {
        assert!(is_valid_tpc(tpc));
    }
    assert!(!is_valid_tpc(0x00));
    assert!(!is_valid_tpc(0x05));
    assert!(!is_valid_tpc(0x0f));
}

#[test]
fn id_and_param_register_roundtrips() -> Result<(), Errno> {
    let id = MsIdReg::new(0x01, 0x00, 0x00);
    let mut id_buf = [0u8; MS_ID_REG_LEN];
    assert_eq!(id.encode(&mut id_buf)?, MS_ID_REG_LEN);
    assert_eq!(MsIdReg::decode(&id_buf)?, id);
    assert_eq!(id.encode(&mut [0u8; 2]), Err(Errno::Enospc));
    assert_eq!(MsIdReg::decode(&[0u8; 2]), Err(Errno::Einval));

    let param = MsParamReg::new(0x80);
    let mut p_buf = [0u8; MS_PARAM_REG_LEN];
    assert_eq!(param.encode(&mut p_buf)?, MS_PARAM_REG_LEN);
    assert_eq!(MsParamReg::decode(&p_buf)?, param);
    assert_eq!(param.encode(&mut []), Err(Errno::Enospc));
    assert_eq!(MsParamReg::decode(&[]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn reg_rw_bounds_and_roundtrip() -> Result<(), Errno> {
    let rw = MsRegRw::new(0, MS_REG_SPACE_LEN, 16, 16)?;
    let mut buf = [0u8; MS_REG_RW_LEN];
    assert_eq!(rw.encode(&mut buf)?, MS_REG_RW_LEN);
    assert_eq!(MsRegRw::decode(&buf)?, rw);

    assert_eq!(MsRegRw::new(24, 9, 0, 0), Err(Errno::Einval));
    assert_eq!(MsRegRw::new(0, 0, 20, 13), Err(Errno::Einval));
    assert_eq!(MsRegRw::new(255, 1, 0, 0), Err(Errno::Einval));
    assert_eq!(MsRegRw::decode(&[24, 9, 0, 0]), Err(Errno::Einval));
    assert_eq!(rw.encode(&mut [0u8; 2]), Err(Errno::Enospc));
    assert_eq!(MsRegRw::decode(&[0u8; 3]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let a = MsRegRw::new(2, 6, 10, 4)?;
    let b = MsRegRw::new(2, 6, 10, 4)?;
    let c = MsRegRw::new(2, 6, 10, 5)?;
    assert_eq!(a.hash_state(), b.hash_state());
    assert_ne!(a.hash_state(), c.hash_state());

    assert_eq!(
        MsIdReg::new(1, 2, 3).hash_state(),
        MsIdReg::new(1, 2, 3).hash_state()
    );
    assert_ne!(
        MsIdReg::new(1, 2, 3).hash_state(),
        MsIdReg::new(1, 2, 4).hash_state()
    );
    assert_eq!(MsParamReg::new(0x40).hash_state(), MsParamReg::new(0x40).hash_state());
    assert_ne!(MsParamReg::new(0x40).hash_state(), MsParamReg::new(0x41).hash_state());
    Ok(())
}