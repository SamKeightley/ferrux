#![forbid(unsafe_code)]

use ferrux_rfkill::{
    RFKILL_EVENT_LEN, RFKILL_OP_ADD, RFKILL_OP_CHANGE_ALL, RFKILL_TYPE_ALL, RFKILL_TYPE_BLUETOOTH,
    RFKILL_TYPE_NFC, RFKILL_TYPE_WLAN, RfkillEvent, RfkillTable,
};
use ferrux_types::Errno;

#[test]
fn event_roundtrip_and_validation() -> Result<(), Errno> {
    let ev = RfkillEvent::new(42, RFKILL_TYPE_WLAN, RFKILL_OP_ADD, 0, 1);
    let mut raw = [0u8; RFKILL_EVENT_LEN];
    assert_eq!(ev.encode(&mut raw)?, RFKILL_EVENT_LEN);
    assert_eq!(RfkillEvent::decode(&raw)?, ev);

    // Short buffers rejected.
    assert_eq!(ev.encode(&mut [0u8; 4]), Err(Errno::Enospc));
    assert_eq!(RfkillEvent::decode(&[0u8; 4]), Err(Errno::Einval));

    // Invalid type, op, and non-boolean soft/hard flags rejected.
    let bad_type = RfkillEvent::new(1, RFKILL_TYPE_NFC + 1, RFKILL_OP_ADD, 0, 0);
    assert_eq!(bad_type.encode(&mut raw), Err(Errno::Einval));
    let bad_op = RfkillEvent::new(1, RFKILL_TYPE_WLAN, RFKILL_OP_CHANGE_ALL + 1, 0, 0);
    assert_eq!(bad_op.encode(&mut raw), Err(Errno::Einval));
    let bad_soft = RfkillEvent::new(1, RFKILL_TYPE_WLAN, RFKILL_OP_ADD, 2, 0);
    assert_eq!(bad_soft.encode(&mut raw), Err(Errno::Einval));
    let bad_hard = RfkillEvent::new(1, RFKILL_TYPE_WLAN, RFKILL_OP_ADD, 0, 3);
    assert_eq!(bad_hard.encode(&mut raw), Err(Errno::Einval));
    Ok(())
}

#[test]
fn table_lifecycle_blocking_and_change_all() -> Result<(), Errno> {
    let mut tbl = RfkillTable::<3>::new();
    assert!(tbl.is_empty());

    assert_eq!(tbl.add(0, RFKILL_TYPE_ALL, 0, 0), Err(Errno::Einval));
    assert_eq!(tbl.add(0, RFKILL_TYPE_WLAN, 2, 0), Err(Errno::Einval));
    tbl.add(1, RFKILL_TYPE_WLAN, 0, 0)?;
    tbl.add(2, RFKILL_TYPE_BLUETOOTH, 0, 0)?;
    tbl.add(3, RFKILL_TYPE_WLAN, 0, 1)?;
    assert_eq!(tbl.len(), 3);
    assert_eq!(tbl.add(1, RFKILL_TYPE_WLAN, 0, 0), Err(Errno::Eexist));
    assert_eq!(tbl.add(4, RFKILL_TYPE_NFC, 0, 0), Err(Errno::Enospc));

    assert!(!tbl.is_blocked(1)?);
    assert!(tbl.is_blocked(3)?);
    assert_eq!(tbl.is_blocked(99), Err(Errno::Enoent));

    // Soft/hard block transitions.
    assert_eq!(tbl.set_soft(1, 2), Err(Errno::Einval));
    tbl.set_soft(1, 1)?;
    assert!(tbl.is_blocked(1)?);
    tbl.set_hard(2, 1)?;
    assert!(tbl.is_blocked(2)?);

    // change_all for WLAN only, then ALL.
    assert_eq!(tbl.change_all(RFKILL_TYPE_WLAN, 0)?, 2);
    assert!(!tbl.is_blocked(1)?);
    assert!(tbl.is_blocked(3)?); // still hard-blocked
    assert!(tbl.is_blocked(2)?); // bluetooth unchanged

    assert_eq!(tbl.change_all(RFKILL_TYPE_ALL, 1)?, 3);
    assert!(tbl.is_blocked(1)?);

    // Delete and re-check.
    tbl.del(2)?;
    assert_eq!(tbl.len(), 2);
    assert_eq!(tbl.del(2), Err(Errno::Enoent));
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let build = |soft: u8| -> Result<u64, Errno> {
        let mut tbl = RfkillTable::<4>::new();
        tbl.add(1, RFKILL_TYPE_WLAN, soft, 0)?;
        Ok(tbl.hash_state())
    };

    assert_eq!(build(0)?, build(0)?);
    assert_ne!(build(0)?, build(1)?);
    Ok(())
}
