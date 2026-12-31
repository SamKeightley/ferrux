use ferrux_soundwire::{
    SDW_BROADCAST_DEV_NUM, SDW_MSG_FLAG_READ, SDW_MSG_FLAG_WRITE, SdwBus, SdwMsg, SdwSlaveStatus,
    is_broadcast_dev_num, is_unique_dev_num, is_valid_dev_num,
};
use ferrux_types::Errno;

#[test]
fn dev_num_and_message_validation() {
    assert!(is_valid_dev_num(0));
    assert!(is_valid_dev_num(15));
    assert!(!is_valid_dev_num(16));

    assert!(is_broadcast_dev_num(SDW_BROADCAST_DEV_NUM));
    assert!(!is_broadcast_dev_num(1));

    assert!(!is_unique_dev_num(0));
    assert!(is_unique_dev_num(1));
    assert!(is_unique_dev_num(11));
    assert!(!is_unique_dev_num(12));

    let bad_dev = SdwMsg {
        addr: 0,
        len: 1,
        dev_num: 16,
        flags: SDW_MSG_FLAG_READ,
        page: false,
    };
    assert_eq!(bad_dev.validate(), Err(Errno::Einval));

    let zero_len = SdwMsg {
        addr: 0,
        len: 0,
        dev_num: 1,
        flags: SDW_MSG_FLAG_WRITE,
        page: false,
    };
    assert_eq!(zero_len.validate(), Err(Errno::Einval));

    let overflow = SdwMsg {
        addr: u32::MAX,
        len: 2,
        dev_num: 1,
        flags: SDW_MSG_FLAG_READ,
        page: true,
    };
    assert_eq!(overflow.validate(), Err(Errno::Einval));
}

#[test]
fn attach_alert_and_register_roundtrips() {
    let mut bus: SdwBus<16> = SdwBus::new();

    // Unattached slave returns ENODEV.
    let wmsg = SdwMsg {
        addr: 0x04,
        len: 4,
        dev_num: 2,
        flags: SDW_MSG_FLAG_WRITE,
        page: false,
    };
    let rmsg = SdwMsg {
        addr: 0x04,
        len: 4,
        dev_num: 2,
        flags: SDW_MSG_FLAG_READ,
        page: false,
    };
    assert_eq!(bus.write_regs(&wmsg, &[1, 2, 3, 4]), Err(Errno::Enodev));
    assert_eq!(bus.read_regs(&rmsg, &mut [0u8; 4]), Err(Errno::Enodev));
    assert_eq!(bus.raise_alert(2), Err(Errno::Enodev));

    // Invalid slot numbers return EINVAL.
    assert_eq!(bus.status(12), Err(Errno::Einval));
    assert_eq!(bus.attach(15), Err(Errno::Einval));

    // Attach -> Alert -> Clear Alert -> Detach lifecycle.
    assert_eq!(bus.attach(2), Ok(()));
    assert_eq!(bus.status(2), Ok(SdwSlaveStatus::Attached));
    assert_eq!(bus.raise_alert(2), Ok(()));
    assert_eq!(bus.status(2), Ok(SdwSlaveStatus::Alert));
    assert_eq!(bus.clear_alert(2), Ok(()));
    assert_eq!(bus.status(2), Ok(SdwSlaveStatus::Attached));

    // Register write/read roundtrip.
    assert_eq!(bus.write_regs(&wmsg, &[0xDE, 0xAD, 0xBE, 0xEF]), Ok(()));
    let mut out = [0u8; 4];
    assert_eq!(bus.read_regs(&rmsg, &mut out), Ok(()));
    assert_eq!(out, [0xDE, 0xAD, 0xBE, 0xEF]);

    // Out-of-bounds register access rejected with EINVAL.
    let oob = SdwMsg {
        addr: 14,
        len: 4,
        dev_num: 2,
        flags: SDW_MSG_FLAG_READ,
        page: false,
    };
    assert_eq!(bus.read_regs(&oob, &mut out), Err(Errno::Einval));

    // Broadcast write reaches attached slaves only.
    assert_eq!(bus.attach(3), Ok(()));
    let bcast = SdwMsg {
        addr: 0x00,
        len: 2,
        dev_num: SDW_BROADCAST_DEV_NUM,
        flags: SDW_MSG_FLAG_WRITE,
        page: false,
    };
    assert_eq!(bus.write_regs(&bcast, &[0xAA, 0x55]), Ok(()));
    let mut b_out = [0u8; 2];
    let r3 = SdwMsg {
        addr: 0x00,
        len: 2,
        dev_num: 3,
        flags: SDW_MSG_FLAG_READ,
        page: false,
    };
    assert_eq!(bus.read_regs(&r3, &mut b_out), Ok(()));
    assert_eq!(b_out, [0xAA, 0x55]);

    // Broadcast read is rejected with EINVAL.
    let bcast_read = SdwMsg {
        flags: SDW_MSG_FLAG_READ,
        ..bcast
    };
    assert_eq!(bus.read_regs(&bcast_read, &mut b_out), Err(Errno::Einval));

    // Detach resets status and zeroes registers.
    assert_eq!(bus.detach(2), Ok(()));
    assert_eq!(bus.status(2), Ok(SdwSlaveStatus::Unattached));
}

#[test]
fn hash_state_is_deterministic() {
    let mut b1: SdwBus<16> = SdwBus::new();
    let mut b2: SdwBus<16> = SdwBus::new();
    let msg = SdwMsg {
        addr: 0x02,
        len: 2,
        dev_num: 1,
        flags: SDW_MSG_FLAG_WRITE,
        page: false,
    };

    for b in [&mut b1, &mut b2] {
        let _ = b.attach(1);
        let _ = b.write_regs(&msg, &[0x12, 0x34]);
    }
    assert_eq!(b1.state_hash(), b2.state_hash());

    let _ = b2.raise_alert(1);
    assert_ne!(b1.state_hash(), b2.state_hash());
}
