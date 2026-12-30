use ferrux_pinctrl::{
    DriveStrength, FunctionId, OwnerId, PinConfig, PinCtrl, PinId, PullBias,
};
use ferrux_types::Errno;

#[test]
fn atomic_group_mux_rejects_conflict_without_partial_mutation() {
    let mut pc: PinCtrl<8> = PinCtrl::new();
    let p0 = PinId(0);
    let p1 = PinId(1);
    let p2 = PinId(2);
    let uart = OwnerId(10);
    let spi = OwnerId(20);

    pc.register_pin(p0).unwrap();
    pc.register_pin(p1).unwrap();
    pc.register_pin(p2).unwrap();

    // SPI claims p2 first.
    pc.request_pin(p2, spi, FunctionId(2)).unwrap();
    let before = pc.hash_state();

    // UART attempts to claim [p0, p1, p2]; must fail with EBUSY and leave p0/p1 unowned.
    assert_eq!(
        pc.select_group_mux(uart, FunctionId(1), &[p0, p1, p2]),
        Err(Errno::Ebusy)
    );
    assert_eq!(pc.pin_state(p0).unwrap().owner, None);
    assert_eq!(pc.pin_state(p1).unwrap().owner, None);
    assert_eq!(pc.pin_state(p2).unwrap().owner, Some(spi));
    assert_eq!(pc.hash_state(), before);

    // Duplicate pin in group rejected with EINVAL.
    assert_eq!(
        pc.select_group_mux(uart, FunctionId(1), &[p0, p0]),
        Err(Errno::Einval)
    );

    // Conflict-free group mux succeeds atomically.
    assert_eq!(
        pc.select_group_mux(uart, FunctionId(1), &[p0, p1]),
        Ok(())
    );
    assert_eq!(pc.pin_state(p0).unwrap().function, Some(FunctionId(1)));
    assert_eq!(pc.pin_state(p1).unwrap().owner, Some(uart));
}

#[test]
fn pull_drive_and_open_drain_config_updates() {
    let mut pc: PinCtrl<4> = PinCtrl::new();
    let sda = PinId(14);
    let i2c = OwnerId(3);
    let other = OwnerId(4);

    pc.register_pin(sda).unwrap();
    pc.request_pin(sda, i2c, FunctionId(4)).unwrap();

    let cfg = PinConfig {
        pull: PullBias::PullUp,
        drive_strength: DriveStrength(8),
        open_drain: true,
    };

    // Non-owner cannot reconfigure.
    assert_eq!(pc.set_pin_config(sda, other, cfg), Err(Errno::Ebusy));

    // Owner update succeeds.
    assert_eq!(pc.set_pin_config(sda, i2c, cfg), Ok(()));
    assert_eq!(pc.pin_state(sda).unwrap().config, cfg);
}

#[test]
fn group_release_and_capacity_limits() {
    let mut pc: PinCtrl<2> = PinCtrl::new();
    let p0 = PinId(0);
    let p1 = PinId(1);
    let p2 = PinId(2);
    let owner = OwnerId(1);
    let other = OwnerId(2);

    pc.register_pin(p0).unwrap();
    assert_eq!(pc.register_pin(p0), Err(Errno::Eexist));
    pc.register_pin(p1).unwrap();
    assert_eq!(pc.register_pin(p2), Err(Errno::Enospc));

    pc.select_group_mux(owner, FunctionId(3), &[p0, p1]).unwrap();
    assert_eq!(pc.release_group(other, &[p0, p1]), Err(Errno::Eperm));
    assert_eq!(pc.pin_state(p0).unwrap().owner, Some(owner));

    assert_eq!(pc.release_group(owner, &[p0, p1]), Ok(()));
    assert_eq!(pc.pin_state(p0).unwrap().owner, None);
    assert_eq!(pc.pin_state(p0).unwrap().function, None);
    assert_eq!(pc.pin_state(p1).unwrap().owner, None);
}

#[test]
fn deterministic_hash_state_is_insertion_order_independent() {
    let mut a: PinCtrl<4> = PinCtrl::new();
    let mut b: PinCtrl<4> = PinCtrl::new();

    a.register_pin(PinId(1)).unwrap();
    a.register_pin(PinId(5)).unwrap();
    b.register_pin(PinId(5)).unwrap();
    b.register_pin(PinId(1)).unwrap();

    assert_eq!(a.hash_state(), b.hash_state());

    a.request_pin(PinId(1), OwnerId(9), FunctionId(2)).unwrap();
    assert_ne!(a.hash_state(), b.hash_state());

    b.request_pin(PinId(1), OwnerId(9), FunctionId(2)).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
}
