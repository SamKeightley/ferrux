// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-mdio`.

use ferrux_bus::mdio::{
    BMCR_ANENABLE, BMCR_RESET, BMSR_LSTATUS, MII_ADVERTISE, MII_BMCR, MII_BMSR, MII_LPA,
    MII_PHYSID1, MII_PHYSID2, MdioBus, PhyState,
};
use ferrux_types::Errno;

#[test]
fn address_bounds_and_missing_phy_rejection() {
    let mut bus = MdioBus::new();

    // Out-of-range 5-bit PHY and register addresses -> EINVAL.
    assert_eq!(
        bus.register_phy(32, PhyState::new(0, 0)),
        Err(Errno::Einval)
    );
    assert_eq!(bus.read(32, MII_BMCR), Err(Errno::Einval));
    assert_eq!(bus.read(0, 32), Err(Errno::Einval));
    assert_eq!(bus.write(32, MII_BMCR, 0), Err(Errno::Einval));
    assert_eq!(bus.write(0, 32, 0), Err(Errno::Einval));

    // Unregistered PHY -> ENODEV.
    assert_eq!(bus.read(7, MII_BMCR), Err(Errno::Enodev));
    assert_eq!(bus.write(7, MII_ADVERTISE, 0x01E1), Err(Errno::Enodev));
    assert_eq!(bus.set_phy_link(7, true), Err(Errno::Enodev));
    assert_eq!(bus.unregister_phy(7), Err(Errno::Enodev));
}

#[test]
fn read_write_soft_reset_and_readonly_protection() {
    let mut bus = MdioBus::new();
    bus.register_phy(1, PhyState::new(0x001C, 0xC916)).unwrap();
    // Duplicate registration rejected.
    assert_eq!(bus.register_phy(1, PhyState::new(0, 0)), Err(Errno::Eexist));

    // Read-only ID registers match and ignore writes.
    assert_eq!(bus.read(1, MII_PHYSID1), Ok(0x001C));
    assert_eq!(bus.read(1, MII_PHYSID2), Ok(0xC916));
    bus.write(1, MII_PHYSID1, 0xFFFF).unwrap();
    bus.write(1, MII_PHYSID2, 0xFFFF).unwrap();
    bus.write(1, MII_LPA, 0xFFFF).unwrap();
    assert_eq!(bus.read(1, MII_PHYSID1), Ok(0x001C));
    assert_eq!(bus.read(1, MII_PHYSID2), Ok(0xC916));
    assert_eq!(bus.read(1, MII_LPA), Ok(0));

    // Writable register retains value until soft reset.
    bus.write(1, MII_ADVERTISE, 0x01E1).unwrap();
    assert_eq!(bus.read(1, MII_ADVERTISE), Ok(0x01E1));

    // Soft reset via BMCR_RESET self-clears reset bit and restores defaults.
    bus.write(1, MII_BMCR, BMCR_RESET).unwrap();
    assert_eq!(bus.read(1, MII_BMCR), Ok(BMCR_ANENABLE));
    assert_eq!(bus.read(1, MII_ADVERTISE), Ok(0));
    assert_eq!(bus.read(1, MII_PHYSID1), Ok(0x001C));
}

#[test]
fn bmsr_link_status_latch_low_and_deterministic_hash() {
    let mut b1 = MdioBus::new();
    let mut b2 = MdioBus::new();
    b1.register_phy(0, PhyState::new(0x1111, 0x2222)).unwrap();
    b2.register_phy(0, PhyState::new(0x1111, 0x2222)).unwrap();
    assert_eq!(b1.hash_state(), b2.hash_state());

    // Initially link is down and latched low.
    assert_eq!(b1.read(0, MII_BMSR).unwrap() & BMSR_LSTATUS, 0);

    // Link comes up: first BMSR read still reports latched-low (0), second reports up (1).
    b1.set_phy_link(0, true).unwrap();
    assert_eq!(b1.read(0, MII_BMSR).unwrap() & BMSR_LSTATUS, 0);
    assert_eq!(b1.read(0, MII_BMSR).unwrap() & BMSR_LSTATUS, BMSR_LSTATUS);

    // Transient link drop followed by link recovery latches low again.
    b1.set_phy_link(0, false).unwrap();
    b1.set_phy_link(0, true).unwrap();
    assert_eq!(b1.read(0, MII_BMSR).unwrap() & BMSR_LSTATUS, 0);
    assert_eq!(b1.read(0, MII_BMSR).unwrap() & BMSR_LSTATUS, BMSR_LSTATUS);

    assert_ne!(b1.hash_state(), b2.hash_state());
}
