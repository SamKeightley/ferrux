#![forbid(unsafe_code)]

use ferrux_phy::{PhyMode, PhyTable};
use ferrux_types::Errno;

#[test]
fn lifecycle_refcounting_and_ordering() -> Result<(), Errno> {
    let mut phys = PhyTable::<4>::new();
    assert!(phys.is_empty());

    phys.register(10, 4)?;
    assert_eq!(phys.len(), 1);
    assert_eq!(phys.register(10, 4), Err(Errno::Eexist));
    assert_eq!(phys.register(11, 0), Err(Errno::Einval));

    // Invalid ordering before init.
    assert_eq!(phys.power_on(10), Err(Errno::Einval));
    assert_eq!(phys.power_off(10), Err(Errno::Einval));
    assert_eq!(phys.exit(10), Err(Errno::Einval));
    assert_eq!(phys.init(99), Err(Errno::Enoent));

    // Nested init and power_on refcounting.
    assert_eq!(phys.init(10)?, 1);
    assert_eq!(phys.init(10)?, 2);
    assert_eq!(phys.power_on(10)?, 1);
    assert_eq!(phys.power_on(10)?, 2);

    // exit while powered on returns EBUSY.
    assert_eq!(phys.exit(10), Err(Errno::Ebusy));

    // Unwind power_count then init_count.
    assert_eq!(phys.power_off(10)?, 1);
    assert_eq!(phys.exit(10), Err(Errno::Ebusy));
    assert_eq!(phys.power_off(10)?, 0);
    assert_eq!(phys.power_off(10), Err(Errno::Einval));
    assert_eq!(phys.exit(10)?, 1);
    assert_eq!(phys.exit(10)?, 0);
    assert_eq!(phys.exit(10), Err(Errno::Einval));
    Ok(())
}

#[test]
fn mode_submode_bus_width_and_capacity() -> Result<(), Errno> {
    let mut phys = PhyTable::<2>::new();
    phys.register(1, 8)?;
    phys.register(2, 16)?;
    assert_eq!(phys.register(3, 8), Err(Errno::Enospc));

    assert_eq!(phys.set_mode(1, PhyMode::Invalid, 0), Err(Errno::Einval));
    assert_eq!(phys.set_mode(99, PhyMode::Pcie, 0), Err(Errno::Enoent));
    phys.set_mode(1, PhyMode::UsbOtg, 3)?;
    assert_eq!(phys.set_bus_width(1, 0), Err(Errno::Einval));
    phys.set_bus_width(1, 32)?;

    let entry = phys.get(1)?;
    assert_eq!(entry.mode, PhyMode::UsbOtg);
    assert_eq!(entry.submode, 3);
    assert_eq!(entry.bus_width, 32);

    // Roundtrip all PhyMode discriminants.
    for raw in 0u8..=9 {
        let mode = PhyMode::from_u8(raw)?;
        assert_eq!(mode.as_u8(), raw);
    }
    assert_eq!(PhyMode::from_u8(10), Err(Errno::Einval));
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let build = |mode: PhyMode, submode: u32| -> Result<u64, Errno> {
        let mut phys = PhyTable::<4>::new();
        phys.register(7, 4)?;
        let _ = phys.init(7)?;
        phys.set_mode(7, mode, submode)?;
        Ok(phys.hash_state())
    };

    assert_eq!(build(PhyMode::Ethernet, 1)?, build(PhyMode::Ethernet, 1)?);
    assert_ne!(build(PhyMode::Ethernet, 1)?, build(PhyMode::Pcie, 1)?);
    assert_ne!(build(PhyMode::Ethernet, 1)?, build(PhyMode::Ethernet, 2)?);
    Ok(())
}
