use ferrux_types::Errno;
use ferrux_uio::{MAX_UIO_MAPS, UIO_PAGE_SIZE, UioDevice, UioMap, UioMemType};

#[test]
fn map_validation_limits_and_lookup() {
    // Zero size, unaligned offset, and address overflow rejected.
    assert_eq!(
        UioMap::new(0x1000, 0, 0, UioMemType::Phys),
        Err(Errno::Einval)
    );
    assert_eq!(
        UioMap::new(0x1000, 4096, 128, UioMemType::Phys),
        Err(Errno::Einval)
    );
    assert_eq!(
        UioMap::new(u64::MAX - 10, 4096, 0, UioMemType::Virtual),
        Err(Errno::Einval)
    );

    let mut dev = UioDevice::new();
    assert_eq!(dev.map(0), Err(Errno::Enoent));
    assert_eq!(dev.map(MAX_UIO_MAPS), Err(Errno::Einval));

    for i in 0..MAX_UIO_MAPS {
        let map = UioMap {
            addr: 0x10000 + (i as u64) * UIO_PAGE_SIZE,
            size: UIO_PAGE_SIZE,
            offset: (i as u64) * UIO_PAGE_SIZE,
            memtype: UioMemType::Phys,
        };
        assert_eq!(dev.add_map(map), Ok(i));
    }
    assert_eq!(dev.map_count(), MAX_UIO_MAPS);

    let extra = UioMap {
        addr: 0x90000,
        size: UIO_PAGE_SIZE,
        offset: 0,
        memtype: UioMemType::Logical,
    };
    assert_eq!(dev.add_map(extra), Err(Errno::Enospc));
    assert_eq!(dev.set_map(MAX_UIO_MAPS, extra), Err(Errno::Einval));
    assert_eq!(dev.set_map(2, extra), Ok(()));
    assert_eq!(dev.map(2).map(|m| m.memtype), Ok(UioMemType::Logical));
}

#[test]
fn irq_gating_coalescing_and_eagain() {
    let mut dev = UioDevice::new();

    // Disabled by default: IRQ trigger is ignored and read returns EAGAIN.
    assert!(!dev.irq_enabled());
    assert!(!dev.trigger_irq());
    assert_eq!(dev.event_count(), 0);
    assert_eq!(dev.read_event_count(), Err(Errno::Eagain));

    // Enable IRQs and coalesce 3 interrupts into a single read.
    dev.set_irq_enabled(true);
    assert!(dev.trigger_irq());
    assert!(dev.trigger_irq());
    assert!(dev.trigger_irq());
    assert_eq!(dev.event_count(), 3);
    assert_eq!(dev.read_event_count(), Ok(3));
    assert_eq!(dev.last_read_count(), 3);

    // Subsequent read without new IRQ returns EAGAIN.
    assert_eq!(dev.read_event_count(), Err(Errno::Eagain));

    // Disabling gates future triggers without losing count.
    dev.set_irq_enabled(false);
    assert!(!dev.trigger_irq());
    assert_eq!(dev.event_count(), 3);
    assert_eq!(dev.read_event_count(), Err(Errno::Eagain));
}

#[test]
fn hash_state_is_deterministic() {
    let mut d1 = UioDevice::new();
    let mut d2 = UioDevice::new();
    let map = UioMap {
        addr: 0x2000_0000,
        size: 8192,
        offset: 0,
        memtype: UioMemType::Phys,
    };

    for d in [&mut d1, &mut d2] {
        let _ = d.add_map(map);
        d.set_irq_enabled(true);
        let _ = d.trigger_irq();
    }
    assert_eq!(d1.state_hash(), d2.state_hash());

    let _ = d2.read_event_count();
    assert_ne!(d1.state_hash(), d2.state_hash());
}
