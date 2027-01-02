use ferrux_dma::iommu::{DeviceId, FaultReason, Iommu, IommuAccess, IommuPerms, Iova, PhysAddr};
use ferrux_types::{Errno, PAGE_SIZE};

#[test]
fn domain_attach_detach_and_isolation() {
    let mut iommu: Iommu<4, 8, 4, 8> = Iommu::new();
    let d1 = iommu.create_domain().unwrap();
    let d2 = iommu.create_domain().unwrap();
    let dev_a = DeviceId(0x0100);
    let dev_b = DeviceId(0x0200);

    iommu.attach_device(d1, dev_a).unwrap();
    assert_eq!(iommu.attach_device(d2, dev_a), Err(Errno::Ebusy));
    assert_eq!(iommu.device_domain(dev_a), Some(d1));

    let rw = IommuPerms::from_raw(IommuPerms::READ | IommuPerms::WRITE).unwrap();
    iommu
        .map(d1, Iova(0x1000), PhysAddr(0x8000_0000), PAGE_SIZE * 2, rw)
        .unwrap();
    iommu.attach_device(d2, dev_b).unwrap();

    // dev_a translates within d1, while dev_b in d2 faults as unmapped.
    assert_eq!(
        iommu.translate(dev_a, Iova(0x1234), IommuAccess::Read),
        Ok(PhysAddr(0x8000_0234))
    );
    assert_eq!(
        iommu.translate(dev_b, Iova(0x1234), IommuAccess::Read),
        Err(Errno::Efault)
    );
    assert_eq!(iommu.fault_count(), 1);
    assert_eq!(iommu.fault_entry(0).unwrap().reason, FaultReason::Unmapped);

    // Detach dev_a; subsequent translation records UnattachedDevice fault.
    assert_eq!(iommu.detach_device(dev_a), Ok(d1));
    assert_eq!(
        iommu.translate(dev_a, Iova(0x1000), IommuAccess::Read),
        Err(Errno::Enoent)
    );
    assert_eq!(
        iommu.fault_entry(1).unwrap().reason,
        FaultReason::UnattachedDevice
    );
}

#[test]
fn permission_fault_and_unmap() {
    let mut iommu: Iommu<2, 4, 2, 8> = Iommu::new();
    let d = iommu.create_domain().unwrap();
    let dev = DeviceId(7);
    iommu.attach_device(d, dev).unwrap();

    let ro = IommuPerms::from_raw(IommuPerms::READ).unwrap();
    iommu
        .map(d, Iova(0x4000), PhysAddr(0x9000_0000), PAGE_SIZE, ro)
        .unwrap();

    assert_eq!(
        iommu.translate(dev, Iova(0x4008), IommuAccess::Read),
        Ok(PhysAddr(0x9000_0008))
    );
    assert_eq!(
        iommu.translate(dev, Iova(0x4008), IommuAccess::Write),
        Err(Errno::Eacces)
    );
    assert_eq!(
        iommu.fault_entry(0).unwrap().reason,
        FaultReason::PermissionDenied
    );
    assert_eq!(
        iommu.translate(dev, Iova(0x4008), IommuAccess::Exec),
        Err(Errno::Eacces)
    );

    // Unmap succeeds, then further translation faults as Unmapped.
    iommu.unmap(d, Iova(0x4000), PAGE_SIZE).unwrap();
    assert_eq!(
        iommu.translate(dev, Iova(0x4000), IommuAccess::Read),
        Err(Errno::Efault)
    );
    assert_eq!(iommu.unmap(d, Iova(0x4000), PAGE_SIZE), Err(Errno::Enoent));
}

#[test]
fn overlap_unaligned_overflow_and_capacity_errors() {
    let mut iommu: Iommu<1, 2, 1, 4> = Iommu::new();
    let d = iommu.create_domain().unwrap();
    assert_eq!(iommu.create_domain(), Err(Errno::Enospc));

    let rw = IommuPerms::from_raw(IommuPerms::READ | IommuPerms::WRITE).unwrap();
    assert_eq!(IommuPerms::from_raw(1 << 7), Err(Errno::Einval));

    // Unaligned / zero / overflow rejected with EINVAL.
    assert_eq!(
        iommu.map(d, Iova(0x1001), PhysAddr(0x2000), PAGE_SIZE, rw),
        Err(Errno::Einval)
    );
    assert_eq!(
        iommu.map(d, Iova(0x1000), PhysAddr(0x2001), PAGE_SIZE, rw),
        Err(Errno::Einval)
    );
    assert_eq!(
        iommu.map(d, Iova(0x1000), PhysAddr(0x2000), 0, rw),
        Err(Errno::Einval)
    );
    assert_eq!(
        iommu.map(
            d,
            Iova(u64::MAX - PAGE_SIZE + 1),
            PhysAddr(0x2000),
            PAGE_SIZE * 2,
            rw
        ),
        Err(Errno::Einval)
    );

    // Map two non-overlapping entries, reject overlap (EEXIST) and third entry (ENOSPC).
    iommu
        .map(d, Iova(0x1000), PhysAddr(0x10_0000), PAGE_SIZE * 2, rw)
        .unwrap();
    assert_eq!(
        iommu.map(d, Iova(0x2000), PhysAddr(0x20_0000), PAGE_SIZE, rw),
        Err(Errno::Eexist)
    );
    iommu
        .map(d, Iova(0x4000), PhysAddr(0x30_0000), PAGE_SIZE, rw)
        .unwrap();
    assert_eq!(
        iommu.map(d, Iova(0x8000), PhysAddr(0x40_0000), PAGE_SIZE, rw),
        Err(Errno::Enospc)
    );
}

#[test]
fn deterministic_hash_state_is_order_independent() {
    let mut a: Iommu<2, 4, 2, 4> = Iommu::new();
    let mut b: Iommu<2, 4, 2, 4> = Iommu::new();
    let rw = IommuPerms::from_raw(IommuPerms::READ | IommuPerms::WRITE).unwrap();

    let da = a.create_domain().unwrap();
    let db = b.create_domain().unwrap();

    a.map(da, Iova(0x1000), PhysAddr(0x10000), PAGE_SIZE, rw)
        .unwrap();
    a.map(da, Iova(0x4000), PhysAddr(0x40000), PAGE_SIZE, rw)
        .unwrap();

    b.map(db, Iova(0x4000), PhysAddr(0x40000), PAGE_SIZE, rw)
        .unwrap();
    b.map(db, Iova(0x1000), PhysAddr(0x10000), PAGE_SIZE, rw)
        .unwrap();

    assert_eq!(a.hash_state(), b.hash_state());

    a.attach_device(da, DeviceId(1)).unwrap();
    assert_ne!(a.hash_state(), b.hash_state());

    b.attach_device(db, DeviceId(1)).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
}

#[test]
fn translate_range_checks_every_page_and_rejects_cross_domain_pa_aliasing() -> Result<(), Errno> {
    let mut iommu: Iommu<4, 8, 4, 8> = Iommu::new();
    let d1 = iommu.create_domain()?;
    let d2 = iommu.create_domain()?;
    let dev = DeviceId(1);
    iommu.attach_device(d1, dev)?;

    let rw = IommuPerms::from_raw(IommuPerms::READ | IommuPerms::WRITE)?;
    let ro = IommuPerms::from_raw(IommuPerms::READ)?;

    iommu.map(d1, Iova(0x1000), PhysAddr(0x8000_0000), PAGE_SIZE, rw)?;
    iommu.map(d1, Iova(0x2000), PhysAddr(0x8000_1000), PAGE_SIZE, ro)?;

    // Cross-domain physical-address aliasing (exact or partial overlap) rejected with EBUSY.
    assert_eq!(
        iommu.map(d2, Iova(0x9000), PhysAddr(0x8000_0000), PAGE_SIZE, rw),
        Err(Errno::Ebusy)
    );
    assert_eq!(
        iommu.map(d2, Iova(0xA000), PhysAddr(0x8000_1000), PAGE_SIZE * 2, rw),
        Err(Errno::Ebusy)
    );

    // translate_range succeeds across adjacent RW + RO pages for Read.
    assert_eq!(
        iommu.translate_range(dev, Iova(0x1800), PAGE_SIZE, IommuAccess::Read),
        Ok(PhysAddr(0x8000_0800))
    );
    // Fails with PermissionDenied when crossing into the RO second page for Write.
    assert_eq!(
        iommu.translate_range(dev, Iova(0x1800), PAGE_SIZE, IommuAccess::Write),
        Err(Errno::Eacces)
    );
    assert_eq!(
        iommu.fault_entry(0).map(|f| (f.iova, f.reason)),
        Some((Iova(0x2000), FaultReason::PermissionDenied))
    );
    // Fails with Unmapped when extending past mapped range into page 0x3000.
    assert_eq!(
        iommu.translate_range(dev, Iova(0x1000), PAGE_SIZE * 3, IommuAccess::Read),
        Err(Errno::Efault)
    );
    assert_eq!(
        iommu.fault_entry(1).map(|f| (f.iova, f.reason)),
        Some((Iova(0x3000), FaultReason::Unmapped))
    );
    // Zero length and overflow rejected.
    assert_eq!(
        iommu.translate_range(dev, Iova(0x1000), 0, IommuAccess::Read),
        Err(Errno::Einval)
    );
    assert_eq!(
        iommu.translate_range(dev, Iova(u64::MAX - 8), 32, IommuAccess::Read),
        Err(Errno::Eoverflow)
    );
    Ok(())
}
