use ferrux_types::Errno;
use ferrux_vfio::{VFIO_PAGE_SIZE, VfioContainer, VfioDmaMap};

#[test]
fn group_attach_detach_and_errors() {
    let mut c: VfioContainer<2, 4> = VfioContainer::new();
    assert_eq!(c.group_count(), 0);
    assert!(!c.has_group(7));

    c.attach_group(7).unwrap();
    assert!(c.has_group(7));
    assert_eq!(c.attach_group(7), Err(Errno::Eexist));

    c.attach_group(8).unwrap();
    assert_eq!(c.group_count(), 2);
    assert_eq!(c.attach_group(9), Err(Errno::Enospc));

    c.detach_group(7).unwrap();
    assert!(!c.has_group(7));
    assert_eq!(c.detach_group(7), Err(Errno::Enoent));

    c.attach_group(9).unwrap();
    assert_eq!(c.group_count(), 2);
}

#[test]
fn dma_map_validation_overlap_and_unmap() {
    let mut c: VfioContainer<2, 2> = VfioContainer::new();

    // Zero size, unaligned addresses/sizes, unknown flags, and overflow rejected.
    assert_eq!(
        VfioDmaMap::new(0x1000, 0x2000, 0, VfioDmaMap::READ),
        Err(Errno::Einval)
    );
    assert_eq!(
        VfioDmaMap::new(0x1001, 0x2000, VFIO_PAGE_SIZE, VfioDmaMap::READ),
        Err(Errno::Einval)
    );
    assert_eq!(
        VfioDmaMap::new(0x1000, 0x2002, VFIO_PAGE_SIZE, VfioDmaMap::READ),
        Err(Errno::Einval)
    );
    assert_eq!(
        VfioDmaMap::new(0x1000, 0x2000, 100, VfioDmaMap::READ),
        Err(Errno::Einval)
    );
    assert_eq!(
        VfioDmaMap::new(0x1000, 0x2000, VFIO_PAGE_SIZE, 0x8),
        Err(Errno::Einval)
    );
    assert_eq!(
        VfioDmaMap::new(u64::MAX - 0x0FFF, 0x2000, 0x2000, VfioDmaMap::READ),
        Err(Errno::Einval)
    );

    let m1 = VfioDmaMap::new(0x1000, 0x10_0000, 0x2000, VfioDmaMap::READ).unwrap();
    let overlap = VfioDmaMap::new(0x2000, 0x20_0000, 0x2000, VfioDmaMap::WRITE).unwrap();
    let adjacent =
        VfioDmaMap::new(0x3000, 0x30_0000, 0x1000, VfioDmaMap::READ | VfioDmaMap::WRITE).unwrap();
    let third = VfioDmaMap::new(0x5000, 0x50_0000, 0x1000, VfioDmaMap::READ).unwrap();

    c.map_dma(m1).unwrap();
    assert_eq!(c.map_dma(overlap), Err(Errno::Ebusy));
    c.map_dma(adjacent).unwrap();
    assert_eq!(c.map_count(), 2);
    assert_eq!(c.map_dma(third), Err(Errno::Enospc));

    // Unmap requires exact (iova, size).
    assert_eq!(c.unmap_dma(0x1000, 0x1000), Err(Errno::Enoent));
    assert_eq!(c.unmap_dma(0x1000, 0x2000), Ok(m1));
    assert_eq!(c.map_count(), 1);
    assert_eq!(c.unmap_dma(0x1000, 0x2000), Err(Errno::Enoent));
}

#[test]
fn iova_translation_and_permissions() {
    let mut c: VfioContainer<2, 4> = VfioContainer::new();
    let ro = VfioDmaMap::new(0x1000, 0x40_0000, 0x2000, VfioDmaMap::READ).unwrap();
    let rw =
        VfioDmaMap::new(0x3000, 0x80_0000, 0x1000, VfioDmaMap::READ | VfioDmaMap::WRITE).unwrap();
    c.map_dma(ro).unwrap();
    c.map_dma(rw).unwrap();

    // Valid translations including interior offset.
    assert_eq!(c.translate_iova(0x1200, 0x100, VfioDmaMap::READ), Ok(0x40_0200));
    assert_eq!(
        c.translate_iova(0x3000, 0x1000, VfioDmaMap::READ | VfioDmaMap::WRITE),
        Ok(0x80_0000)
    );

    // Permission denied on write to read-only mapping.
    assert_eq!(
        c.translate_iova(0x1000, 0x100, VfioDmaMap::WRITE),
        Err(Errno::Eacces)
    );

    // Unmapped or cross-boundary range faults.
    assert_eq!(
        c.translate_iova(0x5000, 0x100, VfioDmaMap::READ),
        Err(Errno::Efault)
    );
    assert_eq!(
        c.translate_iova(0x2F00, 0x200, VfioDmaMap::READ),
        Err(Errno::Efault)
    );

    // Invalid size/flags/overflow.
    assert_eq!(
        c.translate_iova(0x1000, 0, VfioDmaMap::READ),
        Err(Errno::Einval)
    );
    assert_eq!(c.translate_iova(0x1000, 0x10, 0x10), Err(Errno::Einval));
    assert_eq!(
        c.translate_iova(u64::MAX - 4, 8, VfioDmaMap::READ),
        Err(Errno::Einval)
    );
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let mut c1: VfioContainer<2, 2> = VfioContainer::new();
    let mut c2: VfioContainer<2, 2> = VfioContainer::new();
    assert_eq!(c1.hash_state(), c2.hash_state());

    c1.attach_group(1).unwrap();
    c2.attach_group(1).unwrap();
    assert_eq!(c1.hash_state(), c2.hash_state());

    let map = VfioDmaMap::new(0x1000, 0x10_0000, 0x1000, VfioDmaMap::READ).unwrap();
    c1.map_dma(map).unwrap();
    assert_ne!(c1.hash_state(), c2.hash_state());
}
