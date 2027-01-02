use ferrux_pci::{
    Bdf, PCI_CONFIG_SIZE, PCI_ECAM_FUNC_SIZE, PCI_HEADER_SIZE, PCI_STATUS_CAP_LIST,
    PCI_VENDOR_ID_NONE, PciBar, PciBarInfo, PciCap, PciExtCap, PciHeaderType0, decode_bar,
    decode_bar_size, decode_bar_with_size, iter_capabilities, iter_ext_capabilities,
    validate_bar_alignment,
};
use ferrux_types::Errno;

#[test]
fn bdf_validation_and_ecam_offset() {
    let bdf = Bdf::new(0x02, 0x1F, 0x07);
    assert!(bdf.is_ok());
    if let Ok(addr) = bdf {
        assert_eq!(addr.ecam_offset(0x00), Ok(0x002F_F000));
        assert_eq!(addr.ecam_offset(0xFFF), Ok(0x002F_FFFF));
        assert_eq!(addr.ecam_offset(0x1000), Err(Errno::Einval));
    }

    assert_eq!(Bdf::new(0, 32, 0), Err(Errno::Einval));
    assert_eq!(Bdf::new(0, 0, 8), Err(Errno::Einval));

    let invalid = Bdf {
        bus: 0,
        device: 32,
        function: 0,
    };
    assert!(!invalid.is_valid());
    assert_eq!(invalid.ecam_offset(0), Err(Errno::Einval));
}

#[test]
fn header_type0_roundtrip_and_type_rejection() {
    let hdr = PciHeaderType0 {
        vendor_id: 0x1AF4,
        device_id: 0x1041,
        command: 0x0007,
        status: PCI_STATUS_CAP_LIST,
        revision_id: 0x01,
        prog_if: 0x00,
        subclass: 0x00,
        class_code: 0x02,
        cache_line_size: 0x10,
        latency_timer: 0x00,
        header_type: 0x80, // Type 0 + multifunction bit
        bist: 0x00,
        bars: [0xFEBF_0000, 0x0000_C001, 0x8000_000C, 0x0000_0004, 0, 0],
        cardbus_cis_ptr: 0,
        subsystem_vendor_id: 0x1AF4,
        subsystem_id: 0x1100,
        expansion_rom_base: 0xFEBC_0000,
        capabilities_ptr: 0x40,
        interrupt_line: 0x0B,
        interrupt_pin: 0x01,
        min_grant: 0x00,
        max_latency: 0x00,
    };

    let mut cfg = [0u8; PCI_CONFIG_SIZE];
    hdr.encode(&mut cfg);
    let decoded = PciHeaderType0::decode(&cfg);
    assert_eq!(decoded, Ok(hdr));
    if let Ok(d) = decoded {
        assert!(d.is_multifunction());
        assert!(d.has_cap_list());
        assert!(d.is_present());
    }

    // Bounded slice decode accepts exact 64-byte header and rejects 63 bytes.
    assert_eq!(
        cfg.get(..PCI_HEADER_SIZE).map(PciHeaderType0::decode_slice),
        Some(Ok(hdr))
    );
    assert_eq!(
        cfg.get(..PCI_HEADER_SIZE.saturating_sub(1))
            .map(PciHeaderType0::decode_slice),
        Some(Err(Errno::Einval))
    );

    // Type 1 bridge header rejected by Type 0 decoder.
    if let Some(slot) = cfg.get_mut(0x0E) {
        *slot = 0x01;
    }
    assert_eq!(PciHeaderType0::decode(&cfg), Err(Errno::Einval));
}

#[test]
fn header_present_rejects_unpopulated_vendor_id() {
    let mut cfg = [0u8; PCI_CONFIG_SIZE];
    let hdr = PciHeaderType0 {
        vendor_id: PCI_VENDOR_ID_NONE,
        device_id: 0xFFFF,
        ..PciHeaderType0::default()
    };
    hdr.encode(&mut cfg);
    assert!(!hdr.is_present());
    assert_eq!(PciHeaderType0::decode_present(&cfg), Err(Errno::Enodev));
}

#[test]
fn bar_decoding_mem32_mem64_and_io() {
    let bars: [u32; 6] = [
        0xFEBF_0008, // Mem32 prefetchable
        0x0000_C001, // I/O
        0x8000_000C, // Mem64 prefetchable (low)
        0x0000_0004, // Mem64 (high)
        0x0000_0000, // Unimplemented
        0x0000_0004, // Truncated Mem64 at last slot -> invalid
    ];

    assert_eq!(
        decode_bar(&bars, 0),
        Ok((
            PciBar::Memory32 {
                base: 0xFEBF_0000,
                prefetchable: true,
            },
            1
        ))
    );
    assert_eq!(decode_bar(&bars, 1), Ok((PciBar::Io { base: 0xC000 }, 1)));
    assert_eq!(
        decode_bar(&bars, 2),
        Ok((
            PciBar::Memory64 {
                base: 0x0000_0004_8000_0000,
                prefetchable: true,
            },
            2
        ))
    );
    assert_eq!(decode_bar(&bars, 4), Ok((PciBar::None, 1)));
    assert_eq!(decode_bar(&bars, 5), Err(Errno::Einval));
    assert_eq!(decode_bar(&bars, 6), Err(Errno::Einval));
}

#[test]
fn bar_sizing_and_alignment_validation() {
    let bars: [u32; 6] = [
        0xFEBF_0008, // Mem32 64 KiB aligned
        0x0000_C001, // I/O 256 bytes aligned
        0x8000_000C, // Mem64 16 MiB aligned (low)
        0x0000_0004, // Mem64 (high)
        0x0000_0000, // Unimplemented
        0x0000_0000,
    ];
    let masks: [u32; 6] = [
        0xFFFF_0008, // 64 KiB Mem32
        0xFFFF_FF01, // 256 B I/O
        0xFF00_000C, // 16 MiB Mem64 (low)
        0xFFFF_FFFF, // Mem64 (high)
        0x0000_0000,
        0x0000_0000,
    ];

    assert_eq!(decode_bar_size(&masks, 0), Ok((0x1_0000, 1)));
    assert_eq!(decode_bar_size(&masks, 1), Ok((0x100, 1)));
    assert_eq!(decode_bar_size(&masks, 2), Ok((0x100_0000, 2)));
    assert_eq!(decode_bar_size(&masks, 4), Ok((0, 1)));

    assert_eq!(
        decode_bar_with_size(&bars, &masks, 0),
        Ok(PciBarInfo {
            bar: PciBar::Memory32 {
                base: 0xFEBF_0000,
                prefetchable: true,
            },
            size: 0x1_0000,
            slots_consumed: 1,
        })
    );
    assert_eq!(
        decode_bar_with_size(&bars, &masks, 1),
        Ok(PciBarInfo {
            bar: PciBar::Io { base: 0xC000 },
            size: 0x100,
            slots_consumed: 1,
        })
    );
    assert_eq!(
        decode_bar_with_size(&bars, &masks, 2),
        Ok(PciBarInfo {
            bar: PciBar::Memory64 {
                base: 0x0000_0004_8000_0000,
                prefetchable: true,
            },
            size: 0x100_0000,
            slots_consumed: 2,
        })
    );

    // Unaligned Mem32 rejected.
    let misaligned = PciBar::Memory32 {
        base: 0xFEBF_1000,
        prefetchable: false,
    };
    assert!(!misaligned.is_aligned(0x1_0000));
    assert_eq!(
        validate_bar_alignment(misaligned, 0x1_0000),
        Err(Errno::Einval)
    );

    // Non-power-of-two size rejected.
    assert_eq!(
        validate_bar_alignment(
            PciBar::Memory32 {
                base: 0x1000_0000,
                prefetchable: false,
            },
            0x3000
        ),
        Err(Errno::Einval)
    );

    // Address-space overflow rejected.
    assert_eq!(
        validate_bar_alignment(
            PciBar::Memory32 {
                base: 0xFFFF_0000,
                prefetchable: false,
            },
            0x2_0000
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        validate_bar_alignment(
            PciBar::Memory64 {
                base: 0xFFFF_FFFF_FFFF_F000,
                prefetchable: true,
            },
            0x2000
        ),
        Err(Errno::Einval)
    );

    // Slot-width mismatch (Mem32 bar paired with Mem64 mask) rejected.
    let mismatched_masks: [u32; 6] = [0xFFFF_000C, 0xFFFF_FFFF, 0, 0, 0, 0];
    assert_eq!(
        decode_bar_with_size(&bars, &mismatched_masks, 0),
        Err(Errno::Einval)
    );

    // Zero address mask and non-power-of-two mask rejected.
    let bad_masks: [u32; 6] = [0x0000_0008, 0xFFFD_0000, 0, 0, 0, 0x0000_0004];
    assert_eq!(decode_bar_size(&bad_masks, 0), Err(Errno::Einval));
    assert_eq!(decode_bar_size(&bad_masks, 1), Err(Errno::Einval));
    assert_eq!(decode_bar_size(&bad_masks, 5), Err(Errno::Einval));
}

#[test]
fn capability_walk_cycle_and_truncation() {
    let mut cfg = [0u8; PCI_CONFIG_SIZE];
    let hdr = PciHeaderType0 {
        vendor_id: 0x1234,
        device_id: 0x5678,
        status: PCI_STATUS_CAP_LIST,
        capabilities_ptr: 0x40,
        ..PciHeaderType0::default()
    };
    hdr.encode(&mut cfg);

    // 0x40 -> Vendor (0x09), next 0x50
    // 0x50 -> MSI-X (0x11), next 0x60
    // 0x60 -> PM (0x01), next 0x00
    for &(off, id, next) in &[
        (0x40usize, 0x09u8, 0x50u8),
        (0x50, 0x11, 0x60),
        (0x60, 0x01, 0x00),
    ] {
        if let Some(a) = cfg.get_mut(off) {
            *a = id;
        }
        if let Some(b) = cfg.get_mut(off.saturating_add(1)) {
            *b = next;
        }
    }

    let mut iter = iter_capabilities(&cfg, 16);
    let caps: Vec<PciCap> = iter.by_ref().collect();
    assert!(!iter.cycle_detected());
    assert!(!iter.is_truncated());
    assert_eq!(
        caps,
        vec![
            PciCap {
                id: 0x09,
                offset: 0x40,
                next: 0x50,
            },
            PciCap {
                id: 0x11,
                offset: 0x50,
                next: 0x60,
            },
            PciCap {
                id: 0x01,
                offset: 0x60,
                next: 0x00,
            },
        ]
    );

    // Introduce a cycle: 0x60 -> 0x40.
    if let Some(b) = cfg.get_mut(0x61) {
        *b = 0x40;
    }
    let mut cyclic_iter = iter_capabilities(&cfg, 16);
    let cyclic: Vec<PciCap> = cyclic_iter.by_ref().collect();
    assert_eq!(cyclic.len(), 3);
    assert!(cyclic_iter.cycle_detected());
    assert!(!cyclic_iter.is_truncated());

    // Verify max_steps bound sets is_truncated.
    let mut bounded_iter = iter_capabilities(&cfg, 2);
    let bounded: Vec<PciCap> = bounded_iter.by_ref().collect();
    assert_eq!(bounded.len(), 2);
    assert!(bounded_iter.is_truncated());
}

#[test]
fn ext_capability_walk_and_cycle_detection() {
    let mut ecam = vec![0u8; usize::from(PCI_ECAM_FUNC_SIZE)];
    let write_hdr = |buf: &mut [u8], off: usize, id: u16, ver: u8, next: u16| {
        let raw = u32::from(id) | (u32::from(ver & 0x0F) << 16) | (u32::from(next & 0x0FFF) << 20);
        if let Some(dst) = buf.get_mut(off..off.saturating_add(4)) {
            dst.copy_from_slice(&raw.to_le_bytes());
        }
    };

    // 0x100 -> AER (0x0001 v2), next 0x140
    // 0x140 -> DSN (0x0003 v1), next 0x000
    write_hdr(&mut ecam, 0x100, 0x0001, 2, 0x140);
    write_hdr(&mut ecam, 0x140, 0x0003, 1, 0x000);

    let mut iter = iter_ext_capabilities(&ecam, 8);
    let caps: Vec<PciExtCap> = iter.by_ref().collect();
    assert!(!iter.cycle_detected());
    assert!(!iter.is_truncated());
    assert_eq!(
        caps,
        vec![
            PciExtCap {
                id: 0x0001,
                version: 2,
                offset: 0x100,
                next: 0x140,
            },
            PciExtCap {
                id: 0x0003,
                version: 1,
                offset: 0x140,
                next: 0x000,
            },
        ]
    );

    // Cycle: 0x140 -> 0x100.
    write_hdr(&mut ecam, 0x140, 0x0003, 1, 0x100);
    let mut cyclic_iter = iter_ext_capabilities(&ecam, 8);
    let cyclic: Vec<PciExtCap> = cyclic_iter.by_ref().collect();
    assert_eq!(cyclic.len(), 2);
    assert!(cyclic_iter.cycle_detected());

    // Short slice yields empty iterator cleanly.
    assert_eq!(
        ecam.get(..0x100)
            .map(|s| iter_ext_capabilities(s, 8).count()),
        Some(0)
    );
}
