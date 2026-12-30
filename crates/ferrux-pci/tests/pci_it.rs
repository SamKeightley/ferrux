use ferrux_pci::{
    Bdf, PCI_CONFIG_SIZE, PCI_STATUS_CAP_LIST, PciBar, PciCap, PciHeaderType0, decode_bar,
    iter_capabilities,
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
        bars: [
            0xFEBF_0000,
            0x0000_C001,
            0x8000_000C,
            0x0000_0004,
            0,
            0,
        ],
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
    assert_eq!(PciHeaderType0::decode(&cfg), Ok(hdr));

    // Type 1 bridge header rejected by Type 0 decoder.
    if let Some(slot) = cfg.get_mut(0x0E) {
        *slot = 0x01;
    }
    assert_eq!(PciHeaderType0::decode(&cfg), Err(Errno::Einval));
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
fn capability_walk_and_cycle_termination() {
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
    for &(off, id, next) in &[(0x40usize, 0x09u8, 0x50u8), (0x50, 0x11, 0x60), (0x60, 0x01, 0x00)]
    {
        // Separate borrows: write id then next cleanly.
        if let Some(a) = cfg.get_mut(off) {
            *a = id;
        }
        if let Some(b) = cfg.get_mut(off.saturating_add(1)) {
            *b = next;
        }
    }

    let caps: Vec<PciCap> = iter_capabilities(&cfg, 16).collect();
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
    let cyclic: Vec<PciCap> = iter_capabilities(&cfg, 16).collect();
    assert_eq!(cyclic.len(), 3);

    // Verify max_steps bound.
    let bounded: Vec<PciCap> = iter_capabilities(&cfg, 2).collect();
    assert_eq!(bounded.len(), 2);
}
EOF
