use ferrux_types::{DeterministicHasher, Errno};
use ferrux_virtio_pci::{
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_LEN, VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_CAP_PCI_CFG,
    VIRTIO_PCI_CAP_VNDR_ID, VIRTIO_PCI_MAX_BAR, VIRTIO_PCI_NOTIFY_CAP_LEN, VirtioPciCap,
    VirtioPciNotifyCap, is_valid_cfg_type,
};

#[test]
fn cap_and_notify_cap_roundtrip() {
    let cap = VirtioPciCap {
        cap_vndr: VIRTIO_PCI_CAP_VNDR_ID,
        cap_next: 0x50,
        cap_len: VIRTIO_PCI_CAP_LEN as u8,
        cfg_type: VIRTIO_PCI_CAP_COMMON_CFG,
        bar: 4,
        id: 0,
        padding: [0, 0],
        offset: 0x1000,
        length: 0x200,
    };
    let raw = cap.encode_le();
    assert!(raw.is_ok());
    let Ok(raw) = raw else {
        return;
    };
    assert_eq!(raw.len(), VIRTIO_PCI_CAP_LEN);
    assert_eq!(VirtioPciCap::decode_le(&raw), Ok(cap));

    let notify = VirtioPciNotifyCap {
        cap: VirtioPciCap {
            cap_vndr: VIRTIO_PCI_CAP_VNDR_ID,
            cap_next: 0x64,
            cap_len: VIRTIO_PCI_NOTIFY_CAP_LEN as u8,
            cfg_type: VIRTIO_PCI_CAP_NOTIFY_CFG,
            bar: VIRTIO_PCI_MAX_BAR,
            id: 1,
            padding: [0, 0],
            offset: 0x3000,
            length: 0x1000,
        },
        notify_off_multiplier: 4,
    };
    let nraw = notify.encode_le();
    assert!(nraw.is_ok());
    let Ok(nraw) = nraw else {
        return;
    };
    assert_eq!(nraw.len(), VIRTIO_PCI_NOTIFY_CAP_LEN);
    assert_eq!(VirtioPciNotifyCap::decode_le(&nraw), Ok(notify));

    // Standard cfg_type checks
    for t in [
        VIRTIO_PCI_CAP_COMMON_CFG,
        VIRTIO_PCI_CAP_NOTIFY_CFG,
        VIRTIO_PCI_CAP_ISR_CFG,
        VIRTIO_PCI_CAP_DEVICE_CFG,
        VIRTIO_PCI_CAP_PCI_CFG,
    ] {
        assert!(is_valid_cfg_type(t));
    }
    assert!(!is_valid_cfg_type(0));
    assert!(!is_valid_cfg_type(6));
}

#[test]
fn invalid_vendor_bar_cap_len_and_overflow_rejected() {
    let bad_vndr = VirtioPciCap {
        cap_vndr: 0x08,
        ..VirtioPciCap::default()
    };
    assert_eq!(bad_vndr.encode_le(), Err(Errno::Einval));

    let bad_bar = VirtioPciCap {
        bar: 6,
        ..VirtioPciCap::default()
    };
    assert_eq!(bad_bar.encode_le(), Err(Errno::Einval));

    let bad_len = VirtioPciCap {
        cap_len: 15,
        ..VirtioPciCap::default()
    };
    assert_eq!(bad_len.encode_le(), Err(Errno::Einval));

    let overflow = VirtioPciCap {
        offset: u32::MAX,
        length: 1,
        ..VirtioPciCap::default()
    };
    assert_eq!(overflow.encode_le(), Err(Errno::Einval));

    let bad_cfg = VirtioPciCap {
        cfg_type: 9,
        ..VirtioPciCap::default()
    };
    assert_eq!(bad_cfg.encode_le(), Err(Errno::Einval));

    // Notify cap requires cap_len >= 20 and cfg_type == NOTIFY_CFG
    let short_notify = VirtioPciNotifyCap {
        cap: VirtioPciCap {
            cap_len: 16,
            cfg_type: VIRTIO_PCI_CAP_NOTIFY_CFG,
            ..VirtioPciCap::default()
        },
        notify_off_multiplier: 4,
    };
    assert_eq!(short_notify.encode_le(), Err(Errno::Einval));

    let wrong_notify_type = VirtioPciNotifyCap {
        cap: VirtioPciCap {
            cap_len: 20,
            cfg_type: VIRTIO_PCI_CAP_ISR_CFG,
            ..VirtioPciCap::default()
        },
        notify_off_multiplier: 4,
    };
    assert_eq!(wrong_notify_type.encode_le(), Err(Errno::Einval));

    // Buffer truncation checks
    assert_eq!(
        VirtioPciCap::decode_le(&[0u8; VIRTIO_PCI_CAP_LEN - 1]),
        Err(Errno::Einval)
    );
    assert_eq!(
        VirtioPciNotifyCap::decode_le(&[0u8; VIRTIO_PCI_NOTIFY_CAP_LEN - 1]),
        Err(Errno::Einval)
    );
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let c1 = VirtioPciCap {
        offset: 0x100,
        length: 0x40,
        ..VirtioPciCap::default()
    };
    let c2 = c1;
    let c3 = VirtioPciCap {
        offset: 0x200,
        ..c1
    };

    let mut h1 = DeterministicHasher::new();
    c1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    c2.hash_state(&mut h2);
    let mut h3 = DeterministicHasher::new();
    c3.hash_state(&mut h3);
    assert_eq!(h1.finish(), h2.finish());
    assert_ne!(h1.finish(), h3.finish());

    let n1 = VirtioPciNotifyCap {
        notify_off_multiplier: 2,
        ..VirtioPciNotifyCap::default()
    };
    let n2 = VirtioPciNotifyCap {
        notify_off_multiplier: 4,
        ..n1
    };
    let mut hn1 = DeterministicHasher::new();
    n1.hash_state(&mut hn1);
    let mut hn2 = DeterministicHasher::new();
    n2.hash_state(&mut hn2);
    assert_ne!(hn1.finish(), hn2.finish());
}
