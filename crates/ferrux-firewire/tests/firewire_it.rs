use ferrux_firewire::{
    CSR_MODEL, CSR_NODE_CAPABILITIES, CSR_SPECIFIER_ID, CSR_UNIT, CSR_VENDOR, CSR_VERSION, FwCrc16,
    FwCsrEntry, FwRomHeader,
};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn crc16_itu_t_known_vector_and_tamper_detection() {
    // Standard CRC-16/XMODEM (poly 0x1021, init 0x0000) check value for "123456789"
    assert_eq!(FwCrc16::compute_bytes(b"123456789"), 0x31C3);
    assert_eq!(FwCrc16::compute_bytes(b""), 0x0000);

    let body = [0x3133_3934, 0xF000_A222, 0x0001_0002];
    let hdr = FwRomHeader::encode(1, &body);
    assert!(hdr.is_ok());
    let Ok(hdr) = hdr else {
        return;
    };
    let mut rom = [hdr.to_quadlet(), body[0], body[1], body[2]];
    assert_eq!(FwRomHeader::decode(&rom), Ok(hdr));

    // Flip a bit in covered quadlet
    if let Some(q) = rom.get_mut(2) {
        *q ^= 0x01;
    }
    assert_eq!(FwRomHeader::decode(&rom), Err(Errno::Einval));
}

#[test]
fn rom_header_bounds_validation() {
    assert_eq!(FwRomHeader::encode(0, &[1]), Err(Errno::Einval));
    assert_eq!(FwRomHeader::encode(1, &[]), Err(Errno::Einval));
    assert_eq!(FwRomHeader::encode(3, &[1, 2]), Err(Errno::Einval));
    assert_eq!(FwRomHeader::decode(&[]), Err(Errno::Einval));

    // Truncated ROM (claims crc_len = 2, only 1 body quadlet present)
    let bad_hdr = FwRomHeader {
        info_len: 1,
        crc_len: 2,
        crc: 0,
    };
    assert_eq!(
        FwRomHeader::decode(&[bad_hdr.to_quadlet(), 0x1234_5678]),
        Err(Errno::Einval)
    );
}

#[test]
fn csr_constants_and_entry_roundtrip() {
    assert_eq!(CSR_VENDOR, 0x03);
    assert_eq!(CSR_MODEL, 0x17);
    assert_eq!(CSR_SPECIFIER_ID, 0x12);
    assert_eq!(CSR_VERSION, 0x13);
    assert_eq!(CSR_UNIT, 0x11);
    assert_eq!(CSR_NODE_CAPABILITIES, 0x0C);

    let entry = FwCsrEntry {
        key: CSR_VENDOR,
        value: 0x0012_3456,
    };
    let q = entry.encode_quadlet();
    assert_eq!(FwCsrEntry::decode_quadlet(q), entry);
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let body = [0x3133_3934, 0x0102_0304];
    let Ok(h_a) = FwRomHeader::encode(1, &body) else {
        return;
    };
    let h_b = h_a;
    let h_c = FwRomHeader {
        info_len: 2,
        ..h_a
    };

    let mut d1 = DeterministicHasher::new();
    h_a.hash_state(&mut d1);
    let mut d2 = DeterministicHasher::new();
    h_b.hash_state(&mut d2);
    let mut d3 = DeterministicHasher::new();
    h_c.hash_state(&mut d3);
    assert_eq!(d1.finish(), d2.finish());
    assert_ne!(d1.finish(), d3.finish());
}
