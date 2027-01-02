use ferrux_firmware::smbios::{
    SMBIOS_V2_LEN, SMBIOS_V3_LEN, SmbiosEntry, SmbiosIter, SmbiosV2Entry, SmbiosV3Entry, state_hash,
};
use ferrux_types::Errno;

fn make_v2_entry() -> [u8; SMBIOS_V2_LEN] {
    let mut ep = [0u8; SMBIOS_V2_LEN];
    if let Some(s) = ep.get_mut(0..4) {
        s.copy_from_slice(b"_SM_");
    }
    if let Some(b) = ep.get_mut(0x05) {
        *b = SMBIOS_V2_LEN as u8;
    }
    if let Some(b) = ep.get_mut(0x06) {
        *b = 2;
    }
    if let Some(b) = ep.get_mut(0x07) {
        *b = 8;
    }
    if let Some(s) = ep.get_mut(0x08..0x0A) {
        s.copy_from_slice(&64u16.to_le_bytes());
    }
    if let Some(s) = ep.get_mut(0x10..0x15) {
        s.copy_from_slice(b"_DMI_");
    }
    if let Some(s) = ep.get_mut(0x16..0x18) {
        s.copy_from_slice(&128u16.to_le_bytes());
    }
    if let Some(s) = ep.get_mut(0x18..0x1C) {
        s.copy_from_slice(&0x000F_0000u32.to_le_bytes());
    }
    if let Some(s) = ep.get_mut(0x1C..0x1E) {
        s.copy_from_slice(&3u16.to_le_bytes());
    }

    // Intermediate DMI checksum at 0x15 covers 0x10..0x1F.
    let dmi_sum: u8 = ep
        .get(0x10..0x1F)
        .unwrap_or(&[])
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    if let Some(b) = ep.get_mut(0x15) {
        *b = 0u8.wrapping_sub(dmi_sum);
    }

    // Outer checksum at 0x04 covers 0x00..0x1F.
    let outer_sum: u8 = ep.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    if let Some(b) = ep.get_mut(0x04) {
        *b = 0u8.wrapping_sub(outer_sum);
    }

    ep
}

fn make_v3_entry() -> [u8; SMBIOS_V3_LEN] {
    let mut ep = [0u8; SMBIOS_V3_LEN];
    if let Some(s) = ep.get_mut(0..5) {
        s.copy_from_slice(b"_SM3_");
    }
    if let Some(b) = ep.get_mut(0x06) {
        *b = SMBIOS_V3_LEN as u8;
    }
    if let Some(b) = ep.get_mut(0x07) {
        *b = 3;
    }
    if let Some(b) = ep.get_mut(0x08) {
        *b = 4;
    }
    if let Some(b) = ep.get_mut(0x09) {
        *b = 0;
    }
    if let Some(s) = ep.get_mut(0x0C..0x10) {
        s.copy_from_slice(&512u32.to_le_bytes());
    }
    if let Some(s) = ep.get_mut(0x10..0x18) {
        s.copy_from_slice(&0x0000_0001_000F_0000u64.to_le_bytes());
    }

    let sum: u8 = ep.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    if let Some(b) = ep.get_mut(0x05) {
        *b = 0u8.wrapping_sub(sum);
    }

    ep
}

#[test]
fn entry_point_v2_and_v3_validation_and_checksum_rejection() {
    let mut v2 = make_v2_entry();
    let parsed_v2 = SmbiosV2Entry::parse(&v2);
    assert_eq!(
        parsed_v2,
        Ok(SmbiosV2Entry {
            major: 2,
            minor: 8,
            max_struct_size: 64,
            table_len: 128,
            table_addr: 0x000F_0000,
            num_structs: 3,
        })
    );
    assert!(matches!(SmbiosEntry::parse(&v2), Ok(SmbiosEntry::V2(_))));

    if let Some(b) = v2.get_mut(0x06) {
        *b = b.wrapping_add(1);
    }
    assert_eq!(SmbiosV2Entry::parse(&v2), Err(Errno::Einval));

    let mut v3 = make_v3_entry();
    let parsed_v3 = SmbiosV3Entry::parse(&v3);
    assert_eq!(
        parsed_v3,
        Ok(SmbiosV3Entry {
            major: 3,
            minor: 4,
            docrev: 0,
            max_table_size: 512,
            table_addr: 0x0000_0001_000F_0000,
        })
    );
    assert!(matches!(SmbiosEntry::parse(&v3), Ok(SmbiosEntry::V3(_))));

    if let Some(b) = v3.get_mut(0x07) {
        *b = b.wrapping_add(1);
    }
    assert_eq!(SmbiosV3Entry::parse(&v3), Err(Errno::Einval));
}

#[test]
fn structure_iteration_string_lookup_and_truncation_rejection() {
    let mut table = Vec::new();
    // Type 0 (BIOS Info), length 6, handle 0x0001, strings "Ferrux", "1.0"
    table.extend_from_slice(&[0, 6, 0x01, 0x00, 1, 2]);
    table.extend_from_slice(b"Ferrux\x001.0\0\0");
    // Type 127 (End-of-table), length 4, handle 0x0002, empty string table
    table.extend_from_slice(&[127, 4, 0x02, 0x00, 0, 0]);

    let items: Result<Vec<_>, Errno> = SmbiosIter::new(&table).collect();
    assert!(items.is_ok());
    if let Ok(list) = items {
        assert_eq!(list.len(), 2);
        if let Some(s0) = list.first() {
            assert_eq!(s0.struct_type, 0);
            assert_eq!(s0.handle, 0x0001);
            assert_eq!(s0.get_string(0), Err(Errno::Einval));
            assert_eq!(s0.get_string(1), Ok("Ferrux"));
            assert_eq!(s0.get_string(2), Ok("1.0"));
            assert_eq!(s0.get_string(3), Err(Errno::Enoent));
        }
        if let Some(s1) = list.get(1) {
            assert_eq!(s1.struct_type, 127);
            assert_eq!(s1.handle, 0x0002);
        }
    }

    // Deterministic hash matches across repeated calls.
    let h1 = state_hash(&table);
    let h2 = state_hash(&table);
    assert!(h1.is_ok());
    assert_eq!(h1, h2);

    // Truncated/unterminated table rejected with EINVAL.
    let bad_table = [0u8, 4, 0x01, 0x00, b'A', b'B', 0];
    let bad_res: Result<Vec<_>, Errno> = SmbiosIter::new(&bad_table).collect();
    assert_eq!(bad_res, Err(Errno::Einval));
    assert_eq!(state_hash(&bad_table), Err(Errno::Einval));
}

#[test]
fn entry_point_checksums_full_ep_len_and_iter_stops_at_type_127() {
    // V2 entry point with ep_len = 33 (2 extra trailing bytes): checksum must cover all 33 bytes.
    let mut v2_ext = [0u8; 33];
    let base_v2 = make_v2_entry();
    if let Some(dst) = v2_ext.get_mut(..SMBIOS_V2_LEN) {
        dst.copy_from_slice(&base_v2);
    }
    if let Some(b) = v2_ext.get_mut(0x05) {
        *b = 33;
    }
    if let Some(b) = v2_ext.get_mut(31) {
        *b = 0x12;
    }
    if let Some(b) = v2_ext.get_mut(32) {
        *b = 0x34;
    }
    // Recompute outer checksum over 0..33.
    if let Some(b) = v2_ext.get_mut(0x04) {
        *b = 0;
    }
    let sum: u8 = v2_ext.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    if let Some(b) = v2_ext.get_mut(0x04) {
        *b = 0u8.wrapping_sub(sum);
    }
    assert!(SmbiosV2Entry::parse(&v2_ext).is_ok());
    // Truncated buffer shorter than ep_len rejected.
    assert_eq!(
        SmbiosV2Entry::parse(v2_ext.get(..SMBIOS_V2_LEN).unwrap_or(&[])),
        Err(Errno::Einval)
    );
    // Corrupting byte 32 (past 31) invalidates the ..ep_len checksum.
    if let Some(b) = v2_ext.get_mut(32) {
        *b = b.wrapping_add(1);
    }
    assert_eq!(SmbiosV2Entry::parse(&v2_ext), Err(Errno::Einval));

    // V3 entry point with ep_len = 26 (2 extra trailing bytes).
    let mut v3_ext = [0u8; 26];
    let base_v3 = make_v3_entry();
    if let Some(dst) = v3_ext.get_mut(..SMBIOS_V3_LEN) {
        dst.copy_from_slice(&base_v3);
    }
    if let Some(b) = v3_ext.get_mut(0x06) {
        *b = 26;
    }
    if let Some(b) = v3_ext.get_mut(24) {
        *b = 0x55;
    }
    if let Some(b) = v3_ext.get_mut(0x05) {
        *b = 0;
    }
    let sum3: u8 = v3_ext.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    if let Some(b) = v3_ext.get_mut(0x05) {
        *b = 0u8.wrapping_sub(sum3);
    }
    assert!(SmbiosV3Entry::parse(&v3_ext).is_ok());
    if let Some(b) = v3_ext.get_mut(25) {
        *b = 0x01;
    }
    assert_eq!(SmbiosV3Entry::parse(&v3_ext), Err(Errno::Einval));

    // Table walk stops at Type 127 (End-of-Table), ignoring trailing garbage/padding bytes.
    let mut table = Vec::new();
    table.extend_from_slice(&[0, 4, 0x01, 0x00, 0, 0]);
    table.extend_from_slice(&[127, 4, 0x02, 0x00, 0, 0]);
    // Trailing malformed bytes after Type 127 must NOT be walked or cause Err.
    table.extend_from_slice(&[0xFF, 0x01, 0xAA]);
    let items: Result<Vec<_>, Errno> = SmbiosIter::new(&table).collect();
    assert!(items.is_ok());
    if let Ok(list) = items {
        assert_eq!(list.len(), 2);
        assert_eq!(list.get(1).map(|s| s.struct_type), Some(127));
    }
}
