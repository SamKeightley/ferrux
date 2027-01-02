use ferrux_firmware::efivar::{
    APPEND_WRITE, BOOTSERVICE_ACCESS, EfivarError, EfivarStore, NON_VOLATILE, RUNTIME_ACCESS,
    VarAttrs, VarKeyRef,
};

const EFI_GLOBAL_GUID: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];

const VENDOR_GUID: [u8; 16] = [
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
];

#[test]
fn crud_and_list_keys() {
    let mut store: EfivarStore<8, 512> = EfivarStore::new();
    let Ok(rt_nv) = VarAttrs::from_raw(NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS) else {
        return;
    };

    assert_eq!(
        store.get(EFI_GLOBAL_GUID, "BootOrder"),
        Err(EfivarError::Enoent)
    );
    assert_eq!(
        store.set(EFI_GLOBAL_GUID, "BootOrder", rt_nv, &[1, 0, 2, 0]),
        Ok(())
    );
    assert_eq!(store.set(VENDOR_GUID, "Custom", rt_nv, b"hello"), Ok(()));

    assert_eq!(
        store.get(EFI_GLOBAL_GUID, "BootOrder"),
        Ok((rt_nv, &[1, 0, 2, 0][..]))
    );
    assert_eq!(store.total_bytes(), 9);

    // Replace existing payload.
    assert_eq!(store.set(VENDOR_GUID, "Custom", rt_nv, b"world!"), Ok(()));
    assert_eq!(
        store.get(VENDOR_GUID, "Custom"),
        Ok((rt_nv, &b"world!"[..]))
    );
    assert_eq!(store.total_bytes(), 10);

    // List keys in canonical slot order.
    let mut keys = [VarKeyRef {
        vendor_guid: [0u8; 16],
        name: &[],
    }; 4];
    let count = store.list_keys(&mut keys);
    assert_eq!(count, 2);
    assert_eq!(keys.first().map(|k| k.name), Some(&b"BootOrder"[..]));
    assert_eq!(keys.get(1).map(|k| k.name), Some(&b"Custom"[..]));

    // Explicit delete.
    assert_eq!(store.delete(EFI_GLOBAL_GUID, "BootOrder"), Ok(()));
    assert_eq!(
        store.get(EFI_GLOBAL_GUID, "BootOrder"),
        Err(EfivarError::Enoent)
    );
    assert_eq!(
        store.delete(EFI_GLOBAL_GUID, "BootOrder"),
        Err(EfivarError::Enoent)
    );
    assert_eq!(store.total_bytes(), 6);
}

#[test]
fn append_write_and_delete_on_empty_payload() {
    let mut store: EfivarStore<4, 256> = EfivarStore::new();
    let Ok(rt) = VarAttrs::from_raw(NON_VOLATILE | RUNTIME_ACCESS) else {
        return;
    };
    let Ok(append_rt) = VarAttrs::from_raw(NON_VOLATILE | RUNTIME_ACCESS | APPEND_WRITE) else {
        return;
    };

    assert_eq!(store.set(VENDOR_GUID, "Log", rt, b"abc"), Ok(()));
    assert_eq!(store.set(VENDOR_GUID, "Log", append_rt, b"def"), Ok(()));
    assert_eq!(store.get(VENDOR_GUID, "Log"), Ok((rt, &b"abcdef"[..])));
    assert_eq!(store.total_bytes(), 6);

    // Empty payload with APPEND_WRITE is a no-op.
    assert_eq!(store.set(VENDOR_GUID, "Log", append_rt, &[]), Ok(()));
    assert_eq!(store.get(VENDOR_GUID, "Log"), Ok((rt, &b"abcdef"[..])));

    // Empty payload without APPEND_WRITE deletes the variable.
    assert_eq!(store.set(VENDOR_GUID, "Log", rt, &[]), Ok(()));
    assert_eq!(store.get(VENDOR_GUID, "Log"), Err(EfivarError::Enoent));
    assert_eq!(store.total_bytes(), 0);
}

#[test]
fn runtime_access_enforcement_and_capacity_limits() {
    let mut store: EfivarStore<2, 16> = EfivarStore::new();
    let Ok(boot_only) = VarAttrs::from_raw(NON_VOLATILE | BOOTSERVICE_ACCESS) else {
        return;
    };
    let Ok(rt) = VarAttrs::from_raw(NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS) else {
        return;
    };

    // Unknown attribute bit and empty name rejected.
    assert_eq!(VarAttrs::from_raw(0x8000_0000), Err(EfivarError::Einval));
    assert_eq!(
        store.set(VENDOR_GUID, "", rt, b"x"),
        Err(EfivarError::Einval)
    );

    // Create boot-only and runtime variables.
    assert_eq!(
        store.set(VENDOR_GUID, "BootSecret", boot_only, b"123456"),
        Ok(())
    );
    assert_eq!(store.set(VENDOR_GUID, "RtVar", rt, b"abcd"), Ok(()));

    // Slot capacity enforced.
    assert_eq!(
        store.set(VENDOR_GUID, "Third", rt, b"x"),
        Err(EfivarError::Enospc)
    );

    // Byte quota enforced on replace (10 used, replacing 4 with 11 => 17 > 16).
    assert_eq!(
        store.set(VENDOR_GUID, "RtVar", rt, b"01234567890"),
        Err(EfivarError::Enospc)
    );
    assert_eq!(store.get(VENDOR_GUID, "RtVar"), Ok((rt, &b"abcd"[..])));

    // After ExitBootServices, boot-only variable access returns EACCES.
    store.set_boot_services_exited(true);
    assert_eq!(
        store.get(VENDOR_GUID, "BootSecret"),
        Err(EfivarError::Eacces)
    );
    assert_eq!(
        store.set(VENDOR_GUID, "BootSecret", boot_only, b"new"),
        Err(EfivarError::Eacces)
    );
    assert_eq!(
        store.delete(VENDOR_GUID, "BootSecret"),
        Err(EfivarError::Eacces)
    );
    assert_eq!(store.get(VENDOR_GUID, "RtVar"), Ok((rt, &b"abcd"[..])));
}

#[test]
fn deterministic_hash_state_matches_identical_runs() {
    fn trace() -> u64 {
        let mut s: EfivarStore<4, 128> = EfivarStore::new();
        let Ok(rt) = VarAttrs::from_raw(NON_VOLATILE | RUNTIME_ACCESS) else {
            return 0;
        };
        let Ok(ap) = VarAttrs::from_raw(NON_VOLATILE | RUNTIME_ACCESS | APPEND_WRITE) else {
            return 0;
        };
        let _ = s.set(EFI_GLOBAL_GUID, "Lang", rt, b"en-AU");
        let _ = s.set(VENDOR_GUID, "Trace", rt, b"12");
        let _ = s.set(VENDOR_GUID, "Trace", ap, b"34");
        s.set_boot_services_exited(true);
        s.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}
