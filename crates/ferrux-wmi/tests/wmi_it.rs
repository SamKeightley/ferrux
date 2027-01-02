#![forbid(unsafe_code)]

use ferrux_types::Errno;
use ferrux_wmi::{
    ACPI_WMI_EVENT, ACPI_WMI_EXPENSIVE, ACPI_WMI_METHOD, ACPI_WMI_STRING, WDG_ENTRY_LEN, WdgEntry,
    WmiRegistry,
};

#[test]
fn wdg_entry_roundtrip_and_flag_helpers() -> Result<(), Errno> {
    let entry = WdgEntry {
        guid: [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18,
        ],
        object_id: [0xD0, 0x00],
        instance_count: 2,
        flags: ACPI_WMI_EVENT | ACPI_WMI_EXPENSIVE,
    };
    assert!(entry.is_event());
    assert!(entry.is_expensive());
    assert!(!entry.is_method());
    assert!(!entry.is_string());
    assert_eq!(entry.notify_id(), Some(0xD0));

    let mut raw = [0u8; WDG_ENTRY_LEN];
    assert_eq!(entry.encode(&mut raw)?, WDG_ENTRY_LEN);
    assert_eq!(WdgEntry::decode(&raw)?, entry);

    // Non-event method entry reports notify_id() == None.
    let method = WdgEntry {
        guid: [0xAA; 16],
        object_id: *b"BA",
        instance_count: 1,
        flags: ACPI_WMI_METHOD | ACPI_WMI_STRING,
    };
    assert!(method.is_method());
    assert!(method.is_string());
    assert_eq!(method.notify_id(), None);

    // Short buffer / unknown flag rejected.
    assert_eq!(WdgEntry::decode(&[0u8; 10]), Err(Errno::Einval));
    assert_eq!(entry.encode(&mut [0u8; 10]), Err(Errno::Enospc));
    let mut bad = raw;
    if let Some(f) = bad.get_mut(19) {
        *f = 0x80;
    }
    assert_eq!(WdgEntry::decode(&bad), Err(Errno::Einval));
    Ok(())
}

#[test]
fn registration_limits_and_event_dispatch() -> Result<(), Errno> {
    let mut reg = WmiRegistry::<2, 2>::new();
    let ev_guid = [0x10; 16];
    let m_guid = [0x20; 16];

    let ev_entry = WdgEntry {
        guid: ev_guid,
        object_id: [0x80, 0x00],
        instance_count: 2,
        flags: ACPI_WMI_EVENT,
    };
    let m_entry = WdgEntry {
        guid: m_guid,
        object_id: *b"WM",
        instance_count: 1,
        flags: ACPI_WMI_METHOD,
    };

    reg.register(ev_entry)?;
    assert_eq!(reg.register(ev_entry), Err(Errno::Eexist));
    reg.register(m_entry)?;
    assert_eq!(
        reg.register(WdgEntry {
            guid: [0x30; 16],
            ..m_entry
        }),
        Err(Errno::Enospc)
    );

    assert_eq!(reg.find_by_guid(&ev_guid), Some(&ev_entry));
    assert_eq!(reg.find_by_notify_id(0x80), Some(&ev_entry));
    assert_eq!(reg.find_by_notify_id(b'W'), None);

    assert_eq!(reg.pop_event(), Err(Errno::Eagain));
    assert_eq!(reg.dispatch_event(0x99, 0), Err(Errno::Enoent));
    assert_eq!(reg.dispatch_event(0x80, 2), Err(Errno::Einval));

    let e1 = reg.dispatch_event(0x80, 0)?;
    let e2 = reg.dispatch_event(0x80, 1)?;
    assert_eq!(reg.dispatch_event(0x80, 0), Err(Errno::Eagain));
    assert_eq!(reg.event_len(), 2);
    assert_eq!(reg.pop_event()?, e1);
    assert_eq!(reg.pop_event()?, e2);
    assert_eq!(reg.event_len(), 0);
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let run = |instance: u8| -> Result<u64, Errno> {
        let mut reg = WmiRegistry::<4, 4>::new();
        reg.register(WdgEntry {
            guid: [0x42; 16],
            object_id: [0xA0, 0x00],
            instance_count: 3,
            flags: ACPI_WMI_EVENT,
        })?;
        let _ = reg.dispatch_event(0xA0, instance)?;
        Ok(reg.hash_state())
    };

    assert_eq!(run(1)?, run(1)?);
    assert_ne!(run(1)?, run(2)?);
    Ok(())
}
