use ferrux_procnetnvmefirmware::{
    NvmeFirmwareEntry, count_entries, find_by_active, find_by_ctrl_id, find_by_slot, parse_into,
    parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Ctrl  Slot  Revision  Active  Writable  State
nvme0  1  1B2QEXF7  true  false  valid
nvme0  2  2B2QEXF7  false  true  pending
nvme1  3  3A0QEXG9  1  0  active
";

#[test]
fn nvmefirmware_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmeFirmwareEntry {
        ctrl_id: "",
        slot: 0,
        revision: "",
        active: false,
        writable: false,
        state: "",
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_ctrl = find_by_ctrl_id(SAMPLE, "nvme1")?;
    assert_eq!(
        by_ctrl,
        Some(NvmeFirmwareEntry {
            ctrl_id: "nvme1",
            slot: 3,
            revision: "3A0QEXG9",
            active: true,
            writable: false,
            state: "active",
        })
    );
    assert_eq!(find_by_ctrl_id(SAMPLE, "nvme9")?, None);

    let by_slot = find_by_slot(SAMPLE, 2)?;
    assert_eq!(by_slot.map(|e| e.revision), Some("2B2QEXF7"));
    assert_eq!(find_by_slot(SAMPLE, 9)?, None);

    let by_active = find_by_active(SAMPLE, false)?;
    assert_eq!(by_active.map(|e| e.slot), Some(2));
    let by_active_true = find_by_active(SAMPLE, true)?;
    assert_eq!(by_active_true.map(|e| e.slot), Some(1));

    let single = parse_line("nvme2 4 4C0QEXF1 no yes empty")?;
    assert!(!single.active);
    assert!(single.writable);
    assert_eq!(single.state, "empty");

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Ctrl  Slot  Revision  Active  Writable  State\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmefirmware_rejections() {
    // Missing field
    assert_eq!(parse_line("nvme0 1 REV1 true false"), Err(Errno::Einval));
    // Extra field
    assert_eq!(
        parse_line("nvme0 1 REV1 true false valid extra"),
        Err(Errno::Einval)
    );
    // Slot overflow
    assert_eq!(
        parse_line("nvme0 256 REV1 true false valid"),
        Err(Errno::Einval)
    );
    // Invalid bool
    assert_eq!(
        parse_line("nvme0 1 REV1 maybe false valid"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 REV1 true 2 valid"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr = "nvme0 1 REV1 true false valid\nCtrl Slot Revision Active Writable State\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmeFirmwareEntry {
        ctrl_id: "",
        slot: 0,
        revision: "",
        active: false,
        writable: false,
        state: "",
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
