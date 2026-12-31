use ferrux_procnetnvmeaer::{
    NvmeAerEntry, count_entries, find_by_ctrl_id, find_by_event_type, find_by_log_page,
    parse_into, parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Ctrl  EventType  EventInfo  LogPage  Seq  TsMs
nvme0  0x01  0x02  0x02  101  1700000001000
nvme0  02  00  0x03  102  1700000002000
nvme1  0X06  0x00  0x0c  201  1700000003000
";

#[test]
fn nvmeaer_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmeAerEntry {
        ctrl_id: "",
        event_type: 0,
        event_info: 0,
        log_page: 0,
        seq: 0,
        ts_ms: 0,
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_ctrl = find_by_ctrl_id(SAMPLE, "nvme1")?;
    assert_eq!(
        by_ctrl,
        Some(NvmeAerEntry {
            ctrl_id: "nvme1",
            event_type: 0x06,
            event_info: 0x00,
            log_page: 0x0c,
            seq: 201,
            ts_ms: 1_700_000_003_000,
        })
    );
    assert_eq!(find_by_ctrl_id(SAMPLE, "nvme9")?, None);

    let by_type = find_by_event_type(SAMPLE, 0x02)?;
    assert_eq!(by_type.map(|e| e.seq), Some(102));
    assert_eq!(find_by_event_type(SAMPLE, 0xff)?, None);

    let by_page = find_by_log_page(SAMPLE, 0x0c)?;
    assert_eq!(by_page.map(|e| e.ctrl_id), Some("nvme1"));
    assert_eq!(find_by_log_page(SAMPLE, 0xfe)?, None);

    let single = parse_line("nvme2 0 1 ff 9 100")?;
    assert_eq!(single.log_page, 0xff);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Ctrl  EventType  EventInfo  LogPage  Seq  TsMs\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmeaer_rejections() {
    // Missing field
    assert_eq!(parse_line("nvme0 0x01 0x02 0x02 10"), Err(Errno::Einval));
    // Extra field
    assert_eq!(
        parse_line("nvme0 0x01 0x02 0x02 10 100 extra"),
        Err(Errno::Einval)
    );
    // Invalid hex / overflow u8
    assert_eq!(
        parse_line("nvme0 0x100 0x02 0x02 10 100"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 0x 0x02 0x02 10 100"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 0x01 +02 0x02 10 100"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 0x01 0x02 zz 10 100"),
        Err(Errno::Einval)
    );
    // Invalid seq / ts_ms
    assert_eq!(
        parse_line("nvme0 0x01 0x02 0x02 bad 100"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 0x01 0x02 0x02 10 -1"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "nvme0 0x01 0x02 0x02 10 100\nCtrl EventType EventInfo LogPage Seq TsMs\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmeAerEntry {
        ctrl_id: "",
        event_type: 0,
        event_info: 0,
        log_page: 0,
        seq: 0,
        ts_ms: 0,
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
