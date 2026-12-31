use ferrux_procnetnvmereset::{
    NvmeResetEntry, count_entries, find_by_ctrl_id, find_by_reset_type, find_by_status, parse_into,
    parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Ctrl  ResetType  Count  LastTsMs  Reason  Status
nvme0  soft  3  1700000001000  timeout  ok
nvme0  subsystem  1  1700000002000  admin_cmd  pending
nvme1  flr  2  1700000003000  error_recovery  failed
";

#[test]
fn nvmereset_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmeResetEntry {
        ctrl_id: "",
        reset_type: "",
        count: 0,
        last_ts_ms: 0,
        reason: "",
        status: "",
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_ctrl = find_by_ctrl_id(SAMPLE, "nvme1")?;
    assert_eq!(
        by_ctrl,
        Some(NvmeResetEntry {
            ctrl_id: "nvme1",
            reset_type: "flr",
            count: 2,
            last_ts_ms: 1_700_000_003_000,
            reason: "error_recovery",
            status: "failed",
        })
    );
    assert_eq!(find_by_ctrl_id(SAMPLE, "nvme9")?, None);

    let by_type = find_by_reset_type(SAMPLE, "subsystem")?;
    assert_eq!(by_type.map(|e| e.reason), Some("admin_cmd"));
    assert_eq!(find_by_reset_type(SAMPLE, "hard")?, None);

    let by_status = find_by_status(SAMPLE, "failed")?;
    assert_eq!(by_status.map(|e| e.ctrl_id), Some("nvme1"));
    assert_eq!(find_by_status(SAMPLE, "unknown")?, None);

    let single = parse_line("nvme2 hard 5 42000 link_down ok")?;
    assert_eq!(single.count, 5);
    assert_eq!(single.last_ts_ms, 42_000);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Ctrl  ResetType  Count  LastTsMs  Reason  Status\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmereset_rejections() {
    // Missing field
    assert_eq!(
        parse_line("nvme0 soft 1 100 timeout"),
        Err(Errno::Einval)
    );
    // Extra field
    assert_eq!(
        parse_line("nvme0 soft 1 100 timeout ok extra"),
        Err(Errno::Einval)
    );
    // Invalid count
    assert_eq!(
        parse_line("nvme0 soft abc 100 timeout ok"),
        Err(Errno::Einval)
    );
    // Invalid last_ts_ms
    assert_eq!(
        parse_line("nvme0 soft 1 -5 timeout ok"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "nvme0 soft 1 100 timeout ok\nCtrl ResetType Count LastTsMs Reason Status\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmeResetEntry {
        ctrl_id: "",
        reset_type: "",
        count: 0,
        last_ts_ms: 0,
        reason: "",
        status: "",
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
