use ferrux_procnetnvmepredict::{
    NvmePredictEntry, count_entries, find_by_ctrl_id, find_by_nvmset_id, find_by_window_mode,
    parse_into, parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Ctrl  NVMSet  Window  DTWINReads  DTWINWrites  DTWINTimeMs
nvme0  1  dtwin  120000  45000  5000
nvme0  2  ndwin  80000  15000  1200
nvme1  3  dtwin  250000  90000  8000
";

#[test]
fn nvmepredict_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmePredictEntry {
        ctrl_id: "",
        nvmset_id: 0,
        window_mode: "",
        dtwin_reads: 0,
        dtwin_writes: 0,
        dtwin_time_ms: 0,
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_ctrl = find_by_ctrl_id(SAMPLE, "nvme1")?;
    assert_eq!(
        by_ctrl,
        Some(NvmePredictEntry {
            ctrl_id: "nvme1",
            nvmset_id: 3,
            window_mode: "dtwin",
            dtwin_reads: 250_000,
            dtwin_writes: 90_000,
            dtwin_time_ms: 8_000,
        })
    );
    assert_eq!(find_by_ctrl_id(SAMPLE, "nvme9")?, None);

    let by_set = find_by_nvmset_id(SAMPLE, 2)?;
    assert_eq!(by_set.map(|e| e.window_mode), Some("ndwin"));
    assert_eq!(find_by_nvmset_id(SAMPLE, 99)?, None);

    let by_mode = find_by_window_mode(SAMPLE, "ndwin")?;
    assert_eq!(by_mode.map(|e| e.nvmset_id), Some(2));
    assert_eq!(find_by_window_mode(SAMPLE, "unknown")?, None);

    let single = parse_line("nvme2 65535 dtwin 10 20 30")?;
    assert_eq!(single.nvmset_id, 65535);
    assert_eq!(single.dtwin_time_ms, 30);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Ctrl  NVMSet  Window  DTWINReads  DTWINWrites  DTWINTimeMs\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmepredict_rejections() {
    // Missing field
    assert_eq!(parse_line("nvme0 1 dtwin 10 20"), Err(Errno::Einval));
    // Extra field
    assert_eq!(
        parse_line("nvme0 1 dtwin 10 20 30 extra"),
        Err(Errno::Einval)
    );
    // Numeric overflows / invalid
    assert_eq!(
        parse_line("nvme0 65536 dtwin 10 20 30"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 dtwin bad 20 30"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 dtwin 10 -1 30"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 dtwin 10 20 nope"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "nvme0 1 dtwin 10 20 30\nCtrl NVMSet Window DTWINReads DTWINWrites DTWINTimeMs\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmePredictEntry {
        ctrl_id: "",
        nvmset_id: 0,
        window_mode: "",
        dtwin_reads: 0,
        dtwin_writes: 0,
        dtwin_time_ms: 0,
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
