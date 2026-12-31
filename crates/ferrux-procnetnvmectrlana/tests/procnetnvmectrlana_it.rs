use ferrux_procnetnvmectrlana::{
    NvmeCtrlAnaEntry, count_entries, find_by_ana_grp, find_by_ana_state, find_by_ctrl_id,
    parse_into, parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Ctrl  ANAGrp  ANAState  ChgCnt  Inflight  State
nvme0  10  optimized  12  64  live
nvme1  20  non-optimized  4  12  live
nvme2  30  inaccessible  7  0  failed
";

#[test]
fn nvmectrlana_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmeCtrlAnaEntry {
        ctrl_id: "",
        ana_grp: 0,
        ana_state: "",
        change_count: 0,
        inflight: 0,
        state: "",
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_ctrl = find_by_ctrl_id(SAMPLE, "nvme1")?;
    assert_eq!(
        by_ctrl,
        Some(NvmeCtrlAnaEntry {
            ctrl_id: "nvme1",
            ana_grp: 20,
            ana_state: "non-optimized",
            change_count: 4,
            inflight: 12,
            state: "live",
        })
    );
    assert_eq!(find_by_ctrl_id(SAMPLE, "nvme9")?, None);

    let by_grp = find_by_ana_grp(SAMPLE, 30)?;
    assert_eq!(by_grp.map(|e| e.state), Some("failed"));
    assert_eq!(find_by_ana_grp(SAMPLE, 99)?, None);

    let by_ana = find_by_ana_state(SAMPLE, "optimized")?;
    assert_eq!(by_ana.map(|e| e.inflight), Some(64));
    assert_eq!(find_by_ana_state(SAMPLE, "change")?, None);

    let single = parse_line("nvme3 4294967295 optimized 999999999999 4294967295 live")?;
    assert_eq!(single.ana_grp, u32::MAX);
    assert_eq!(single.inflight, u32::MAX);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Ctrl  ANAGrp  ANAState  ChgCnt  Inflight  State\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmectrlana_rejections() {
    // Missing field
    assert_eq!(parse_line("nvme0 10 optimized 12 64"), Err(Errno::Einval));
    // Extra field
    assert_eq!(
        parse_line("nvme0 10 optimized 12 64 live extra"),
        Err(Errno::Einval)
    );
    // Numeric overflows / invalid
    assert_eq!(
        parse_line("nvme0 4294967296 optimized 12 64 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 10 optimized -1 64 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 10 optimized 12 4294967296 live"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "nvme0 10 optimized 12 64 live\nCtrl ANAGrp ANAState ChgCnt Inflight State\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmeCtrlAnaEntry {
        ctrl_id: "",
        ana_grp: 0,
        ana_state: "",
        change_count: 0,
        inflight: 0,
        state: "",
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
