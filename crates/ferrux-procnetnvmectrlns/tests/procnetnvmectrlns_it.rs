use ferrux_procnetnvmectrlns::{
    NvmeCtrlNsEntry, count_entries, find_by_ana_state, find_by_ctrl_id, find_by_nsid, parse_into,
    parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Ctrl  NSID  ANAGrp  ANAState  Queues  State
nvme0  1  10  optimized  16  live
nvme1  2  20  non-optimized  8  live
nvme2  3  30  inaccessible  0  resetting
";

#[test]
fn nvmectrlns_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmeCtrlNsEntry {
        ctrl_id: "",
        nsid: 0,
        ana_grp: 0,
        ana_state: "",
        queue_count: 0,
        state: "",
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_ctrl = find_by_ctrl_id(SAMPLE, "nvme1")?;
    assert_eq!(
        by_ctrl,
        Some(NvmeCtrlNsEntry {
            ctrl_id: "nvme1",
            nsid: 2,
            ana_grp: 20,
            ana_state: "non-optimized",
            queue_count: 8,
            state: "live",
        })
    );
    assert_eq!(find_by_ctrl_id(SAMPLE, "nvme9")?, None);

    let by_nsid = find_by_nsid(SAMPLE, 3)?;
    assert_eq!(by_nsid.map(|e| e.state), Some("resetting"));
    assert_eq!(find_by_nsid(SAMPLE, 99)?, None);

    let by_ana = find_by_ana_state(SAMPLE, "optimized")?;
    assert_eq!(by_ana.map(|e| e.queue_count), Some(16));
    assert_eq!(find_by_ana_state(SAMPLE, "change")?, None);

    let single = parse_line("nvme3 4294967295 4294967295 optimized 65535 live")?;
    assert_eq!(single.nsid, u32::MAX);
    assert_eq!(single.ana_grp, u32::MAX);
    assert_eq!(single.queue_count, u16::MAX);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Ctrl  NSID  ANAGrp  ANAState  Queues  State\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmectrlns_rejections() {
    // Missing field
    assert_eq!(parse_line("nvme0 1 10 optimized 16"), Err(Errno::Einval));
    // Extra field
    assert_eq!(
        parse_line("nvme0 1 10 optimized 16 live extra"),
        Err(Errno::Einval)
    );
    // Numeric overflows / invalid
    assert_eq!(
        parse_line("nvme0 4294967296 10 optimized 16 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 -1 optimized 16 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 10 optimized 65536 live"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "nvme0 1 10 optimized 16 live\nCtrl NSID ANAGrp ANAState Queues State\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmeCtrlNsEntry {
        ctrl_id: "",
        nsid: 0,
        ana_grp: 0,
        ana_state: "",
        queue_count: 0,
        state: "",
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
