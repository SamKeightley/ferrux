use ferrux_procnetnvmeportana::{
    NvmePortAnaEntry, count_entries, find_by_ana_grp, find_by_ana_state, find_by_port_id,
    parse_into, parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Port  ANAGrp  ANAState  ChgCnt  Weight  State
1  10  optimized  12  100  live
2  20  non-optimized  4  50  live
3  30  inaccessible  7  0  draining
";

#[test]
fn nvmeportana_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmePortAnaEntry {
        port_id: 0,
        ana_grp: 0,
        ana_state: "",
        change_count: 0,
        weight: 0,
        state: "",
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_port = find_by_port_id(SAMPLE, 2)?;
    assert_eq!(
        by_port,
        Some(NvmePortAnaEntry {
            port_id: 2,
            ana_grp: 20,
            ana_state: "non-optimized",
            change_count: 4,
            weight: 50,
            state: "live",
        })
    );
    assert_eq!(find_by_port_id(SAMPLE, 99)?, None);

    let by_grp = find_by_ana_grp(SAMPLE, 30)?;
    assert_eq!(by_grp.map(|e| e.state), Some("draining"));
    assert_eq!(find_by_ana_grp(SAMPLE, 99)?, None);

    let by_ana = find_by_ana_state(SAMPLE, "optimized")?;
    assert_eq!(by_ana.map(|e| e.weight), Some(100));
    assert_eq!(find_by_ana_state(SAMPLE, "change")?, None);

    let single = parse_line("65535 4294967295 optimized 999999999999 65535 live")?;
    assert_eq!(single.port_id, u16::MAX);
    assert_eq!(single.ana_grp, u32::MAX);
    assert_eq!(single.weight, u16::MAX);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Port  ANAGrp  ANAState  ChgCnt  Weight  State\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmeportana_rejections() {
    // Missing field
    assert_eq!(parse_line("1 10 optimized 12 100"), Err(Errno::Einval));
    // Extra field
    assert_eq!(
        parse_line("1 10 optimized 12 100 live extra"),
        Err(Errno::Einval)
    );
    // Numeric overflows / invalid
    assert_eq!(
        parse_line("65536 10 optimized 12 100 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 4294967296 optimized 12 100 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 10 optimized -1 100 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 10 optimized 12 65536 live"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "1 10 optimized 12 100 live\nPort ANAGrp ANAState ChgCnt Weight State\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmePortAnaEntry {
        port_id: 0,
        ana_grp: 0,
        ana_state: "",
        change_count: 0,
        weight: 0,
        state: "",
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
