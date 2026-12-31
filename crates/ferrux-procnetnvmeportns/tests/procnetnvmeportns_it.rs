use ferrux_procnetnvmeportns::{
    NvmePortNsEntry, count_entries, find_by_nsid, find_by_port_id, find_by_subnqn, parse_into,
    parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Port  SubNQN  NSID  TrType  ANAGrp  State
1  nqn.2024-01.org.example:sub0  1  tcp  10  live
2  nqn.2024-01.org.example:sub1  2  rdma  20  inaccessible
3  nqn.2024-01.org.example:sub2  3  fc  30  live
";

#[test]
fn nvmeportns_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmePortNsEntry {
        port_id: 0,
        subnqn: "",
        nsid: 0,
        trtype: "",
        ana_grp: 0,
        state: "",
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_port = find_by_port_id(SAMPLE, 2)?;
    assert_eq!(
        by_port,
        Some(NvmePortNsEntry {
            port_id: 2,
            subnqn: "nqn.2024-01.org.example:sub1",
            nsid: 2,
            trtype: "rdma",
            ana_grp: 20,
            state: "inaccessible",
        })
    );
    assert_eq!(find_by_port_id(SAMPLE, 99)?, None);

    let by_sub = find_by_subnqn(SAMPLE, "nqn.2024-01.org.example:sub2")?;
    assert_eq!(by_sub.map(|e| e.ana_grp), Some(30));
    assert_eq!(find_by_subnqn(SAMPLE, "missing")?, None);

    let by_nsid = find_by_nsid(SAMPLE, 1)?;
    assert_eq!(by_nsid.map(|e| e.trtype), Some("tcp"));
    assert_eq!(find_by_nsid(SAMPLE, 99)?, None);

    let single = parse_line("65535 nqn.sub 4294967295 loop 4294967295 live")?;
    assert_eq!(single.port_id, u16::MAX);
    assert_eq!(single.nsid, u32::MAX);
    assert_eq!(single.ana_grp, u32::MAX);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Port  SubNQN  NSID  TrType  ANAGrp  State\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmeportns_rejections() {
    // Missing field
    assert_eq!(parse_line("1 nqn.sub 1 tcp 10"), Err(Errno::Einval));
    // Extra field
    assert_eq!(
        parse_line("1 nqn.sub 1 tcp 10 live extra"),
        Err(Errno::Einval)
    );
    // Numeric overflows / invalid
    assert_eq!(
        parse_line("65536 nqn.sub 1 tcp 10 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 nqn.sub 4294967296 tcp 10 live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 nqn.sub 1 tcp -1 live"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "1 nqn.sub 1 tcp 10 live\nPort SubNQN NSID TrType ANAGrp State\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmePortNsEntry {
        port_id: 0,
        subnqn: "",
        nsid: 0,
        trtype: "",
        ana_grp: 0,
        state: "",
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
