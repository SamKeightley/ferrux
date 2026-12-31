use ferrux_procnetnvmehostns::{
    NvmeHostNsEntry, count_entries, find_by_hostnqn, find_by_nsid, find_by_subnqn, parse_into,
    parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
HostNQN  SubNQN  NSID  ANAState  Access  QDepth
nqn.2014-08.org.nvmexpress:uuid:host-a  nqn.2024-01.org.example:sub0  1  optimized  rw  128
nqn.2014-08.org.nvmexpress:uuid:host-b  nqn.2024-01.org.example:sub1  2  non-optimized  ro  64
nqn.2014-08.org.nvmexpress:uuid:host-c  nqn.2024-01.org.example:sub2  3  inaccessible  ro  0
";

#[test]
fn nvmehostns_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmeHostNsEntry {
        hostnqn: "",
        subnqn: "",
        nsid: 0,
        ana_state: "",
        access_mode: "",
        queue_depth: 0,
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_host = find_by_hostnqn(SAMPLE, "nqn.2014-08.org.nvmexpress:uuid:host-b")?;
    assert_eq!(
        by_host,
        Some(NvmeHostNsEntry {
            hostnqn: "nqn.2014-08.org.nvmexpress:uuid:host-b",
            subnqn: "nqn.2024-01.org.example:sub1",
            nsid: 2,
            ana_state: "non-optimized",
            access_mode: "ro",
            queue_depth: 64,
        })
    );
    assert_eq!(find_by_hostnqn(SAMPLE, "missing")?, None);

    let by_sub = find_by_subnqn(SAMPLE, "nqn.2024-01.org.example:sub2")?;
    assert_eq!(by_sub.map(|e| e.ana_state), Some("inaccessible"));
    assert_eq!(find_by_subnqn(SAMPLE, "missing")?, None);

    let by_nsid = find_by_nsid(SAMPLE, 1)?;
    assert_eq!(by_nsid.map(|e| e.queue_depth), Some(128));
    assert_eq!(find_by_nsid(SAMPLE, 99)?, None);

    let single = parse_line("nqn.host nqn.sub 4294967295 optimized rw 1024")?;
    assert_eq!(single.nsid, u32::MAX);
    assert_eq!(single.queue_depth, 1024);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("HostNQN  SubNQN  NSID  ANAState  Access  QDepth\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmehostns_rejections() {
    // Missing field
    assert_eq!(
        parse_line("nqn.host nqn.sub 1 optimized rw"),
        Err(Errno::Einval)
    );
    // Extra field
    assert_eq!(
        parse_line("nqn.host nqn.sub 1 optimized rw 64 extra"),
        Err(Errno::Einval)
    );
    // Invalid nsid / queue_depth
    assert_eq!(
        parse_line("nqn.host nqn.sub 4294967296 optimized rw 64"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.host nqn.sub 1 optimized rw -1"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "nqn.host nqn.sub 1 optimized rw 64\nHostNQN SubNQN NSID ANAState Access QDepth\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmeHostNsEntry {
        hostnqn: "",
        subnqn: "",
        nsid: 0,
        ana_state: "",
        access_mode: "",
        queue_depth: 0,
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
