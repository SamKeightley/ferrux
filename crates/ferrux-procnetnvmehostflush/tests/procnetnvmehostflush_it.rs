use ferrux_procnetnvmehostflush::{
    NvmeHostFlushEntry, count_by_hostnqn, count_by_nsid, count_by_state, find_by_hostnqn,
    find_by_nsid, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
HostNQN  Nsid  FlushOps  AvgUs  Errors  State
nqn.2024-01.org.example:host-a  1  9200  115  0  active

nqn.2024-01.org.example:host-a  2  2400  480  7  degraded
nqn.2024-01.org.example:host-b  1  6100  98  1  active
";

    let empty = NvmeHostFlushEntry {
        hostnqn: "",
        nsid: 0,
        flush_ops: 0,
        avg_us: 0,
        errors: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_hostnqn(slice, "nqn.2024-01.org.example:host-a").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.flush_ops, 9200);
    assert_eq!(e0.avg_us, 115);
    assert_eq!(e0.errors, 0);
    assert_eq!(e0.state, "active");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.hostnqn, "nqn.2024-01.org.example:host-a");
    assert_eq!(e_ns.avg_us, 480);

    let e_st = find_by_state(slice, "degraded").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);
    assert_eq!(e_st.errors, 7);

    assert_eq!(count_by_hostnqn(slice, "nqn.2024-01.org.example:host-a"), 2);
    assert_eq!(count_by_hostnqn(slice, "nqn.2024-01.org.example:host-b"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "active"), 2);
    assert_eq!(count_by_state(slice, "degraded"), 1);
    assert!(find_by_hostnqn(slice, "nqn.2024-01.org.example:missing").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("HostNQN  Nsid  FlushOps  AvgUs  Errors  State"),
        Ok(None)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 100 50 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 100 50 0 active extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a -1 100 50 0 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 bad 50 0 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 100 bad 0 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 100 50 bad active"),
        Err(Errno::Einval)
    );

    let table = "\
nqn.2024-01.org.example:host-a 1 100 50 0 active
nqn.2024-01.org.example:host-b 2 200 180 3 degraded
";
    let empty = NvmeHostFlushEntry {
        hostnqn: "",
        nsid: 0,
        flush_ops: 0,
        avg_us: 0,
        errors: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
