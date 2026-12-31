use ferrux_procnetnvmesubsysflush::{
    NvmeSubsysFlushEntry, count_by_nsid, count_by_state, count_by_subnqn, find_by_nsid,
    find_by_state, find_by_subnqn, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
SubNQN  Nsid  Vwc  TimeoutMs  Pending  State
nqn.2024-01.org.example:subsys-a  1  true  5000  2  active

nqn.2024-01.org.example:subsys-a  2  0  10000  14  draining
nqn.2024-01.org.example:subsys-b  1  yes  3000  0  active
";

    let empty = NvmeSubsysFlushEntry {
        subnqn: "",
        nsid: 0,
        vwc_enabled: false,
        timeout_ms: 0,
        pending_flushes: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_subnqn(slice, "nqn.2024-01.org.example:subsys-a").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert!(e0.vwc_enabled);
    assert_eq!(e0.timeout_ms, 5000);
    assert_eq!(e0.pending_flushes, 2);
    assert_eq!(e0.state, "active");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.subnqn, "nqn.2024-01.org.example:subsys-a");
    assert!(!e_ns.vwc_enabled);
    assert_eq!(e_ns.pending_flushes, 14);

    let e_st = find_by_state(slice, "draining").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);
    assert_eq!(e_st.timeout_ms, 10000);

    assert_eq!(count_by_subnqn(slice, "nqn.2024-01.org.example:subsys-a"), 2);
    assert_eq!(count_by_subnqn(slice, "nqn.2024-01.org.example:subsys-b"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "active"), 2);
    assert_eq!(count_by_state(slice, "draining"), 1);
    assert!(find_by_subnqn(slice, "nqn.2024-01.org.example:missing").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("SubNQN  Nsid  Vwc  TimeoutMs  Pending  State"),
        Ok(None)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 true 5000 2"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 true 5000 2 active extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a -1 true 5000 2 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 maybe 5000 2 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 true bad 2 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 true 5000 bad active"),
        Err(Errno::Einval)
    );

    let table = "\
nqn.2024-01.org.example:subsys-a 1 true 5000 2 active
nqn.2024-01.org.example:subsys-b 2 false 10000 8 draining
";
    let empty = NvmeSubsysFlushEntry {
        subnqn: "",
        nsid: 0,
        vwc_enabled: false,
        timeout_ms: 0,
        pending_flushes: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
