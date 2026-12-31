use ferrux_procnetnvmehostwz::{
    NvmeHostWzEntry, count_by_hostnqn, count_by_nsid, count_by_state, find_by_hostnqn,
    find_by_nsid, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
HostNQN  Nsid  WzOps  Blocks  DeallocOps  State
nqn.2024-01.org.example:host-a  1  4200  134400  950  enabled

nqn.2024-01.org.example:host-a  2  1100  35200  300  throttled
nqn.2024-01.org.example:host-b  1  8800  281600  2100  enabled
";

    let empty = NvmeHostWzEntry {
        hostnqn: "",
        nsid: 0,
        wz_ops: 0,
        zeroed_blocks: 0,
        dealloc_ops: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_hostnqn(slice, "nqn.2024-01.org.example:host-a").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.wz_ops, 4200);
    assert_eq!(e0.zeroed_blocks, 134400);
    assert_eq!(e0.dealloc_ops, 950);
    assert_eq!(e0.state, "enabled");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.hostnqn, "nqn.2024-01.org.example:host-a");
    assert_eq!(e_ns.dealloc_ops, 300);

    let e_st = find_by_state(slice, "throttled").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);
    assert_eq!(e_st.zeroed_blocks, 35200);

    assert_eq!(count_by_hostnqn(slice, "nqn.2024-01.org.example:host-a"), 2);
    assert_eq!(count_by_hostnqn(slice, "nqn.2024-01.org.example:host-b"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "enabled"), 2);
    assert_eq!(count_by_state(slice, "throttled"), 1);
    assert!(find_by_hostnqn(slice, "nqn.2024-01.org.example:missing").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("HostNQN  Nsid  WzOps  Blocks  DeallocOps  State"),
        Ok(None)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 100 3200 20"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 100 3200 20 enabled extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a -1 100 3200 20 enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 bad 3200 20 enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 100 bad 20 enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:host-a 1 100 3200 bad enabled"),
        Err(Errno::Einval)
    );

    let table = "\
nqn.2024-01.org.example:host-a 1 100 3200 20 enabled
nqn.2024-01.org.example:host-b 2 200 6400 40 throttled
";
    let empty = NvmeHostWzEntry {
        hostnqn: "",
        nsid: 0,
        wz_ops: 0,
        zeroed_blocks: 0,
        dealloc_ops: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
