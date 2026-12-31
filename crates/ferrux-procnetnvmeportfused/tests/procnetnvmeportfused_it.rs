use ferrux_procnetnvmeportfused::{
    NvmePortFusedEntry, count_by_nsid, count_by_port_id, count_by_state, find_by_nsid,
    find_by_port_id, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
Port  Nsid  FusedIops  AvgUs  Collisions  State
1  1  12000  85  3  active

1  2  4500  210  18  contended
2  1  9800  92  1  active
";

    let empty = NvmePortFusedEntry {
        port_id: 0,
        nsid: 0,
        fused_iops: 0,
        avg_us: 0,
        collisions: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_port_id(slice, 1).ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.fused_iops, 12000);
    assert_eq!(e0.avg_us, 85);
    assert_eq!(e0.collisions, 3);
    assert_eq!(e0.state, "active");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.port_id, 1);
    assert_eq!(e_ns.collisions, 18);

    let e_st = find_by_state(slice, "contended").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);
    assert_eq!(e_st.avg_us, 210);

    assert_eq!(count_by_port_id(slice, 1), 2);
    assert_eq!(count_by_port_id(slice, 2), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "active"), 2);
    assert_eq!(count_by_state(slice, "contended"), 1);
    assert!(find_by_port_id(slice, 9).is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("Port  Nsid  FusedIops  AvgUs  Collisions  State"),
        Ok(None)
    );
    assert_eq!(parse_line("1 1 100 50 0"), Err(Errno::Einval));
    assert_eq!(parse_line("1 1 100 50 0 active extra"), Err(Errno::Einval));
    assert_eq!(parse_line("70000 1 100 50 0 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 -1 100 50 0 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 1 bad 50 0 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 1 100 bad 0 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 1 100 50 bad active"), Err(Errno::Einval));

    let table = "\
1 1 100 50 0 active
2 2 200 120 4 contended
";
    let empty = NvmePortFusedEntry {
        port_id: 0,
        nsid: 0,
        fused_iops: 0,
        avg_us: 0,
        collisions: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
