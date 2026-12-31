use ferrux_procnetnvmesubsyscopy::{
    NvmeSubsysCopyEntry, count_by_nsid, count_by_state, count_by_subnqn, find_by_nsid,
    find_by_state, find_by_subnqn, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
SubNQN  Nsid  MaxSrcMB  MaxCopyMB  MaxDescs  State
nqn.2024-01.org.example:subsys-a  1  16  64  32  enabled

nqn.2024-01.org.example:subsys-a  2  8  32  16  limited
nqn.2024-01.org.example:subsys-b  1  32  128  64  enabled
";

    let empty = NvmeSubsysCopyEntry {
        subnqn: "",
        nsid: 0,
        max_src_mb: 0,
        max_copy_mb: 0,
        max_descs: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_subnqn(slice, "nqn.2024-01.org.example:subsys-a").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.max_src_mb, 16);
    assert_eq!(e0.max_copy_mb, 64);
    assert_eq!(e0.max_descs, 32);
    assert_eq!(e0.state, "enabled");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.subnqn, "nqn.2024-01.org.example:subsys-a");
    assert_eq!(e_ns.max_copy_mb, 32);

    let e_st = find_by_state(slice, "limited").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);
    assert_eq!(e_st.max_descs, 16);

    assert_eq!(count_by_subnqn(slice, "nqn.2024-01.org.example:subsys-a"), 2);
    assert_eq!(count_by_subnqn(slice, "nqn.2024-01.org.example:subsys-b"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "enabled"), 2);
    assert_eq!(count_by_state(slice, "limited"), 1);
    assert!(find_by_subnqn(slice, "nqn.2024-01.org.example:missing").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("SubNQN  Nsid  MaxSrcMB  MaxCopyMB  MaxDescs  State"),
        Ok(None)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 16 64 32"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 16 64 32 enabled extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a -1 16 64 32 enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 bad 64 32 enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 16 bad 32 enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 16 64 70000 enabled"),
        Err(Errno::Einval)
    );

    let table = "\
nqn.2024-01.org.example:subsys-a 1 16 64 32 enabled
nqn.2024-01.org.example:subsys-b 2 8 32 16 limited
";
    let empty = NvmeSubsysCopyEntry {
        subnqn: "",
        nsid: 0,
        max_src_mb: 0,
        max_copy_mb: 0,
        max_descs: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
