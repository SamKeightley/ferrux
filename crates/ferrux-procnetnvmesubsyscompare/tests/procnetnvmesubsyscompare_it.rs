use ferrux_procnetnvmesubsyscompare::{
    NvmeSubsysCompareEntry, count_by_nsid, count_by_state, count_by_subnqn, find_by_nsid,
    find_by_state, find_by_subnqn, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
SubNQN  Nsid  Supported  MaxBlocks  AllowFused  State
nqn.2024-01.org.example:subsys-a  1  true  65535  1  enabled

nqn.2024-01.org.example:subsys-a  2  yes  16384  0  restricted
nqn.2024-01.org.example:subsys-b  1  1  32768  no  enabled
";

    let empty = NvmeSubsysCompareEntry {
        subnqn: "",
        nsid: 0,
        compare_supported: false,
        max_blocks: 0,
        allow_fused: false,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_subnqn(slice, "nqn.2024-01.org.example:subsys-a").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert!(e0.compare_supported);
    assert_eq!(e0.max_blocks, 65535);
    assert!(e0.allow_fused);
    assert_eq!(e0.state, "enabled");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.subnqn, "nqn.2024-01.org.example:subsys-a");
    assert!(!e_ns.allow_fused);
    assert_eq!(e_ns.max_blocks, 16384);

    let e_st = find_by_state(slice, "restricted").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);

    assert_eq!(count_by_subnqn(slice, "nqn.2024-01.org.example:subsys-a"), 2);
    assert_eq!(count_by_subnqn(slice, "nqn.2024-01.org.example:subsys-b"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "enabled"), 2);
    assert_eq!(count_by_state(slice, "restricted"), 1);
    assert!(find_by_subnqn(slice, "nqn.2024-01.org.example:missing").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("SubNQN  Nsid  Supported  MaxBlocks  AllowFused  State"),
        Ok(None)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 true 1024 false"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 true 1024 false enabled extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a -1 true 1024 false enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 maybe 1024 false enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 true bad false enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 true 1024 maybe enabled"),
        Err(Errno::Einval)
    );

    let table = "\
nqn.2024-01.org.example:subsys-a 1 true 1024 false enabled
nqn.2024-01.org.example:subsys-b 2 false 2048 true restricted
";
    let empty = NvmeSubsysCompareEntry {
        subnqn: "",
        nsid: 0,
        compare_supported: false,
        max_blocks: 0,
        allow_fused: false,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
