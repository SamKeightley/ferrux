use ferrux_procnetnvmesubsysverify::{
    NvmeSubsysVerifyEntry, count_by_nsid, count_by_state, count_by_subnqn, find_by_nsid,
    find_by_state, find_by_subnqn, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
SubNQN  Nsid  MaxBlocks  PiCheck  Strict  State
nqn.2024-01.org.example:subsys-a  1  65535  true  1  enforced

nqn.2024-01.org.example:subsys-a  2  16384  false  0  enabled
nqn.2024-01.org.example:subsys-b  1  32768  yes  off  enforced
";

    let empty = NvmeSubsysVerifyEntry {
        subnqn: "",
        nsid: 0,
        max_blocks: 0,
        pi_check: false,
        strict_mode: false,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_subnqn(slice, "nqn.2024-01.org.example:subsys-a").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.max_blocks, 65535);
    assert!(e0.pi_check);
    assert!(e0.strict_mode);
    assert_eq!(e0.state, "enforced");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.subnqn, "nqn.2024-01.org.example:subsys-a");
    assert!(!e_ns.pi_check);
    assert!(!e_ns.strict_mode);

    let e_st = find_by_state(slice, "enabled").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);
    assert_eq!(e_st.max_blocks, 16384);

    assert_eq!(count_by_subnqn(slice, "nqn.2024-01.org.example:subsys-a"), 2);
    assert_eq!(count_by_subnqn(slice, "nqn.2024-01.org.example:subsys-b"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "enforced"), 2);
    assert_eq!(count_by_state(slice, "enabled"), 1);
    assert!(find_by_subnqn(slice, "nqn.2024-01.org.example:missing").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("SubNQN  Nsid  MaxBlocks  PiCheck  Strict  State"),
        Ok(None)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 1024 true false"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 1024 true false enabled extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a -1 1024 true false enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 bad true false enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 1024 maybe false enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nqn.2024-01.org.example:subsys-a 1 1024 true maybe enabled"),
        Err(Errno::Einval)
    );

    let table = "\
nqn.2024-01.org.example:subsys-a 1 1024 true false enabled
nqn.2024-01.org.example:subsys-b 2 2048 false true enforced
";
    let empty = NvmeSubsysVerifyEntry {
        subnqn: "",
        nsid: 0,
        max_blocks: 0,
        pi_check: false,
        strict_mode: false,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
