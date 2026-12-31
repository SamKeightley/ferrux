use ferrux_procnetnvmehostkv::{
    NvmeHostKvEntry, count_by_hostnqn, count_by_nsid, count_by_state, find_by_hostnqn,
    find_by_nsid, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
HostNQN  Nsid  Keys  Stores  Retrieves  State
nqn.2014-08.org.nvmexpress:uuid:host-a  1  1024  5000  9000  live

nqn.2014-08.org.nvmexpress:uuid:host-a  2  256  800  400  readonly
nqn.2014-08.org.nvmexpress:uuid:host-b  1  2048  7000  12000  live
";

    let empty = NvmeHostKvEntry {
        hostnqn: "",
        nsid: 0,
        key_cnt: 0,
        store_ops: 0,
        retrieve_ops: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_hostnqn(slice, "nqn.2014-08.org.nvmexpress:uuid:host-a").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.key_cnt, 1024);
    assert_eq!(e0.store_ops, 5000);
    assert_eq!(e0.retrieve_ops, 9000);
    assert_eq!(e0.state, "live");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.key_cnt, 256);
    assert_eq!(e_ns.store_ops, 800);
    assert_eq!(e_ns.retrieve_ops, 400);

    let e_st = find_by_state(slice, "readonly").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);

    assert_eq!(
        count_by_hostnqn(slice, "nqn.2014-08.org.nvmexpress:uuid:host-a"),
        2
    );
    assert_eq!(
        count_by_hostnqn(slice, "nqn.2014-08.org.nvmexpress:uuid:host-b"),
        1
    );
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "live"), 2);
    assert_eq!(count_by_state(slice, "readonly"), 1);
    assert!(find_by_hostnqn(slice, "missing").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "offline").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("HostNQN  Nsid  Keys  Stores  Retrieves  State"),
        Ok(None)
    );
    assert_eq!(parse_line("h1 1 10 20 30"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 1 10 20 30 live extra"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 bad 10 20 30 live"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 1 -1 20 30 live"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 1 10 bad 30 live"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 1 10 20 bad live"), Err(Errno::Einval));

    let table = "\
h1 1 10 20 30 live
h2 2 40 50 60 readonly
";
    let empty = NvmeHostKvEntry {
        hostnqn: "",
        nsid: 0,
        key_cnt: 0,
        store_ops: 0,
        retrieve_ops: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
