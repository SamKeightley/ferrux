use ferrux_procnetnvmehostmpath::{
    NvmeHostMpathEntry, count_by_hostnqn, count_by_iopolicy, count_by_subnqn, find_by_hostnqn,
    find_by_iopolicy, find_by_subnqn, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
HostNQN  SubNQN  Nsid  IoPolicy  ActivePaths  State
nqn.2014-08.org.nvmexpress:uuid:host-a  nqn.2019-01.com.example:sub0  1  numa  4  live

nqn.2014-08.org.nvmexpress:uuid:host-a  nqn.2019-01.com.example:sub1  2  round-robin  2  degraded
nqn.2014-08.org.nvmexpress:uuid:host-b  nqn.2019-01.com.example:sub0  1  numa  3  live
";

    let empty = NvmeHostMpathEntry {
        hostnqn: "",
        subnqn: "",
        nsid: 0,
        iopolicy: "",
        active_paths: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e_host =
        find_by_hostnqn(slice, "nqn.2014-08.org.nvmexpress:uuid:host-a").ok_or(Errno::Einval)?;
    assert_eq!(e_host.subnqn, "nqn.2019-01.com.example:sub0");
    assert_eq!(e_host.nsid, 1);
    assert_eq!(e_host.iopolicy, "numa");
    assert_eq!(e_host.active_paths, 4);
    assert_eq!(e_host.state, "live");

    let e_sub = find_by_subnqn(slice, "nqn.2019-01.com.example:sub1").ok_or(Errno::Einval)?;
    assert_eq!(e_sub.nsid, 2);
    assert_eq!(e_sub.iopolicy, "round-robin");
    assert_eq!(e_sub.active_paths, 2);
    assert_eq!(e_sub.state, "degraded");

    let e_pol = find_by_iopolicy(slice, "numa").ok_or(Errno::Einval)?;
    assert_eq!(e_pol.hostnqn, "nqn.2014-08.org.nvmexpress:uuid:host-a");

    assert_eq!(
        count_by_hostnqn(slice, "nqn.2014-08.org.nvmexpress:uuid:host-a"),
        2
    );
    assert_eq!(
        count_by_hostnqn(slice, "nqn.2014-08.org.nvmexpress:uuid:host-b"),
        1
    );
    assert_eq!(count_by_subnqn(slice, "nqn.2019-01.com.example:sub0"), 2);
    assert_eq!(count_by_iopolicy(slice, "numa"), 2);
    assert_eq!(count_by_iopolicy(slice, "round-robin"), 1);
    assert!(find_by_hostnqn(slice, "missing").is_none());
    assert!(find_by_subnqn(slice, "missing").is_none());
    assert!(find_by_iopolicy(slice, "queue-depth").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("HostNQN  SubNQN  Nsid  IoPolicy  ActivePaths  State"),
        Ok(None)
    );
    assert_eq!(parse_line("h1 s1 1 numa 2"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 s1 1 numa 2 live extra"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 s1 bad numa 2 live"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 s1 -1 numa 2 live"), Err(Errno::Einval));
    assert_eq!(parse_line("h1 s1 1 numa 70000 live"), Err(Errno::Einval));

    let table = "\
h1 s1 1 numa 2 live
h2 s2 2 round-robin 1 degraded
";
    let empty = NvmeHostMpathEntry {
        hostnqn: "",
        subnqn: "",
        nsid: 0,
        iopolicy: "",
        active_paths: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
