use ferrux_procnetnvmehostresv::{MAX_ENTRIES, parse_host_resv_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() -> Result<(), Errno> {
    let input = "\r\n  HostNQN  Ctrl  NSID  RKey  RType  State  \r\n\r\n\
nqn.2024-01.org.ferrux:h0  10  1  12345  we    held\r\n\
nqn.2024-01.org.ferrux:h0  10  2  67890  ea    registered\r\n\
\r\n\
nqn.2024-01.org.ferrux:h1  20  3  99999  wero  released\r\n";

    let table = parse_host_resv_table(input)?;
    assert!(table.has_header());
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let h0 = table
        .find_by_hostnqn("nqn.2024-01.org.ferrux:h0")
        .ok_or(Errno::Einval)?;
    assert_eq!(h0.ctrl_id, 10);
    assert_eq!(h0.nsid, 1);
    assert_eq!(h0.rkey, 12345);
    assert_eq!(h0.rtype, "we");
    assert_eq!(h0.state, "held");

    let c20 = table.find_by_ctrl_id(20).ok_or(Errno::Einval)?;
    assert_eq!(c20.hostnqn, "nqn.2024-01.org.ferrux:h1");
    assert_eq!(c20.nsid, 3);
    assert_eq!(c20.rkey, 99999);
    assert_eq!(c20.rtype, "wero");
    assert_eq!(c20.state, "released");

    let rel = table.find_by_state("released").ok_or(Errno::Einval)?;
    assert_eq!(rel.ctrl_id, 20);
    assert_eq!(rel.nsid, 3);

    assert_eq!(table.count_by_hostnqn("nqn.2024-01.org.ferrux:h0"), 2);
    assert_eq!(table.count_by_hostnqn("missing"), 0);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_state("held"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);
    assert!(table.find_by_hostnqn("missing").is_none());
    assert!(table.find_by_ctrl_id(99).is_none());
    assert!(table.find_by_state("unknown").is_none());
    assert_eq!(table.iter().count(), 3);
    Ok(())
}

#[test]
fn parses_headerless_and_empty_inputs() -> Result<(), Errno> {
    let empty = parse_host_resv_table("   \r\n\n\t  ")?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let header_only =
        parse_host_resv_table("HostNQN  Ctrl  NSID  RKey  RType  State\n")?;
    assert!(header_only.is_empty());
    assert!(header_only.has_header());

    let headerless = parse_host_resv_table(
        "nqn.h0 30 1 100 we held\nnqn.h1 30 2 200 ea registered\n",
    )?;
    assert!(!headerless.has_header());
    assert_eq!(headerless.len(), 2);
    assert_eq!(headerless.count_by_hostnqn("nqn.h0"), 1);
    assert_eq!(headerless.count_by_ctrl_id(30), 2);
    assert_eq!(headerless.count_by_state("registered"), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        "nqn.h0 10 1 12345 we\n",
        "nqn.h0 10 1 12345 we held extra\n",
        "nqn.h0 bad 1 12345 we held\n",
        "nqn.h0 -1 1 12345 we held\n",
        "nqn.h0 10 +1 12345 we held\n",
        "nqn.h0 10 1 +12345 we held\n",
        "nqn.h0 10 1 abc we held\n",
        "HostNQN  Ctrl  NSID  RKey  RType  State\nHostNQN  Ctrl  NSID  RKey  RType  State\n",
        "nqn.h0 10 1 12345 we held\nHostNQN  Ctrl  NSID  RKey  RType  State\n",
    ];
    for case in cases {
        assert_eq!(parse_host_resv_table(case), Err(Errno::Einval));
    }
}

#[test]
fn enforces_exact_capacity_and_overflow() -> Result<(), Errno> {
    let mut input = String::from("HostNQN  Ctrl  NSID  RKey  RType  State\n");
    for i in 0..MAX_ENTRIES {
        use core::fmt::Write;
        let _ = writeln!(input, "nqn.h{i} 1 {i} {i} we held");
    }

    let table = parse_host_resv_table(&input)?;
    assert_eq!(table.len(), MAX_ENTRIES);
    assert!(table.has_header());
    assert_eq!(table.count_by_ctrl_id(1), MAX_ENTRIES);
    assert_eq!(table.count_by_state("held"), MAX_ENTRIES);

    let last = table.find_by_hostnqn("nqn.h63").ok_or(Errno::Einval)?;
    assert_eq!(last.nsid, 63);
    assert_eq!(last.rkey, 63);

    input.push_str("nqn.h64 1 64 64 we held\n");
    assert_eq!(parse_host_resv_table(&input), Err(Errno::Eoverflow));
    Ok(())
}
