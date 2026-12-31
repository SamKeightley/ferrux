use ferrux_procnetnvmesubsyssriov::{MAX_ENTRIES, parse_subsys_sriov_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() -> Result<(), Errno> {
    let input = "\r\n  SubNQN  Ctrl  VfId  VqCount  ViCount  State  \r\n\r\n\
nqn.2024-01.org.ferrux:s0  10  1  8   4  online\r\n\
nqn.2024-01.org.ferrux:s0  10  2  16  8  offline\r\n\
\r\n\
nqn.2024-01.org.ferrux:s1  20  3  32  16  provisioning\r\n";

    let table = parse_subsys_sriov_table(input)?;
    assert!(table.has_header());
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let s0 = table
        .find_by_subnqn("nqn.2024-01.org.ferrux:s0")
        .ok_or(Errno::Einval)?;
    assert_eq!(s0.ctrl_id, 10);
    assert_eq!(s0.vf_id, 1);
    assert_eq!(s0.vq_count, 8);
    assert_eq!(s0.vi_count, 4);
    assert_eq!(s0.state, "online");

    let c20 = table.find_by_ctrl_id(20).ok_or(Errno::Einval)?;
    assert_eq!(c20.subnqn, "nqn.2024-01.org.ferrux:s1");
    assert_eq!(c20.vf_id, 3);
    assert_eq!(c20.vq_count, 32);
    assert_eq!(c20.vi_count, 16);
    assert_eq!(c20.state, "provisioning");

    let prov = table.find_by_state("provisioning").ok_or(Errno::Einval)?;
    assert_eq!(prov.ctrl_id, 20);
    assert_eq!(prov.vf_id, 3);

    assert_eq!(table.count_by_subnqn("nqn.2024-01.org.ferrux:s0"), 2);
    assert_eq!(table.count_by_subnqn("missing"), 0);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_state("online"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);
    assert!(table.find_by_subnqn("missing").is_none());
    assert!(table.find_by_ctrl_id(99).is_none());
    assert!(table.find_by_state("unknown").is_none());
    assert_eq!(table.iter().count(), 3);
    Ok(())
}

#[test]
fn parses_headerless_and_empty_inputs() -> Result<(), Errno> {
    let empty = parse_subsys_sriov_table("   \r\n\n\t  ")?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let header_only =
        parse_subsys_sriov_table("SubNQN  Ctrl  VfId  VqCount  ViCount  State\n")?;
    assert!(header_only.is_empty());
    assert!(header_only.has_header());

    let headerless = parse_subsys_sriov_table(
        "nqn.s0 30 1 8 4 online\nnqn.s1 30 2 16 8 offline\n",
    )?;
    assert!(!headerless.has_header());
    assert_eq!(headerless.len(), 2);
    assert_eq!(headerless.count_by_subnqn("nqn.s0"), 1);
    assert_eq!(headerless.count_by_ctrl_id(30), 2);
    assert_eq!(headerless.count_by_state("offline"), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        "nqn.s0 10 1 8 4\n",
        "nqn.s0 10 1 8 4 online extra\n",
        "nqn.s0 bad 1 8 4 online\n",
        "nqn.s0 -1 1 8 4 online\n",
        "nqn.s0 10 +1 8 4 online\n",
        "nqn.s0 10 1 65536 4 online\n",
        "nqn.s0 10 1 8 abc online\n",
        "SubNQN  Ctrl  VfId  VqCount  ViCount  State\nSubNQN  Ctrl  VfId  VqCount  ViCount  State\n",
        "nqn.s0 10 1 8 4 online\nSubNQN  Ctrl  VfId  VqCount  ViCount  State\n",
    ];
    for case in cases {
        assert_eq!(parse_subsys_sriov_table(case), Err(Errno::Einval));
    }
}

#[test]
fn enforces_exact_capacity_and_overflow() -> Result<(), Errno> {
    let mut input = String::from("SubNQN  Ctrl  VfId  VqCount  ViCount  State\n");
    for i in 0..MAX_ENTRIES {
        use core::fmt::Write;
        let _ = writeln!(input, "nqn.s{i} 1 {i} 8 4 online");
    }

    let table = parse_subsys_sriov_table(&input)?;
    assert_eq!(table.len(), MAX_ENTRIES);
    assert!(table.has_header());
    assert_eq!(table.count_by_ctrl_id(1), MAX_ENTRIES);
    assert_eq!(table.count_by_state("online"), MAX_ENTRIES);

    let last = table.find_by_subnqn("nqn.s63").ok_or(Errno::Einval)?;
    assert_eq!(last.vf_id, 63);
    assert_eq!(last.vq_count, 8);

    input.push_str("nqn.s64 1 64 8 4 online\n");
    assert_eq!(parse_subsys_sriov_table(&input), Err(Errno::Eoverflow));
    Ok(())
}
