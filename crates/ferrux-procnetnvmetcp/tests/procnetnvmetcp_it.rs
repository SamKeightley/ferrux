use ferrux_procnetnvmetcp::{NvmeTcpEntry, NvmeTcpTable, next_entry, parse_row};
use ferrux_types::Errno;

const WITH_HEADER_CRLF: &str = "\r\nCtrl   TrAddr      TrSvcID  SubNQN                                 State       Queues\r\n\
\r\n\
nvme0  10.0.2.10   4420     nqn.2026-01.org.ferrux:subsys0         live        8\r\n\
nvme1  10.0.2.11   4420     nqn.2026-01.org.ferrux:subsys1         connecting  4\r\n\
nvme2  10.0.2.12   8009     nqn.2014-08.org.nvmexpress.discovery   live        1\r\n\
\r\n";

const NO_HEADER: &str = "nvme9 127.0.0.1 4420 nqn.2026-01.org.ferrux:local live 2\n";

#[test]
fn nvmetcp_parse_lookup_and_count() -> Result<(), Errno> {
    let table = NvmeTcpTable::parse(WITH_HEADER_CRLF);
    assert_eq!(table.count(), Ok(3));

    let rows: Vec<NvmeTcpEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            NvmeTcpEntry {
                ctrl_id: "nvme0",
                traddr: "10.0.2.10",
                trsvcid: 4420,
                subnqn: "nqn.2026-01.org.ferrux:subsys0",
                state: "live",
                queue_count: 8,
            },
            NvmeTcpEntry {
                ctrl_id: "nvme1",
                traddr: "10.0.2.11",
                trsvcid: 4420,
                subnqn: "nqn.2026-01.org.ferrux:subsys1",
                state: "connecting",
                queue_count: 4,
            },
            NvmeTcpEntry {
                ctrl_id: "nvme2",
                traddr: "10.0.2.12",
                trsvcid: 8009,
                subnqn: "nqn.2014-08.org.nvmexpress.discovery",
                state: "live",
                queue_count: 1,
            },
        ]
    );

    assert_eq!(table.find_by_ctrl_id("nvme1"), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_ctrl_id("nvme99"), Ok(None));

    assert_eq!(table.find_by_traddr("10.0.2.12"), Ok(rows.get(2).copied()));
    assert_eq!(table.find_by_traddr("192.0.2.1"), Ok(None));

    assert_eq!(
        table.find_by_subnqn("nqn.2026-01.org.ferrux:subsys0"),
        Ok(rows.first().copied())
    );
    assert_eq!(table.find_by_subnqn("nqn.missing"), Ok(None));

    // Without optional header line.
    let no_hdr = NvmeTcpTable::parse(NO_HEADER);
    assert_eq!(no_hdr.count(), Ok(1));
    assert_eq!(
        no_hdr.find_by_ctrl_id("nvme9"),
        Ok(Some(NvmeTcpEntry {
            ctrl_id: "nvme9",
            traddr: "127.0.0.1",
            trsvcid: 4420,
            subnqn: "nqn.2026-01.org.ferrux:local",
            state: "live",
            queue_count: 2,
        }))
    );

    // Empty / blank-only input.
    assert_eq!(NvmeTcpTable::parse("  \r\n  ").count(), Ok(0));
    Ok(())
}

#[test]
fn nvmetcp_rejections() {
    assert_eq!(parse_row(""), Err(Errno::Einval));
    assert_eq!(parse_row("   \t  "), Err(Errno::Einval));
    assert_eq!(
        parse_row("nvme0 10.0.2.10 4420 nqn.test live"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 10.0.2.10 4420 nqn.test live 8 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 10.0.2.10 70000 nqn.test live 8"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 10.0.2.10 abc nqn.test live 8"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 10.0.2.10 4420 nqn.test live -1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 10.0.2.10 4420 nqn.test live 999999999999999"),
        Err(Errno::Einval)
    );
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}
