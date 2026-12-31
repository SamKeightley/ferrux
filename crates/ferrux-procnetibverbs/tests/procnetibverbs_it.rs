use ferrux_procnetibverbs::{IbVerbsEntry, IbVerbsTable, next_entry, parse_row};
use ferrux_types::Errno;

const WITH_HEADER_CRLF: &str = "\r\nDev     NodeGUID             FWVer      HCAType  MaxQP   MaxCQ\r\n\
\r\n\
mlx5_0  0c42:a103:0012:3456  20.32.1010 MT4123   131072  131072\r\n\
mlx5_1  0c42:a103:00ab:cdef  20.35.2000 MT4125   262144  262144\r\n\
mlx4_0  0002:c903:00fe:dcba  2.42.5000  MT4099   65536   65536\r\n\
\r\n";

const NO_HEADER: &str = "rxe0 0200:00ff:fe00:0001 0.0.0 RXE 4096 4096\n";

#[test]
fn ib_verbs_parse_lookup_and_count() -> Result<(), Errno> {
    let table = IbVerbsTable::parse(WITH_HEADER_CRLF);
    assert_eq!(table.count(), Ok(3));

    let rows: Vec<IbVerbsEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            IbVerbsEntry {
                dev: "mlx5_0",
                node_guid: "0c42:a103:0012:3456",
                fw_ver: "20.32.1010",
                hca_type: "MT4123",
                max_qp: 131_072,
                max_cq: 131_072,
            },
            IbVerbsEntry {
                dev: "mlx5_1",
                node_guid: "0c42:a103:00ab:cdef",
                fw_ver: "20.35.2000",
                hca_type: "MT4125",
                max_qp: 262_144,
                max_cq: 262_144,
            },
            IbVerbsEntry {
                dev: "mlx4_0",
                node_guid: "0002:c903:00fe:dcba",
                fw_ver: "2.42.5000",
                hca_type: "MT4099",
                max_qp: 65_536,
                max_cq: 65_536,
            },
        ]
    );

    assert_eq!(table.find_by_dev("mlx5_1"), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_dev("mlx9_0"), Ok(None));

    assert_eq!(
        table.find_by_node_guid("0002:c903:00fe:dcba"),
        Ok(rows.get(2).copied())
    );
    assert_eq!(table.find_by_node_guid("0000:0000:0000:0000"), Ok(None));

    assert_eq!(table.find_by_hca_type("MT4123"), Ok(rows.first().copied()));
    assert_eq!(table.find_by_hca_type("MT9999"), Ok(None));

    // Without optional header line.
    let no_hdr = IbVerbsTable::parse(NO_HEADER);
    assert_eq!(no_hdr.count(), Ok(1));
    assert_eq!(
        no_hdr.find_by_dev("rxe0"),
        Ok(Some(IbVerbsEntry {
            dev: "rxe0",
            node_guid: "0200:00ff:fe00:0001",
            fw_ver: "0.0.0",
            hca_type: "RXE",
            max_qp: 4096,
            max_cq: 4096,
        }))
    );

    // Empty / blank-only input.
    assert_eq!(IbVerbsTable::parse("  \r\n  ").count(), Ok(0));
    Ok(())
}

#[test]
fn ib_verbs_rejections() {
    assert_eq!(parse_row(""), Err(Errno::Einval));
    assert_eq!(parse_row("   \t  "), Err(Errno::Einval));
    assert_eq!(
        parse_row("mlx5_0 0c42:a103:0012:3456 20.32.1010 MT4123 131072"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("mlx5_0 0c42:a103:0012:3456 20.32.1010 MT4123 131072 131072 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("mlx5_0 0c42:a103:0012:3456 20.32.1010 MT4123 abc 131072"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("mlx5_0 0c42:a103:0012:3456 20.32.1010 MT4123 131072 -1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("mlx5_0 0c42:a103:0012:3456 20.32.1010 MT4123 999999999999999 131072"),
        Err(Errno::Einval)
    );
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}
