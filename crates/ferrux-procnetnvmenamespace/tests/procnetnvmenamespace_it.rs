use ferrux_procnetnvmenamespace::{NvmeNamespaceEntry, NvmeNamespaceTable, next_entry, parse_row};
use ferrux_types::Errno;

const WITH_HEADER_CRLF: &str = "\r\nCtrl   NSID  Dev         NGUID                             ANAGroup  State\r\n\
\r\n\
nvme0  1     nvme0c0n1   00112233445566778899aabbccddeeff  1         optimized\r\n\
nvme0  2     nvme0c0n2   ffeeddccbbaa99887766554433221100  2         non-optimized\r\n\
nvme1  1     nvme1c1n1   0102030405060708090a0b0c0d0e0f10  1         optimized\r\n\
\r\n";

const NO_HEADER: &str = "nvme2 3 nvme2c2n3 abcdef0123456789abcdef0123456789 4 inaccessible\n";

#[test]
fn nvmenamespace_parse_lookup_and_count() -> Result<(), Errno> {
    let table = NvmeNamespaceTable::parse(WITH_HEADER_CRLF);
    assert_eq!(table.count(), Ok(3));

    let rows: Vec<NvmeNamespaceEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            NvmeNamespaceEntry {
                ctrl_id: "nvme0",
                nsid: 1,
                dev: "nvme0c0n1",
                nguid: "00112233445566778899aabbccddeeff",
                ana_group: 1,
                state: "optimized",
            },
            NvmeNamespaceEntry {
                ctrl_id: "nvme0",
                nsid: 2,
                dev: "nvme0c0n2",
                nguid: "ffeeddccbbaa99887766554433221100",
                ana_group: 2,
                state: "non-optimized",
            },
            NvmeNamespaceEntry {
                ctrl_id: "nvme1",
                nsid: 1,
                dev: "nvme1c1n1",
                nguid: "0102030405060708090a0b0c0d0e0f10",
                ana_group: 1,
                state: "optimized",
            },
        ]
    );

    assert_eq!(table.find_by_ctrl_id("nvme1"), Ok(rows.get(2).copied()));
    assert_eq!(table.find_by_ctrl_id("nvme99"), Ok(None));

    assert_eq!(table.find_by_nsid(2), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_nsid(99), Ok(None));

    assert_eq!(
        table.find_by_nguid("0102030405060708090a0b0c0d0e0f10"),
        Ok(rows.get(2).copied())
    );
    assert_eq!(table.find_by_nguid("0000"), Ok(None));

    // Without optional header line.
    let no_hdr = NvmeNamespaceTable::parse(NO_HEADER);
    assert_eq!(no_hdr.count(), Ok(1));
    assert_eq!(
        no_hdr.find_by_ctrl_id("nvme2"),
        Ok(Some(NvmeNamespaceEntry {
            ctrl_id: "nvme2",
            nsid: 3,
            dev: "nvme2c2n3",
            nguid: "abcdef0123456789abcdef0123456789",
            ana_group: 4,
            state: "inaccessible",
        }))
    );

    // Empty / blank-only input.
    assert_eq!(NvmeNamespaceTable::parse("  \r\n  ").count(), Ok(0));
    Ok(())
}

#[test]
fn nvmenamespace_rejections() {
    assert_eq!(parse_row(""), Err(Errno::Einval));
    assert_eq!(parse_row("   \t  "), Err(Errno::Einval));
    assert_eq!(parse_row("nvme0 1 nvme0c0n1 nguid 1"), Err(Errno::Einval));
    assert_eq!(
        parse_row("nvme0 1 nvme0c0n1 nguid 1 optimized extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 abc nvme0c0n1 nguid 1 optimized"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 1 nvme0c0n1 nguid -1 optimized"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 1 nvme0c0n1 nguid 999999999999999 optimized"),
        Err(Errno::Einval)
    );
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}
