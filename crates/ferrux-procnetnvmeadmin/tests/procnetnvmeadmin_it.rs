use ferrux_procnetnvmeadmin::{NvmeAdminEntry, NvmeAdminTable, next_entry, parse_row};
use ferrux_types::Errno;

const WITH_HEADER_CRLF: &str = "\r\nCtrl   Opcode  Count  Errors  AvgUS  MaxUS\r\n\
\r\n\
nvme0  0x06    100    0       12     48\r\n\
nvme0  02      50     3       120    900\r\n\
nvme1  0X18    20     0       5      15\r\n\
\r\n";

const NO_HEADER: &str = "nvme2 0x0a 10 0 8 20\n";

#[test]
fn nvmeadmin_parse_lookup_and_count() -> Result<(), Errno> {
    let table = NvmeAdminTable::parse(WITH_HEADER_CRLF);
    assert_eq!(table.count(), Ok(3));

    let rows: Vec<NvmeAdminEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            NvmeAdminEntry {
                ctrl_id: "nvme0",
                opcode: 0x06,
                count: 100,
                errors: 0,
                avg_us: 12,
                max_us: 48,
            },
            NvmeAdminEntry {
                ctrl_id: "nvme0",
                opcode: 0x02,
                count: 50,
                errors: 3,
                avg_us: 120,
                max_us: 900,
            },
            NvmeAdminEntry {
                ctrl_id: "nvme1",
                opcode: 0x18,
                count: 20,
                errors: 0,
                avg_us: 5,
                max_us: 15,
            },
        ]
    );

    assert_eq!(table.find_by_ctrl_id("nvme1"), Ok(rows.get(2).copied()));
    assert_eq!(table.find_by_ctrl_id("nvme99"), Ok(None));

    assert_eq!(table.find_by_opcode(0x02), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_opcode(0xff), Ok(None));

    assert_eq!(table.find_first_with_errors(), Ok(rows.get(1).copied()));

    // Without optional header line.
    let no_hdr = NvmeAdminTable::parse(NO_HEADER);
    assert_eq!(no_hdr.count(), Ok(1));
    assert_eq!(no_hdr.find_first_with_errors(), Ok(None));
    assert_eq!(
        no_hdr.find_by_ctrl_id("nvme2"),
        Ok(Some(NvmeAdminEntry {
            ctrl_id: "nvme2",
            opcode: 0x0a,
            count: 10,
            errors: 0,
            avg_us: 8,
            max_us: 20,
        }))
    );

    // Empty / blank-only input.
    assert_eq!(NvmeAdminTable::parse("  \r\n  ").count(), Ok(0));
    Ok(())
}

#[test]
fn nvmeadmin_rejections() {
    assert_eq!(parse_row(""), Err(Errno::Einval));
    assert_eq!(parse_row("   \t  "), Err(Errno::Einval));
    assert_eq!(parse_row("nvme0 0x06 100 0 12"), Err(Errno::Einval));
    assert_eq!(
        parse_row("nvme0 0x06 100 0 12 48 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_row("nvme0 0x 100 0 12 48"), Err(Errno::Einval));
    assert_eq!(parse_row("nvme0 0x100 100 0 12 48"), Err(Errno::Einval));
    assert_eq!(parse_row("nvme0 zz 100 0 12 48"), Err(Errno::Einval));
    assert_eq!(parse_row("nvme0 0x06 abc 0 12 48"), Err(Errno::Einval));
    assert_eq!(parse_row("nvme0 0x06 100 -1 12 48"), Err(Errno::Einval));
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}
