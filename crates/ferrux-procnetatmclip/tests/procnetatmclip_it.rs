use ferrux_procnetatmclip::{AtmClipEntry, AtmClipTable, next_entry, parse_header, parse_row};
use ferrux_types::Errno;

const SAMPLE_CRLF: &str = "\r\nIP               Dev   VPI  VCI  State\r\n\
\r\n\
192.0.2.10       atm0  0    32   UP\r\n\
198.51.100.20    atm1  1    40   RESOLVING\r\n\
\r\n";

#[test]
fn atm_clip_parse_lookup_and_count() -> Result<(), Errno> {
    let table = AtmClipTable::parse(SAMPLE_CRLF)?;
    assert_eq!(table.count(), Ok(2));

    let rows: Vec<AtmClipEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            AtmClipEntry {
                ip: "192.0.2.10",
                dev: "atm0",
                vpi: 0,
                vci: 32,
                state: "UP",
            },
            AtmClipEntry {
                ip: "198.51.100.20",
                dev: "atm1",
                vpi: 1,
                vci: 40,
                state: "RESOLVING",
            },
        ]
    );

    assert_eq!(table.find_by_ip("198.51.100.20"), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_dev("atm0"), Ok(rows.first().copied()));
    assert_eq!(table.find_by_vpi_vci(1, 40), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_ip("203.0.113.1"), Ok(None));
    assert_eq!(table.find_by_dev("atm9"), Ok(None));
    assert_eq!(table.find_by_vpi_vci(0, 99), Ok(None));

    // Empty body after valid header.
    let empty_table = AtmClipTable::parse("IP Dev VPI VCI State\n")?;
    assert_eq!(empty_table.count(), Ok(0));
    Ok(())
}

#[test]
fn atm_clip_rejections() {
    assert_eq!(parse_header(""), Err(Errno::Einval));
    assert_eq!(parse_header("   \r\n  "), Err(Errno::Einval));
    assert_eq!(parse_header("IP Dev VPI VCI"), Err(Errno::Einval));
    assert_eq!(parse_header("IP Dev VPI VCI State Extra"), Err(Errno::Einval));
    assert_eq!(parse_header("Addr Dev VPI VCI State"), Err(Errno::Einval));

    // Too few / too many columns / invalid u16 VPI/VCI.
    assert_eq!(parse_row("192.0.2.10 atm0 0 32"), Err(Errno::Einval));
    assert_eq!(
        parse_row("192.0.2.10 atm0 0 32 UP extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_row("192.0.2.10 atm0 x 32 UP"), Err(Errno::Einval));
    assert_eq!(parse_row("192.0.2.10 atm0 0 70000 UP"), Err(Errno::Einval));
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}