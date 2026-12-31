use ferrux_procnetptype::{Ptype, PtypeError};

const HEADER: &str = "Type Device      Function\r\n";

#[test]
fn parses_ptype_crlf_blank_device_and_lookups() -> Result<(), PtypeError> {
    let input = format!(
        "\r\n{HEADER}\
         0800             ip_rcv\r\n\
         \r\n\
         0806             arp_rcv\r\n\
         86dd eth0        ipv6_rcv"
    );

    let table = Ptype::parse(&input)?;
    let all: Vec<_> = table.iter().collect::<Result<_, _>>()?;
    assert_eq!(all.len(), 3);

    let ipv4 = table
        .by_ethertype(0x0800)
        .next()
        .ok_or(PtypeError::InvalidRow)??;
    assert_eq!(ipv4.device, None);
    assert_eq!(ipv4.function, "ip_rcv");

    let wildcards: Vec<_> = table.by_device(None).collect::<Result<_, _>>()?;
    assert_eq!(wildcards.len(), 2);

    let eth0: Vec<_> = table.by_device(Some("eth0")).collect::<Result<_, _>>()?;
    assert_eq!(eth0.len(), 1);
    assert_eq!(
        eth0.first().ok_or(PtypeError::InvalidRow)?.ethertype,
        0x86dd
    );

    let by_fn: Vec<_> = table.by_function("arp_rcv").collect::<Result<_, _>>()?;
    assert_eq!(by_fn.len(), 1);
    assert_eq!(
        table.by_function("missing").collect::<Result<Vec<_>, _>>()?.len(),
        0
    );
    Ok(())
}

#[test]
fn rejects_malformed_header_row_and_hex() {
    assert_eq!(Ptype::parse(""), Err(PtypeError::InvalidHeader));
    assert_eq!(
        Ptype::parse("Type Wrong Function\n"),
        Err(PtypeError::InvalidHeader)
    );

    let too_short = format!("{HEADER}0800\n");
    assert_eq!(
        Ptype::parse(&too_short).and_then(|t| t.iter().collect::<Result<Vec<_>, _>>()),
        Err(PtypeError::InvalidRow)
    );

    let too_long = format!("{HEADER}0800 eth0 ip_rcv extra\n");
    assert_eq!(
        Ptype::parse(&too_long).and_then(|t| t.iter().collect::<Result<Vec<_>, _>>()),
        Err(PtypeError::InvalidRow)
    );

    let bad_hex = format!("{HEADER}ZZZZ ip_rcv\n");
    assert_eq!(
        Ptype::parse(&bad_hex).and_then(|t| t.iter().collect::<Result<Vec<_>, _>>()),
        Err(PtypeError::InvalidHex)
    );

    let short_hex = format!("{HEADER}800 ip_rcv\n");
    assert_eq!(
        Ptype::parse(&short_hex).and_then(|t| t.iter().collect::<Result<Vec<_>, _>>()),
        Err(PtypeError::InvalidHex)
    );
}
