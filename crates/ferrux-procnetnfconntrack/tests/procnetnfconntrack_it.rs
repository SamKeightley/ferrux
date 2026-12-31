use ferrux_procnetnfconntrack::{Conntrack, ConntrackError};

#[test]
fn parses_nf_conntrack_crlf_flags_and_lookups() -> Result<(), ConntrackError> {
    let input = concat!(
        "\r\n",
        "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.10 dst=93.184.216.34 sport=51234 dport=443 src=93.184.216.34 dst=192.168.1.10 sport=443 dport=51234 [ASSURED] mark=42 use=2\r\n",
        "\r\n",
        "ipv4     2 udp      17 29 src=192.168.1.10 dst=8.8.8.8 sport=40000 dport=53 [UNREPLIED] src=8.8.8.8 dst=192.168.1.10 sport=53 dport=40000 mark=0 use=1"
    );

    let table = Conntrack::new(input);
    let all: Vec<_> = table.iter().collect::<Result<_, _>>()?;
    assert_eq!(all.len(), 2);

    let tcp = table
        .by_l4proto("tcp")
        .next()
        .ok_or(ConntrackError::InvalidRow)??;
    assert_eq!(tcp.l3proto, "ipv4");
    assert_eq!(tcp.l3num, 2);
    assert_eq!(tcp.l4num, 6);
    assert_eq!(tcp.timeout, 431_999);
    assert_eq!(tcp.state, Some("ESTABLISHED"));
    assert_eq!(tcp.original.src, Some("192.168.1.10"));
    assert_eq!(tcp.original.dst, Some("93.184.216.34"));
    assert_eq!(tcp.original.sport, Some(51_234));
    assert_eq!(tcp.original.dport, Some(443));
    assert_eq!(tcp.reply.src, Some("93.184.216.34"));
    assert_eq!(tcp.reply.dport, Some(51_234));
    assert_eq!(tcp.mark, Some(42));
    assert_eq!(tcp.use_count, Some(2));
    assert!(tcp.assured);
    assert!(!tcp.unreplied);

    let by_mark: Vec<_> = table.by_mark(42).collect::<Result<_, _>>()?;
    assert_eq!(by_mark.len(), 1);

    let by_ip: Vec<_> = table.by_ip("8.8.8.8").collect::<Result<_, _>>()?;
    assert_eq!(by_ip.len(), 1);
    let udp = by_ip.first().ok_or(ConntrackError::InvalidRow)?;
    assert_eq!(udp.state, None);
    assert!(udp.unreplied);
    assert!(!udp.assured);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_invalid_ints() {
    assert_eq!(
        Conntrack::new("ipv4 2 tcp 6\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ConntrackError::InvalidRow)
    );
    assert_eq!(
        Conntrack::new("ipv4 two tcp 6 10\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ConntrackError::InvalidNumber)
    );
    assert_eq!(
        Conntrack::new("ipv4 2 tcp 6 10 sport=notaport\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ConntrackError::InvalidNumber)
    );
    assert_eq!(
        Conntrack::new("ipv4 2 udp 17 10 mark=xyz\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ConntrackError::InvalidNumber)
    );
}
