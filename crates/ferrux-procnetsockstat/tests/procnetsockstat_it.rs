use ferrux_procnetsockstat::{SockStat, SockStatError};

#[test]
fn parses_sockstat_and_sockstat6_crlf_lookups() -> Result<(), SockStatError> {
    let input = concat!(
        "\r\n",
        "sockets: used 123\r\n",
        "\r\n",
        "TCP: inuse 5 orphan 0 tw 2 alloc 7 mem 1\r\n",
        "UDP: inuse 3 mem 0\r\n",
        "TCP6: inuse 2"
    );

    let stat = SockStat::new(input);
    let sections: Vec<_> = stat.sections().collect::<Result<_, _>>()?;
    assert_eq!(sections.len(), 4);

    assert_eq!(stat.get("sockets", "used")?, Some(123));
    assert_eq!(stat.get("TCP", "inuse")?, Some(5));
    assert_eq!(stat.get("TCP", "tw")?, Some(2));
    assert_eq!(stat.get("TCP", "alloc")?, Some(7));
    assert_eq!(stat.get("TCP", "mem")?, Some(1));
    assert_eq!(stat.get("UDP", "inuse")?, Some(3));
    assert_eq!(stat.get("TCP6", "inuse")?, Some(2));
    assert_eq!(stat.get("TCP", "missing")?, None);
    assert_eq!(stat.get("RAW", "inuse")?, None);

    let tcp = stat.section("TCP")?.ok_or(SockStatError::InvalidRow)?;
    let pairs: Vec<_> = tcp.pairs().collect::<Result<_, _>>()?;
    assert_eq!(pairs.len(), 5);
    Ok(())
}

#[test]
fn rejects_malformed_rows_odd_tokens_and_invalid_ints() {
    assert_eq!(
        SockStat::new("TCP inuse 5\n")
            .sections()
            .collect::<Result<Vec<_>, _>>(),
        Err(SockStatError::MissingColon)
    );
    assert_eq!(
        SockStat::new(": inuse 5\n")
            .sections()
            .collect::<Result<Vec<_>, _>>(),
        Err(SockStatError::InvalidRow)
    );
    assert_eq!(
        SockStat::new("TCP:\n")
            .sections()
            .collect::<Result<Vec<_>, _>>(),
        Err(SockStatError::InvalidRow)
    );
    assert_eq!(
        SockStat::new("TCP: inuse 5 orphan\n")
            .sections()
            .collect::<Result<Vec<_>, _>>(),
        Err(SockStatError::OddTokenCount)
    );
    assert_eq!(
        SockStat::new("TCP: inuse nope\n")
            .sections()
            .collect::<Result<Vec<_>, _>>(),
        Err(SockStatError::InvalidNumber)
    );
}
