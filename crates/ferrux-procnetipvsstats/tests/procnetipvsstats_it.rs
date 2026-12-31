use ferrux_procnetipvsstats::{IpVsCounters, IpVsStats, ParseError};

const IPVS_CRLF: &str = "\r\n   Total Incoming Outgoing         Incoming         Outgoing\r\n   Conns  Packets  Packets            Bytes            Bytes\r\n000000000000001a 0000000000000200 00000000000001ff ffffffffffffffff 000000000000abcd\r\n\r\n Conns/s   Pkts/s   Pkts/s          Bytes/s          Bytes/s\r\n       2       20       1F              400              300\r\n\r\n";

#[test]
fn parses_crlf_and_full_width_u64_hex() {
    assert_eq!(
        IpVsStats::parse(IPVS_CRLF),
        Ok(IpVsStats {
            totals: IpVsCounters {
                conns: 0x1a,
                inpkts: 0x200,
                outpkts: 0x1ff,
                inbytes: u64::MAX,
                outbytes: 0xabcd,
            },
            rates: IpVsCounters {
                conns: 0x2,
                inpkts: 0x20,
                outpkts: 0x1f,
                inbytes: 0x400,
                outbytes: 0x300,
            },
        })
    );
}

#[test]
fn rejects_rate_header_mismatch_and_trailing_data() {
    let bad_rate_hdr = "\
Total Incoming Outgoing Incoming Outgoing
Conns Packets Packets Bytes Bytes
0 0 0 0 0
Conns/s Pkts/s Pkts/s Bytes/s
0 0 0 0 0
";
    assert_eq!(
        IpVsStats::parse(bad_rate_hdr),
        Err(ParseError::MalformedHeader { line: 3 })
    );

    let trailing = "\
Total Incoming Outgoing Incoming Outgoing
Conns Packets Packets Bytes Bytes
0 0 0 0 0
Conns/s Pkts/s Pkts/s Bytes/s Bytes/s
0 0 0 0 0
extra
";
    assert_eq!(
        IpVsStats::parse(trailing),
        Err(ParseError::UnexpectedTrailingData)
    );
}
