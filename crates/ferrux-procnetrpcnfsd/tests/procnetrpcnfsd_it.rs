use ferrux_procnetrpcnfsd::{IoStats, NetStats, NfsdStats, ParseError, RcStats, RpcStats};

const NFSD_CRLF: &str = "\r\nrc 100 5 900\r\n\r\nio 4096 8192\r\nnet 50 10 40 4\r\nrpc 50 2 1 1 0\r\nproc2 2 11 22\r\nproc4 3 1 2 3\r\n\r\n";

#[test]
fn parses_crlf_and_blank_lines_with_raw_lookup() {
    let parsed = NfsdStats::parse(NFSD_CRLF);
    assert!(parsed.is_ok());
    if let Ok(stats) = parsed {
        assert_eq!(
            stats.rc(),
            Some(RcStats {
                hits: 100,
                misses: 5,
                nocache: 900,
            })
        );
        assert_eq!(
            stats.io(),
            Some(IoStats {
                read_bytes: 4096,
                write_bytes: 8192,
            })
        );
        assert_eq!(
            stats.net(),
            Some(NetStats {
                cnt: 50,
                udpcnt: 10,
                tcpcnt: 40,
                tcpconn: 4,
            })
        );
        assert_eq!(
            stats.rpc(),
            Some(RpcStats {
                cnt: 50,
                badcnt: 2,
                badfmt: 1,
                badauth: 1,
                badcint: 0,
            })
        );

        let proc2 = stats.get_values("proc2");
        assert!(proc2.is_some());
        if let Some(mut it) = proc2 {
            assert_eq!(it.next(), Some(2));
            assert_eq!(it.next(), Some(11));
            assert_eq!(it.next(), Some(22));
            assert_eq!(it.next(), None);
        }
    }
}

#[test]
fn rejects_tag_without_values_and_bad_rpc_count() {
    assert_eq!(
        NfsdStats::parse("fh\n"),
        Err(ParseError::MalformedRow { row: 1 })
    );
    assert_eq!(
        NfsdStats::parse("rpc 1 2 3 4\n"),
        Err(ParseError::MalformedRow { row: 1 })
    );
}
