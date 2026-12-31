use ferrux_procnetrpcnfs::{NetStats, NfsClientStats, ParseError, RpcStats};

const NFS_CRLF: &str = "\r\nnet 250 50 200 10\r\n\r\nrpc 250 4 2\r\nproc2 2 11 22\r\nproc4 3 7 8 9\r\n\r\n";

#[test]
fn parses_crlf_and_blank_lines_with_lookups() {
    let parsed = NfsClientStats::parse(NFS_CRLF);
    assert!(parsed.is_ok());
    if let Ok(stats) = parsed {
        assert_eq!(
            stats.net(),
            Some(NetStats {
                cnt: 250,
                udpcnt: 50,
                tcpcnt: 200,
                tcpconn: 10,
            })
        );
        assert_eq!(
            stats.rpc(),
            Some(RpcStats {
                cnt: 250,
                retrans: 4,
                authrefrsh: 2,
            })
        );

        let raw_proc2 = stats.get_values("proc2");
        assert!(raw_proc2.is_some());
        if let Some(mut it) = raw_proc2 {
            assert_eq!(it.next(), Some(2));
            assert_eq!(it.next(), Some(11));
            assert_eq!(it.next(), Some(22));
            assert_eq!(it.next(), None);
        }

        let proc4 = stats.proc_counts("proc4");
        assert!(proc4.is_some());
        if let Some(mut it) = proc4 {
            assert_eq!(it.next(), Some(7));
            assert_eq!(it.next(), Some(8));
            assert_eq!(it.next(), Some(9));
            assert_eq!(it.next(), None);
        }
    }
}

#[test]
fn rejects_tag_without_values_and_proc_count_mismatch() {
    assert_eq!(
        NfsClientStats::parse("net\n"),
        Err(ParseError::MalformedRow { row: 1 })
    );
    assert_eq!(
        NfsClientStats::parse("proc3 2 10 20 30\n"),
        Err(ParseError::MalformedRow { row: 1 })
    );
}
