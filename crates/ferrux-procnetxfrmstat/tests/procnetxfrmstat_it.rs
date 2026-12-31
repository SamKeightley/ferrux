use ferrux_procnetxfrmstat::{ParseError, XfrmStat};

const XFRM_CRLF: &str = "\r\nXfrmInError                     100\r\n\r\nXfrmInNoStates                  200\r\nXfrmOutError                    50\r\nXfrmOutBundleGenError           25\r\nXfrmFwdHdrError                 5\r\n\r\n";

#[test]
fn parses_crlf_and_blank_lines_with_totals() {
    let parsed = XfrmStat::parse(XFRM_CRLF);
    assert!(parsed.is_ok());
    if let Ok(stat) = parsed {
        assert_eq!(stat.len(), 5);
        assert_eq!(stat.inbound_total(), 300);
        assert_eq!(stat.outbound_total(), 75);
        assert_eq!(stat.total(), 380);
        assert_eq!(stat.get("XfrmFwdHdrError"), Some(5));
    }
}

#[test]
fn saturating_totals_and_error_variants() {
    let big = format!("XfrmInError {}\nXfrmInHdrError 10\n", u64::MAX);
    let parsed = XfrmStat::parse(&big);
    assert!(parsed.is_ok());
    if let Ok(stat) = parsed {
        assert_eq!(stat.inbound_total(), u64::MAX);
        assert_eq!(stat.total(), u64::MAX);
    }

    assert_eq!(
        XfrmStat::parse("XfrmInError -1\n"),
        Err(ParseError::InvalidInteger { row: 1 })
    );
}
