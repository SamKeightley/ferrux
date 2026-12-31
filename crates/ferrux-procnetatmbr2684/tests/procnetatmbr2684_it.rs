use ferrux_procnetatmbr2684::{Br2684Table, MacMode, ParseError};

const SAMPLE: &str = "\
dev nas0: num=1, mac=00:11:22:33:44:55 (auto)
  vcc 0.8.35: encaps=LLC, payload=bridged, failed=3
  vcc 0.8.36: encaps=VC, payload=routed, failed=2
dev nas1: num=2, mac=AA:BB:CC:DD:EE:FF (manual)
  vcc 1.0.32: encaps=LLC, payload=bridged, failed=5
";

#[test]
fn parses_sample_supports_lookups_and_totals() {
    let parsed = Br2684Table::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.devices().count(), 2);
        assert_eq!(table.vccs().count(), 3);
        assert_eq!(table.total_failed(), 10);
        assert_eq!(table.find_device("nas1").map(|d| d.mac_mode), Some(MacMode::Manual));
        assert_eq!(table.find_vcc(0, 8, 36).map(|v| v.dev), Some("nas0"));
        assert_eq!(table.find_vcc(1, 0, 32).map(|v| v.dev), Some("nas1"));
        assert_eq!(table.find_vcc(9, 0, 0), None);
    }
}

#[test]
fn rejects_malformed_lines_and_bad_integer() {
    assert_eq!(
        Br2684Table::parse("garbage line\n"),
        Err(ParseError::UnexpectedLine { line: 1 })
    );
    assert_eq!(
        Br2684Table::parse("dev nas0: num=abc, mac=00:11:22:33:44:55 (auto)\n"),
        Err(ParseError::InvalidInteger {
            line: 1,
            column: "num",
        })
    );
    assert_eq!(
        Br2684Table::parse(
            "dev nas0: num=1, mac=00:11:22:33:44:55 (auto)\n  vcc 0.8.35: encaps=LLC, payload=bridged, failed=bad\n"
        ),
        Err(ParseError::InvalidInteger {
            line: 2,
            column: "failed",
        })
    );
}