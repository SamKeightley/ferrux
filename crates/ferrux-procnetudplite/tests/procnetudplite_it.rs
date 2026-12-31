use ferrux_procnetudplite::{ParseError, UdpLiteTable};

const SAMPLE: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:1388 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 60001 2 0000000000000001 5
  15: 0100007F:1388 0200007F:1389 01 0000000A:0000000B 01:00000010 00000002  1000        5 60002 3 0000000000000002 7
  20: 0A000001:138A 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 60003 1 0000000000000003 2
";

#[test]
fn parses_sample_and_supports_lookups() {
    let parsed = UdpLiteTable::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 3);
        assert_eq!(table.total_drops(), 14);
        assert_eq!(table.iter_by_uid(1000).count(), 2);
        assert_eq!(table.iter_by_local_port(5000).count(), 2);
        assert_eq!(table.find_by_uid(0).map(|e| e.inode), Some(60003));
        assert_eq!(table.find_by_local_port(5002).map(|e| e.slot), Some(20));

        let second = table.find_by_inode(60002);
        assert!(second.is_some());
        if let Some(e) = second {
            assert_eq!(e.tx_queue, 0x0a);
            assert_eq!(e.rx_queue, 0x0b);
            assert_eq!(e.tr, 1);
            assert_eq!(e.tm_when, 0x10);
            assert_eq!(e.retransmit, 2);
            assert_eq!(e.remote_ip_le_octets(), [127, 0, 0, 2]);
            assert_eq!(e.remote_port, 5001);
        }
    }
}

#[test]
fn rejects_column_mismatch_and_bad_integer() {
    let bad_cols = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:1388 00000000:0000
";
    assert_eq!(
        UdpLiteTable::parse(bad_cols),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );

    let bad_drops = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:1388 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1 1 0 xyz
";
    assert_eq!(
        UdpLiteTable::parse(bad_drops),
        Err(ParseError::InvalidInteger {
            line: 2,
            column: "drops",
        })
    );
}
