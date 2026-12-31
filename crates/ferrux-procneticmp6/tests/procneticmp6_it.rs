use ferrux_procneticmp6::{Icmp6Table, ParseError};

const SAMPLE: &str = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000000000000000000000000000:003A 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 50001 2 0000000000000001 2
  11: 00000000000000000000000001000000:003A 00000000000000000000000001000000:0080 01 00000004:00000008 01:00000020 00000003  1000        7 50002 3 0000000000000002 9
  22: 000080FE000000000000000001000000:0081 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 50003 1 0000000000000003 4
";

#[test]
fn parses_sample_and_supports_lookups() {
    let parsed = Icmp6Table::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 3);
        assert_eq!(table.total_drops(), 15);
        assert_eq!(table.iter_by_uid(1000).count(), 2);
        assert_eq!(table.iter_by_local_port(0x003a).count(), 2);
        assert_eq!(table.find_by_uid(0).map(|e| e.inode), Some(50003));
        assert_eq!(table.find_by_local_port(0x0081).map(|e| e.slot), Some(22));

        let third = table.find_by_inode(50003);
        assert!(third.is_some());
        if let Some(e) = third {
            assert_eq!(
                e.local_ip_network_bytes(),
                [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            );
        }
    }
}

#[test]
fn rejects_column_mismatch_and_bad_integer() {
    let bad_cols = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000000000000000000000000000:003A
";
    assert_eq!(
        Icmp6Table::parse(bad_cols),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );

    let bad_uid = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000000000000000000000000000:003A 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 notnum 0 1 1 0 0
";
    assert_eq!(
        Icmp6Table::parse(bad_uid),
        Err(ParseError::InvalidInteger {
            line: 2,
            column: "uid",
        })
    );
}
