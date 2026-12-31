use ferrux_procnetfibtriestat::{FibTrieStat, MetricEntry, ParseError};

const SAMPLE: &str = "\
Basic info: size of leaf: 40 bytes, size of tnode: 40 bytes.
Local:
  Aver depth:     2.00
  Max depth:      4
  Leaves:         8
  Prefixes:       8
  Internal nodes: 3
    1: 1  2: 1  3: 1
  Pointers: 14
  Null ptrs: 4
  Total size: 1  kB

Main:
  Aver depth:     1.50
  Max depth:      2
  Leaves:         4
  Prefixes:       4
  Internal nodes: 1
    1: 1
  Pointers: 4
  Null ptrs: 0
  Total size: 2 kB

Custom 254:
  Leaves:         2
  Total size: 4 kB
";

#[test]
fn parses_sections_metrics_and_sizes() {
    let parsed = FibTrieStat::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(stat) = parsed {
        assert_eq!(stat.sections().count(), 3);
        assert_eq!(stat.sections().next(), Some("Local"));
        assert_eq!(stat.get_u64("Local", "Max depth"), Some(4));
        assert_eq!(stat.get_u64("Local", "Internal nodes"), Some(3));
        assert_eq!(stat.get_u64("Main", "Pointers"), Some(4));
        assert_eq!(stat.get_u64("Custom 254", "Leaves"), Some(2));
        assert_eq!(stat.total_size_kb("Local"), Some(1));
        assert_eq!(stat.total_size_bytes("Main"), Some(2048));
        assert_eq!(stat.total_size_bytes("Custom 254"), Some(4096));
        assert_eq!(stat.sum_total_size_bytes(), 7168);

        let first_metric = stat.metrics("Main").next();
        assert_eq!(
            first_metric,
            Some(MetricEntry {
                name: "Aver depth",
                value: "1.50",
            })
        );
    }
}

#[test]
fn rejects_invalid_histogram_entry() {
    let bad = "Local:\n  Internal nodes: 1\n    1: bad\n";
    assert_eq!(
        FibTrieStat::parse(bad),
        Err(ParseError::InvalidInteger { line: 3 })
    );
}
