use ferrux_interconnect::{
    IccAggregate, IccNodeTable, IccReqTable, aggregate, aggregate_clamped, hash_state,
};
use ferrux_types::Errno;

#[test]
fn multi_client_aggregation_and_updates() {
    let mut nodes: IccNodeTable<4> = IccNodeTable::new();
    let mut reqs: IccReqTable<8> = IccReqTable::new();

    nodes.register(1, 10_000).unwrap();
    nodes.register(2, 5_000).unwrap();

    reqs.add(10, 1, 2_000, 4_000, true).unwrap();
    reqs.add(11, 1, 3_500, 6_000, true).unwrap();
    reqs.add(12, 1, 9_000, 9_500, false).unwrap(); // disabled, ignored
    reqs.add(20, 2, 1_000, 2_000, true).unwrap(); // different node

    let agg1 = aggregate(&mut nodes, &reqs, 1).unwrap();
    assert_eq!(
        agg1,
        IccAggregate {
            avg_bw_kbps: 5_500,
            peak_bw_kbps: 6_000,
        }
    );
    let n1 = nodes.get(1).unwrap();
    assert_eq!(n1.avg_bw_kbps, 5_500);
    assert_eq!(n1.peak_bw_kbps, 6_000);

    // Disable one client and re-aggregate.
    reqs.set_enabled(10, false).unwrap();
    let agg2 = aggregate(&mut nodes, &reqs, 1).unwrap();
    assert_eq!(
        agg2,
        IccAggregate {
            avg_bw_kbps: 3_500,
            peak_bw_kbps: 6_000,
        }
    );

    // Remove remaining active client and re-aggregate -> zeroed.
    reqs.remove(11).unwrap();
    let agg3 = aggregate(&mut nodes, &reqs, 1).unwrap();
    assert_eq!(
        agg3,
        IccAggregate {
            avg_bw_kbps: 0,
            peak_bw_kbps: 0,
        }
    );
}

#[test]
fn ceiling_enforcement_saturation_and_clamping() {
    let mut nodes: IccNodeTable<2> = IccNodeTable::new();
    let mut reqs: IccReqTable<4> = IccReqTable::new();

    nodes.register(1, 5_000).unwrap();
    reqs.add(1, 1, 3_000, 4_000, true).unwrap();
    reqs.add(2, 1, 2_500, 3_000, true).unwrap();

    // Average sum 5_500 > 5_000 ceiling -> Erange without mutating cached values.
    assert_eq!(aggregate(&mut nodes, &reqs, 1), Err(Errno::Erange));
    assert_eq!(nodes.get(1).unwrap().avg_bw_kbps, 0);
    assert_eq!(nodes.get(1).unwrap().peak_bw_kbps, 0);

    // Clamped aggregation caps at max_bw_kbps.
    let clamped = aggregate_clamped(&mut nodes, &reqs, 1).unwrap();
    assert_eq!(
        clamped,
        IccAggregate {
            avg_bw_kbps: 5_000,
            peak_bw_kbps: 4_000,
        }
    );

    // Saturating sum handles u64::MAX without overflow panic.
    reqs.set_bw(1, u64::MAX, 4_500).unwrap();
    reqs.set_bw(2, 100, 4_600).unwrap();
    assert_eq!(aggregate(&mut nodes, &reqs, 1), Err(Errno::Erange));
    let clamped_sat = aggregate_clamped(&mut nodes, &reqs, 1).unwrap();
    assert_eq!(
        clamped_sat,
        IccAggregate {
            avg_bw_kbps: 5_000,
            peak_bw_kbps: 4_600,
        }
    );
}

#[test]
fn missing_duplicate_and_capacity_errors() {
    let mut nodes: IccNodeTable<2> = IccNodeTable::new();
    let mut reqs: IccReqTable<2> = IccReqTable::new();

    assert_eq!(aggregate(&mut nodes, &reqs, 99), Err(Errno::Enoent));
    assert_eq!(aggregate_clamped(&mut nodes, &reqs, 99), Err(Errno::Enoent));
    assert!(nodes.is_empty());
    assert!(reqs.is_empty());

    nodes.register(1, 1_000).unwrap();
    assert_eq!(nodes.register(1, 2_000), Err(Errno::Eexist));
    nodes.register(2, 1_000).unwrap();
    assert_eq!(nodes.register(3, 1_000), Err(Errno::Enospc));
    assert_eq!(nodes.len(), 2);

    reqs.add(10, 1, 100, 200, true).unwrap();
    assert_eq!(reqs.add(10, 1, 100, 200, true), Err(Errno::Eexist));
    reqs.add(11, 2, 100, 200, true).unwrap();
    assert_eq!(reqs.add(12, 1, 100, 200, true), Err(Errno::Enospc));
    assert_eq!(reqs.len(), 2);

    assert_eq!(reqs.set_enabled(99, false), Err(Errno::Enoent));
    assert_eq!(reqs.set_bw(99, 1, 2), Err(Errno::Enoent));
    assert_eq!(reqs.remove(99), Err(Errno::Enoent));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let mut n1: IccNodeTable<2> = IccNodeTable::new();
    let mut r1: IccReqTable<2> = IccReqTable::new();
    let mut n2: IccNodeTable<2> = IccNodeTable::new();
    let mut r2: IccReqTable<2> = IccReqTable::new();

    assert_eq!(hash_state(&n1, &r1), hash_state(&n2, &r2));

    n1.register(1, 1_000).unwrap();
    n2.register(1, 1_000).unwrap();
    r1.add(1, 1, 250, 500, true).unwrap();
    r2.add(1, 1, 250, 500, true).unwrap();
    assert_eq!(hash_state(&n1, &r1), hash_state(&n2, &r2));

    let before = hash_state(&n1, &r1);
    aggregate(&mut n1, &r1, 1).unwrap();
    assert_ne!(before, hash_state(&n1, &r1));
}
