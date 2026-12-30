use ferrux_perf::{EventKind, PerfConfig, PerfScope, PerfTable};
use ferrux_types::{Errno, LogicalTick, Pid};

#[test]
fn group_enable_disable_and_reset() {
    let mut perf: PerfTable = PerfTable::new();
    let t0 = LogicalTick(100);

    let leader = perf
        .open(
            PerfConfig::new(EventKind::Cycles)
                .with_pid(Pid(42))
                .with_disabled(true),
            None,
            t0,
        )
        .ok();
    assert!(leader.is_some());
    let Some(leader) = leader else { return };

    let m_ins = perf
        .open(
            PerfConfig::new(EventKind::Instructions)
                .with_pid(Pid(42))
                .with_disabled(true),
            Some(leader),
            t0,
        )
        .ok();
    let m_miss = perf
        .open(
            PerfConfig::new(EventKind::CacheMisses)
                .with_pid(Pid(42))
                .with_disabled(true),
            Some(leader),
            t0,
        )
        .ok();
    let (Some(m_ins), Some(m_miss)) = (m_ins, m_miss) else {
        return;
    };

    // Disabled counters ignore recorded deltas.
    assert_eq!(perf.record(leader, 500, LogicalTick(110), 0x1000), Ok(false));
    assert_eq!(perf.read(leader, LogicalTick(110)).map(|r| r.value), Ok(0));

    // Enable the entire group at t=200.
    assert_eq!(perf.enable(leader, PerfScope::Group, LogicalTick(200)), Ok(()));
    assert_eq!(perf.record(leader, 1000, LogicalTick(250), 0x1000), Ok(false));
    assert_eq!(perf.record(m_ins, 800, LogicalTick(250), 0x1004), Ok(false));
    assert_eq!(perf.record(m_miss, 12, LogicalTick(250), 0x1008), Ok(false));

    let group = perf.read_group(m_ins, LogicalTick(300));
    assert!(group.is_ok());
    if let Ok(g) = group {
        assert_eq!(g.leader, leader);
        assert_eq!(g.len(), 3);
        assert_eq!(g.time_enabled, 100);
        assert_eq!(g.time_running, 100);
        let vals: Vec<(EventKind, u64)> = g.iter().map(|r| (r.kind, r.value)).collect();
        assert_eq!(
            vals,
            vec![
                (EventKind::Cycles, 1000),
                (EventKind::Instructions, 800),
                (EventKind::CacheMisses, 12),
            ]
        );
    }

    // Group reset zeroes all values while preserving time accounting.
    assert_eq!(perf.reset(m_miss, PerfScope::Group, LogicalTick(300)), Ok(()));
    let group_after = perf.read_group(leader, LogicalTick(300));
    assert!(group_after.is_ok());
    if let Ok(g) = group_after {
        assert_eq!(g.time_enabled, 100);
        assert!(g.iter().all(|r| r.value == 0));
    }

    // Cannot close leader while members exist.
    assert_eq!(perf.close(leader), Err(Errno::Ebusy));
}

#[test]
fn time_enabled_vs_running_multiplexing() {
    let mut perf: PerfTable = PerfTable::new();
    let id = perf
        .open(PerfConfig::new(EventKind::TaskClock), None, LogicalTick(0))
        .ok();
    let Some(id) = id else { return };

    // Running from t=0..100
    assert_eq!(perf.record(id, 100, LogicalTick(100), 0), Ok(false));
    // Descheduled (still enabled) from t=100..250
    assert_eq!(perf.set_running(id, false, LogicalTick(100)), Ok(()));
    assert_eq!(perf.record(id, 999, LogicalTick(250), 0), Ok(false));
    // Rescheduled from t=250..300
    assert_eq!(perf.set_running(id, true, LogicalTick(250)), Ok(()));
    assert_eq!(perf.record(id, 50, LogicalTick(300), 0), Ok(false));

    let snap = perf.read(id, LogicalTick(300));
    assert!(snap.is_ok());
    if let Ok(r) = snap {
        assert_eq!(r.value, 150);
        assert_eq!(r.time_enabled, 300);
        assert_eq!(r.time_running, 150);
    }
}

#[test]
fn sample_ring_overflow_tracks_lost_samples() {
    let mut perf: PerfTable<8, 2> = PerfTable::new();
    let id = perf
        .open(
            PerfConfig::new(EventKind::BranchMisses).with_sample_period(10),
            None,
            LogicalTick(0),
        )
        .ok();
    let Some(id) = id else { return };

    assert_eq!(perf.record(id, 10, LogicalTick(1), 0x10), Ok(true));
    assert_eq!(perf.record(id, 10, LogicalTick(2), 0x20), Ok(true));
    // Ring cap is 2; third sample overflows and increments lost_samples.
    assert_eq!(perf.record(id, 10, LogicalTick(3), 0x30), Ok(false));
    assert_eq!(perf.sample_count(), 2);
    assert_eq!(perf.lost_samples(), 1);

    let s1 = perf.pop_sample();
    let s2 = perf.pop_sample();
    assert_eq!(s1.map(|s| (s.ip, s.value)), Some((0x10, 10)));
    assert_eq!(s2.map(|s| (s.ip, s.value)), Some((0x20, 20)));
    assert_eq!(perf.pop_sample(), None);
}

#[test]
fn invalid_group_and_config_rejected_and_hash_is_deterministic() {
    let mut perf: PerfTable = PerfTable::new();
    let t0 = LogicalTick(0);

    // Zero sample period is rejected.
    assert_eq!(
        perf.open(
            PerfConfig::new(EventKind::PageFaults).with_sample_period(0),
            None,
            t0
        ),
        Err(Errno::Einval)
    );

    let leader = perf
        .open(PerfConfig::new(EventKind::Cycles), None, t0)
        .ok();
    let Some(leader) = leader else { return };

    let member = perf
        .open(
            PerfConfig::new(EventKind::ContextSwitches),
            Some(leader),
            t0,
        )
        .ok();
    let Some(member) = member else { return };

    // Nested grouping (member as leader) is rejected.
    assert_eq!(
        perf.open(
            PerfConfig::new(EventKind::Instructions),
            Some(member),
            t0
        ),
        Err(Errno::Einval)
    );

    // Closed/stale handle as leader is rejected.
    assert_eq!(perf.close(member), Ok(()));
    assert_eq!(
        perf.open(
            PerfConfig::new(EventKind::Instructions),
            Some(member),
            t0
        ),
        Err(Errno::Einval)
    );

    // Determinism across identical runs.
    let mut p2: PerfTable = PerfTable::new();
    let l2 = p2.open(PerfConfig::new(EventKind::Cycles), None, t0).ok();
    let Some(l2) = l2 else { return };
    let m2 = p2
        .open(PerfConfig::new(EventKind::ContextSwitches), Some(l2), t0)
        .ok();
    let Some(m2) = m2 else { return };
    assert_eq!(p2.close(m2), Ok(()));

    assert_eq!(perf.state_hash(), p2.state_hash());
}
