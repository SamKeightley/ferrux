use ferrux_cgroup::{
    CgroupTree, CpuChargeOutcome, IoChargeOutcome, IoLimits, Limit, OomDecision,
};
use ferrux_types::{Errno, Pid};

#[test]
fn hierarchy_creation_removal_and_errors() -> Result<(), Errno> {
    let mut tree = CgroupTree::new();
    let root = tree.root();

    // Cannot remove root.
    assert_eq!(tree.remove_cgroup(root), Err(Errno::Ebusy));

    // Reject invalid names.
    assert_eq!(tree.create_cgroup(root, b""), Err(Errno::Einval));
    assert_eq!(tree.create_cgroup(root, b"a/b"), Err(Errno::Einval));

    let app = tree.create_cgroup(root, b"app")?;
    // Duplicate sibling rejected.
    assert_eq!(tree.create_cgroup(root, b"app"), Err(Errno::Eexist));

    let worker = tree.create_cgroup(app, b"worker")?;
    assert_eq!(tree.cgroup_stat(root)?.nr_descendants, 2);
    assert_eq!(tree.cgroup_stat(app)?.nr_descendants, 1);

    // Non-empty parent cannot be removed.
    assert_eq!(tree.remove_cgroup(app), Err(Errno::Ebusy));

    // Attach process -> leaf cannot be removed.
    tree.attach_proc(worker, Pid(10), 4096)?;
    assert_eq!(tree.remove_cgroup(worker), Err(Errno::Ebusy));

    // Detach -> remove leaf -> remove parent.
    tree.detach_proc(Pid(10))?;
    tree.remove_cgroup(worker)?;
    assert_eq!(tree.remove_cgroup(worker), Err(Errno::Enoent));
    tree.remove_cgroup(app)?;
    assert_eq!(tree.cgroup_stat(root)?.nr_descendants, 0);
    Ok(())
}

#[test]
fn hierarchical_pids_and_memory_limits_are_atomic() -> Result<(), Errno> {
    let mut tree = CgroupTree::new();
    let root = tree.root();
    let parent = tree.create_cgroup(root, b"svc")?;
    let child_a = tree.create_cgroup(parent, b"a")?;
    let child_b = tree.create_cgroup(parent, b"b")?;

    tree.set_pids_max(parent, Limit::Value(2))?;
    tree.set_memory_limits(parent, Limit::Value(6144), Limit::Value(8192))?;

    tree.attach_proc(child_a, Pid(1), 4096)?;
    tree.attach_proc(child_b, Pid(2), 2048)?;

    // Third PID violates parent pids.max -> EAGAIN, state untouched.
    assert_eq!(tree.attach_proc(child_a, Pid(3), 0), Err(Errno::Eagain));
    assert_eq!(tree.proc_cgroup(Pid(3)), None);
    assert_eq!(tree.cgroup_stat(parent)?.pids_current, 2);
    assert_eq!(tree.cgroup_stat(parent)?.pids_max_events, 1);

    // Charging 4096 to Pid(1) exceeds parent memory.max (6144 + 4096 = 10240 > 8192) -> ENOMEM.
    assert_eq!(tree.charge_memory(Pid(1), 4096), Err(Errno::Enomem));
    assert_eq!(tree.proc_memory(Pid(1)), Some(4096));
    assert_eq!(tree.cgroup_stat(parent)?.memory_current, 6144);
    assert_eq!(tree.cgroup_stat(parent)?.memory_max_events, 1);

    // Charging 1024 crosses memory.high (6144 -> 7168 > 6144) but stays below memory.max.
    tree.charge_memory(Pid(1), 1024)?;
    let stat = tree.cgroup_stat(parent)?;
    assert_eq!(stat.memory_current, 7168);
    assert_eq!(stat.memory_peak, 7168);
    assert_eq!(stat.memory_high_events, 1);
    Ok(())
}

#[test]
fn lca_aware_migration_and_atomic_rollback() -> Result<(), Errno> {
    let mut tree = CgroupTree::new();
    let root = tree.root();
    let parent = tree.create_cgroup(root, b"slice")?;
    let a = tree.create_cgroup(parent, b"a")?;
    let b = tree.create_cgroup(parent, b"b")?;

    // Tight parent limits: exactly 1 PID and 4096 bytes.
    tree.set_pids_max(parent, Limit::Value(1))?;
    tree.set_memory_limits(parent, Limit::Max, Limit::Value(4096))?;
    tree.set_memory_limits(b, Limit::Max, Limit::Value(2048))?;

    tree.attach_proc(a, Pid(42), 4096)?;

    // Migrating to sibling `b` fails atomically due to `b`'s memory.max (2048 < 4096).
    assert_eq!(tree.migrate_proc(Pid(42), b), Err(Errno::Enomem));
    assert_eq!(tree.proc_cgroup(Pid(42)), Some(a));
    assert_eq!(tree.cgroup_stat(a)?.pids_current, 1);
    assert_eq!(tree.cgroup_stat(a)?.memory_current, 4096);
    assert_eq!(tree.cgroup_stat(b)?.pids_current, 0);
    assert_eq!(tree.cgroup_stat(b)?.memory_current, 0);

    // Raise `b`'s memory.max; migration succeeds even though `parent` is already at max!
    tree.set_memory_limits(b, Limit::Max, Limit::Value(4096))?;
    tree.migrate_proc(Pid(42), b)?;
    assert_eq!(tree.proc_cgroup(Pid(42)), Some(b));
    assert_eq!(tree.cgroup_stat(a)?.pids_current, 0);
    assert_eq!(tree.cgroup_stat(a)?.memory_current, 0);
    assert_eq!(tree.cgroup_stat(b)?.pids_current, 1);
    assert_eq!(tree.cgroup_stat(b)?.memory_current, 4096);
    assert_eq!(tree.cgroup_stat(parent)?.pids_current, 1);
    assert_eq!(tree.cgroup_stat(parent)?.memory_current, 4096);
    Ok(())
}

#[test]
fn cpu_quota_and_io_throttle_accounting() -> Result<(), Errno> {
    let mut tree = CgroupTree::new();
    let root = tree.root();
    let cg = tree.create_cgroup(root, b"batch")?;
    tree.attach_proc(cg, Pid(7), 0)?;

    // Reject zero period.
    assert_eq!(tree.set_cpu_max(cg, Limit::Value(10_000), 0), Err(Errno::Einval));
    assert_eq!(
        tree.set_io_max(cg, IoLimits::default(), 0),
        Err(Errno::Einval)
    );

    // 50ms quota per 100ms period.
    tree.set_cpu_max(cg, Limit::Value(50_000), 100_000)?;
    assert_eq!(
        tree.charge_cpu(Pid(7), 10_000, 30_000)?,
        CpuChargeOutcome::Allowed {
            remaining_us: Limit::Value(20_000)
        }
    );
    assert_eq!(
        tree.charge_cpu(Pid(7), 20_000, 40_000)?,
        CpuChargeOutcome::Throttled {
            granted_us: 20_000,
            throttled_us: 20_000,
            next_period_us: 100_000,
        }
    );
    // Advance into the next window -> full quota restored.
    assert_eq!(
        tree.charge_cpu(Pid(7), 100_000, 10_000)?,
        CpuChargeOutcome::Allowed {
            remaining_us: Limit::Value(40_000)
        }
    );
    let stat = tree.cgroup_stat(cg)?;
    assert_eq!(stat.cpu_usage_usec, 60_000);
    assert_eq!(stat.cpu_nr_periods, 1);
    assert_eq!(stat.cpu_nr_throttled, 1);
    assert_eq!(stat.cpu_throttled_usec, 20_000);

    // I/O limits: 1000 rbps, 1 riops per 1s window.
    tree.set_io_max(
        cg,
        IoLimits {
            rbps_max: Limit::Value(1000),
            wbps_max: Limit::Value(500),
            riops_max: Limit::Value(2),
            wiops_max: Limit::Max,
        },
        1_000_000,
    )?;
    assert_eq!(tree.charge_io_read(Pid(7), 0, 600)?, IoChargeOutcome::Allowed);
    assert_eq!(
        tree.charge_io_read(Pid(7), 100, 700)?,
        IoChargeOutcome::Throttled {
            granted_bytes: 400,
            throttled_bytes: 300,
            iops_exceeded: false,
            next_period_us: 1_000_000,
        }
    );
    // Third read in same window hits riops_max.
    assert_eq!(
        tree.charge_io_read(Pid(7), 200, 10)?,
        IoChargeOutcome::Throttled {
            granted_bytes: 0,
            throttled_bytes: 10,
            iops_exceeded: true,
            next_period_us: 1_000_000,
        }
    );
    // Write throttle in same window.
    assert_eq!(
        tree.charge_io_write(Pid(7), 200, 800)?,
        IoChargeOutcome::Throttled {
            granted_bytes: 500,
            throttled_bytes: 300,
            iops_exceeded: false,
            next_period_us: 1_000_000,
        }
    );

    let stat = tree.cgroup_stat(cg)?;
    assert_eq!(stat.io_rbytes, 1000);
    assert_eq!(stat.io_rios, 2);
    assert_eq!(stat.io_throttled_rbytes, 310);
    assert_eq!(stat.io_wbytes, 500);
    assert_eq!(stat.io_wios, 1);
    assert_eq!(stat.io_throttled_wbytes, 300);
    assert_eq!(stat.io_throttled_ios, 1);
    Ok(())
}

#[test]
fn oom_threshold_and_deterministic_victim_selection() -> Result<(), Errno> {
    let mut tree = CgroupTree::new();
    let root = tree.root();
    let cg = tree.create_cgroup(root, b"mem")?;
    tree.set_memory_limits(cg, Limit::Value(5000), Limit::Value(8000))?;

    tree.attach_proc(cg, Pid(30), 2000)?;
    assert_eq!(tree.check_oom(cg)?, OomDecision::Clear);

    // Cross memory.high but stay under memory.max.
    tree.attach_proc(cg, Pid(20), 3001)?;
    assert_eq!(
        tree.check_oom(cg)?,
        OomDecision::HighPressure {
            cgroup: cg,
            current: 5001,
            high: 5000,
        }
    );

    // Reach memory.max (8000) with a tie at 3000 bytes between Pid(10) and Pid(25): lowest Pid wins.
    tree.detach_proc(Pid(30))?;
    tree.uncharge_memory(Pid(20), 1001)?; // Pid(20) = 2000
    tree.attach_proc(cg, Pid(25), 3000)?;
    tree.attach_proc(cg, Pid(10), 3000)?;
    assert_eq!(tree.cgroup_stat(cg)?.memory_current, 8000);

    assert_eq!(
        tree.check_oom(cg)?,
        OomDecision::OomTriggered {
            cgroup: cg,
            current: 8000,
            max: 8000,
            victim: Some(Pid(10)),
        }
    );
    let stat = tree.cgroup_stat(cg)?;
    assert_eq!(stat.memory_oom_events, 1);
    assert_eq!(stat.memory_oom_kill_events, 1);
    Ok(())
}

#[test]
fn state_hash_is_deterministic_and_order_independent_for_procs() -> Result<(), Errno> {
    let build = |order: [Pid; 3]| -> Result<u64, Errno> {
        let mut tree = CgroupTree::new();
        let cg = tree.create_cgroup(tree.root(), b"det")?;
        tree.set_pids_max(cg, Limit::Value(8))?;
        tree.set_memory_limits(cg, Limit::Value(4096), Limit::Value(16_384))?;
        for pid in order {
            tree.attach_proc(cg, pid, 1024)?;
        }
        let _ = tree.charge_cpu(Pid(1), 0, 500)?;
        let _ = tree.charge_io_read(Pid(2), 0, 256)?;
        Ok(tree.hash_state())
    };

    let h1 = build([Pid(1), Pid(2), Pid(3)])?;
    let h2 = build([Pid(3), Pid(1), Pid(2)])?;
    let h3 = build([Pid(2), Pid(3), Pid(1)])?;
    assert_eq!(h1, h2);
    assert_eq!(h2, h3);

    // Mutating state changes the hash.
    let mut tree = CgroupTree::new();
    let cg = tree.create_cgroup(tree.root(), b"det")?;
    let before = tree.hash_state();
    tree.attach_proc(cg, Pid(1), 1024)?;
    assert_ne!(before, tree.hash_state());
    Ok(())
}

#[test]
fn effective_limits_exit_proc_and_invariants() -> Result<(), Errno> {
    let mut tree = CgroupTree::new();
    let root = tree.root();
    let parent = tree.create_cgroup(root, b"slice")?;
    let child = tree.create_cgroup(parent, b"svc")?;

    tree.set_pids_max(root, Limit::Value(10))?;
    tree.set_pids_max(parent, Limit::Value(4))?;
    tree.set_pids_max(child, Limit::Value(8))?;
    assert_eq!(tree.effective_pids_max(child)?, Limit::Value(4));

    tree.set_memory_limits(root, Limit::Max, Limit::Value(65_536))?;
    tree.set_memory_limits(parent, Limit::Max, Limit::Value(16_384))?;
    tree.set_memory_limits(child, Limit::Max, Limit::Value(32_768))?;
    assert_eq!(tree.effective_memory_max(child)?, Limit::Value(16_384));

    // Parent has 20ms / 100ms (0.20), child has 30ms / 100ms (0.30) -> parent wins.
    tree.set_cpu_max(parent, Limit::Value(20_000), 100_000)?;
    tree.set_cpu_max(child, Limit::Value(30_000), 100_000)?;
    assert_eq!(tree.effective_cpu_max(child)?, (Limit::Value(20_000), 100_000));

    // Attach, charge, migrate, and exit -> invariants hold at every step.
    tree.attach_proc(child, Pid(100), 4096)?;
    tree.charge_memory(Pid(100), 2048)?;
    tree.verify_invariants()?;

    let reclaimed = tree.exit_proc(Pid(100))?;
    assert_eq!(reclaimed, 6144);
    assert_eq!(tree.proc_count(), 0);
    assert_eq!(tree.cgroup_stat(root)?.memory_current, 0);
    assert_eq!(tree.cgroup_stat(root)?.pids_current, 0);
    tree.verify_invariants()?;
    Ok(())
}

#[test]
fn io_window_state_affects_deterministic_hash() -> Result<(), Errno> {
    let mut t1 = CgroupTree::new();
    let cg1 = t1.create_cgroup(t1.root(), b"io")?;
    t1.set_io_max(
        cg1,
        IoLimits {
            rbps_max: Limit::Value(4096),
            wbps_max: Limit::Max,
            riops_max: Limit::Max,
            wiops_max: Limit::Max,
        },
        1_000_000,
    )?;
    t1.attach_proc(cg1, Pid(1), 0)?;
    let _ = t1.charge_io_read(Pid(1), 0, 512)?;

    let mut t2 = CgroupTree::new();
    let cg2 = t2.create_cgroup(t2.root(), b"io")?;
    t2.set_io_max(
        cg2,
        IoLimits {
            rbps_max: Limit::Value(4096),
            wbps_max: Limit::Max,
            riops_max: Limit::Max,
            wiops_max: Limit::Max,
        },
        1_000_000,
    )?;
    t2.attach_proc(cg2, Pid(1), 0)?;
    let _ = t2.charge_io_read(Pid(1), 0, 256)?;
    let _ = t2.charge_io_read(Pid(1), 0, 256)?;

    // Same total bytes (512) and same window_read_bytes (512), different window_read_ios (1 vs 2).
    assert_ne!(t1.hash_state(), t2.hash_state());
    t1.verify_invariants()?;
    t2.verify_invariants()?;
    Ok(())
}
