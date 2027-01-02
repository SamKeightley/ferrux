use ferrux_cpuset::{CpuSet, MAX_CPUS, NodeId, Topology};
use ferrux_types::{Errno, Pid};

fn mask_from_slice(cpus: &[usize]) -> Result<CpuSet, Errno> {
    let mut set = CpuSet::new();
    for &c in cpus {
        set.set(c)?;
    }
    Ok(set)
}

#[test]
fn cpuset_bitmask_operations_and_bounds() -> Result<(), Errno> {
    let mut a = CpuSet::new();
    assert!(a.is_empty());
    assert_eq!(a.count(), 0);
    assert_eq!(a.first_set(), None);

    a.set(0)?;
    a.set(63)?;
    a.set(64)?;
    a.set(255)?;
    assert_eq!(a.count(), 4);
    assert_eq!(a.first_set(), Some(0));
    assert!(a.test(0) && a.test(63) && a.test(64) && a.test(255));
    assert!(!a.test(1) && !a.test(MAX_CPUS));

    assert_eq!(a.set(MAX_CPUS), Err(Errno::Einval));
    assert_eq!(a.clear(MAX_CPUS), Err(Errno::Einval));

    let b = mask_from_slice(&[63, 64, 128])?;
    let inter = a.and(b);
    let union = a.or(b);
    assert_eq!(inter.count(), 2);
    assert_eq!(inter.first_set(), Some(63));
    assert_eq!(union.count(), 5);
    assert!(inter.is_subset(a));
    assert!(inter.is_subset(b));
    assert!(a.is_subset(union));
    assert!(!a.is_subset(b));

    a.clear(0)?;
    assert_eq!(a.first_set(), Some(63));
    assert_eq!(a.count(), 3);
    Ok(())
}

#[test]
fn affinity_intersection_and_empty_rejection() -> Result<(), Errno> {
    let possible = mask_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7])?;
    let present = mask_from_slice(&[0, 1, 2, 3, 4, 5])?;
    let online = mask_from_slice(&[0, 1, 2, 3])?;

    // Invalid mask hierarchy rejected.
    assert_eq!(
        Topology::<8>::try_new(possible, present, CpuSet::EMPTY).err(),
        Some(Errno::Einval)
    );
    assert_eq!(
        Topology::<8>::try_new(possible, online, present).err(),
        Some(Errno::Einval)
    );

    let mut topo: Topology<8> = Topology::try_new(possible, present, online)?;
    let init_cpu = topo.register_task(Pid(10), CpuSet::ALL)?;
    assert_eq!(init_cpu, 0);
    assert_eq!(topo.sched_getaffinity(Pid(10))?, online);

    // Requested mask intersects with online CPUs.
    let req = mask_from_slice(&[2, 3, 4, 5])?;
    let eff = topo.sched_setaffinity(Pid(10), req)?;
    assert_eq!(eff, mask_from_slice(&[2, 3])?);
    assert_eq!(topo.getcpu(Pid(10))?, (2, NodeId(0)));

    // Disjoint from online CPUs -> EINVAL, leaving previous affinity untouched.
    let offline_only = mask_from_slice(&[4, 5, 6])?;
    assert_eq!(
        topo.sched_setaffinity(Pid(10), offline_only),
        Err(Errno::Einval)
    );
    assert_eq!(
        topo.sched_setaffinity(Pid(10), CpuSet::EMPTY),
        Err(Errno::Einval)
    );
    assert_eq!(topo.sched_getaffinity(Pid(10))?, mask_from_slice(&[2, 3])?);

    // Unknown PID -> ESRCH.
    assert_eq!(topo.sched_getaffinity(Pid(99)), Err(Errno::Esrch));
    assert_eq!(topo.getcpu(Pid(99)), Err(Errno::Esrch));
    assert!(topo.verify_invariants());
    Ok(())
}

#[test]
fn numa_node_lookups_and_getcpu() -> Result<(), Errno> {
    let cpus = mask_from_slice(&[0, 1, 2, 3, 4, 5])?;
    let mut topo: Topology<8> = Topology::try_new(cpus, cpus, cpus)?;
    for c in 0..3 {
        topo.set_cpu_node(c, NodeId(0))?;
    }
    for c in 3..6 {
        topo.set_cpu_node(c, NodeId(1))?;
    }
    assert_eq!(topo.set_cpu_node(10, NodeId(0)), Err(Errno::Einval));
    assert_eq!(topo.set_cpu_node(0, NodeId(99)), Err(Errno::Einval));

    assert_eq!(topo.node_of_cpu(2), Some(NodeId(0)));
    assert_eq!(topo.node_of_cpu(4), Some(NodeId(1)));
    assert_eq!(topo.cpus_in_node(NodeId(0)), mask_from_slice(&[0, 1, 2])?);
    assert_eq!(topo.cpus_in_node(NodeId(1)), mask_from_slice(&[3, 4, 5])?);

    topo.register_task(Pid(7), mask_from_slice(&[4, 5])?)?;
    assert_eq!(topo.getcpu(Pid(7))?, (4, NodeId(1)));
    assert!(topo.verify_invariants());
    Ok(())
}

#[test]
fn hotplug_offline_migrates_tasks_and_blocks_last_cpu() -> Result<(), Errno> {
    let cpus = mask_from_slice(&[0, 1, 2])?;
    let mut topo: Topology<8> = Topology::try_new(cpus, cpus, cpus)?;
    topo.set_cpu_node(0, NodeId(0))?;
    topo.set_cpu_node(1, NodeId(0))?;
    topo.set_cpu_node(2, NodeId(1))?;

    // Task A is pinned strictly to CPU 2; Task B allows CPUs 1 and 2.
    topo.register_task(Pid(1), mask_from_slice(&[2])?)?;
    topo.register_task(Pid(2), mask_from_slice(&[1, 2])?)?;

    // Offline CPU 2: Task A falls back to remaining online mask {0,1} on CPU 0;
    // Task B narrows to {1} on CPU 1.
    topo.offline_cpu(2)?;
    assert_eq!(topo.online(), mask_from_slice(&[0, 1])?);
    assert_eq!(topo.sched_getaffinity(Pid(1))?, mask_from_slice(&[0, 1])?);
    assert_eq!(topo.getcpu(Pid(1))?, (0, NodeId(0)));
    assert_eq!(topo.sched_getaffinity(Pid(2))?, mask_from_slice(&[1])?);
    assert_eq!(topo.getcpu(Pid(2))?, (1, NodeId(0)));
    assert_eq!(topo.cpus_in_node(NodeId(1)), CpuSet::EMPTY);
    assert!(topo.verify_invariants());

    // Offline CPU 1 leaves only CPU 0; offlining CPU 0 must fail with EBUSY.
    topo.offline_cpu(1)?;
    assert_eq!(topo.offline_cpu(1), Err(Errno::Einval));
    assert_eq!(topo.offline_cpu(0), Err(Errno::Ebusy));
    assert_eq!(topo.online(), mask_from_slice(&[0])?);

    // Bringing CPU 2 back online restores node 1 visibility.
    topo.online_cpu(2)?;
    assert_eq!(topo.cpus_in_node(NodeId(1)), mask_from_slice(&[2])?);
    assert!(topo.verify_invariants());
    Ok(())
}

#[test]
fn hash_state_is_deterministic() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let cpus = mask_from_slice(&[0, 1, 2, 3])?;
        let mut topo: Topology<8> = Topology::try_new(cpus, cpus, cpus)?;
        topo.set_cpu_node(0, NodeId(0))?;
        topo.set_cpu_node(1, NodeId(0))?;
        topo.set_cpu_node(2, NodeId(1))?;
        topo.set_cpu_node(3, NodeId(1))?;
        topo.register_task(Pid(10), mask_from_slice(&[0, 2])?)?;
        topo.offline_cpu(2)?;
        assert!(topo.verify_invariants());
        Ok(topo.hash_state())
    }

    let h1 = run()?;
    let h2 = run()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
