use ferrux_rlimit::{
    DEFAULT_NOFILE_HARD, DEFAULT_NOFILE_SOFT, ProcessRlimits, RLIM_INFINITY, RLIM_NLIMITS,
    Resource, Rlimit, RlimitTable,
};
use ferrux_types::{DeterministicHasher, Errno, Pid};

#[test]
fn resource_enum_roundtrip_and_invalid_rejection() {
    assert_eq!(Resource::ALL.len(), RLIM_NLIMITS);
    for (idx, res) in Resource::ALL.iter().enumerate() {
        assert_eq!(res.index(), idx);
        assert_eq!(Resource::from_raw(res.to_raw()), Ok(*res));
    }
    assert_eq!(Resource::from_raw(16), Err(Errno::Einval));
    assert_eq!(Resource::from_raw(u32::MAX), Err(Errno::Einval));
}

#[test]
fn soft_hard_invariant_and_privilege_rules() {
    let mut table: RlimitTable<8> = RlimitTable::new();
    let p1 = Pid(1);
    assert_eq!(table.insert_process(p1, ProcessRlimits::new()), Ok(()));

    // Initial NOFILE defaults
    assert_eq!(
        table.getrlimit(p1, Resource::Nofile),
        Ok(Rlimit {
            cur: DEFAULT_NOFILE_SOFT,
            max: DEFAULT_NOFILE_HARD,
        })
    );

    // Violating cur <= max -> EINVAL
    assert_eq!(
        table.setrlimit(
            p1,
            Resource::Nofile,
            Rlimit {
                cur: 5000,
                max: 4096,
            },
            true
        ),
        Err(Errno::Einval)
    );
    assert_eq!(Rlimit::new(20, 10), Err(Errno::Einval));

    // Unprivileged raise of hard limit -> EPERM
    assert_eq!(
        table.setrlimit(
            p1,
            Resource::Nofile,
            Rlimit {
                cur: 1024,
                max: 8192,
            },
            false
        ),
        Err(Errno::Eperm)
    );

    // Unprivileged raise of soft limit within hard limit succeeds
    assert_eq!(
        table.setrlimit(
            p1,
            Resource::Nofile,
            Rlimit {
                cur: 2048,
                max: 4096,
            },
            false
        ),
        Ok(())
    );

    // Unprivileged lowering of hard limit succeeds, and cannot raise back
    assert_eq!(
        table.setrlimit(
            p1,
            Resource::Nofile,
            Rlimit {
                cur: 1024,
                max: 2048,
            },
            false
        ),
        Ok(())
    );
    assert_eq!(
        table.setrlimit(
            p1,
            Resource::Nofile,
            Rlimit {
                cur: 1024,
                max: 4096,
            },
            false
        ),
        Err(Errno::Eperm)
    );

    // Privileged (CAP_SYS_RESOURCE) raise succeeds including RLIM_INFINITY
    assert_eq!(
        table.setrlimit(
            p1,
            Resource::Nofile,
            Rlimit {
                cur: 4096,
                max: RLIM_INFINITY,
            },
            true
        ),
        Ok(())
    );
    assert_eq!(
        table.getrlimit(p1, Resource::Nofile),
        Ok(Rlimit {
            cur: 4096,
            max: RLIM_INFINITY,
        })
    );
}

#[test]
fn prlimit64_atomic_get_set_and_rollback_on_error() {
    let mut table: RlimitTable<8> = RlimitTable::new();
    let pid = Pid(42);
    assert_eq!(table.insert_process(pid, ProcessRlimits::new()), Ok(()));

    let initial = Rlimit {
        cur: 512,
        max: 1024,
    };
    assert_eq!(
        table.setrlimit(pid, Resource::Nproc, initial, true),
        Ok(())
    );

    // Read-only prlimit64 (new_limit = None)
    assert_eq!(
        table.prlimit64(pid, Resource::Nproc, None, false),
        Ok(initial)
    );

    // Failing atomic update leaves existing limit untouched
    assert_eq!(
        table.prlimit64(
            pid,
            Resource::Nproc,
            Some(Rlimit {
                cur: 512,
                max: 2048,
            }),
            false
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(table.getrlimit(pid, Resource::Nproc), Ok(initial));

    // Succeeding atomic get+set returns old value and applies new value
    let updated = Rlimit {
        cur: 256,
        max: 512,
    };
    assert_eq!(
        table.prlimit64(pid, Resource::Nproc, Some(updated), false),
        Ok(initial)
    );
    assert_eq!(table.getrlimit(pid, Resource::Nproc), Ok(updated));

    // Unknown PID -> ESRCH
    assert_eq!(
        table.prlimit64(Pid(999), Resource::Nproc, None, false),
        Err(Errno::Esrch)
    );
}

#[test]
fn fork_inheritance_and_isolation() {
    let mut table: RlimitTable<8> = RlimitTable::new();
    let parent = Pid(10);
    let child = Pid(11);

    assert_eq!(table.insert_process(parent, ProcessRlimits::new()), Ok(()));
    let custom = Rlimit {
        cur: 128,
        max: 256,
    };
    assert_eq!(
        table.setrlimit(parent, Resource::Nofile, custom, true),
        Ok(())
    );

    // Child inherits exact snapshot of parent's limits
    assert_eq!(table.fork_inherit(parent, child), Ok(()));
    assert_eq!(table.getrlimit(child, Resource::Nofile), Ok(custom));

    // Mutating child does not affect parent
    let child_new = Rlimit {
        cur: 64,
        max: 128,
    };
    assert_eq!(
        table.setrlimit(child, Resource::Nofile, child_new, false),
        Ok(())
    );
    assert_eq!(table.getrlimit(parent, Resource::Nofile), Ok(custom));
    assert_eq!(table.getrlimit(child, Resource::Nofile), Ok(child_new));

    // Fork from missing parent -> ESRCH; duplicate child -> EEXIST
    assert_eq!(table.fork_inherit(Pid(77), Pid(78)), Err(Errno::Esrch));
    assert_eq!(table.fork_inherit(parent, child), Err(Errno::Eexist));

    // Remove child on exit
    assert_eq!(table.remove_process(child), Ok(()));
    assert_eq!(table.getrlimit(child, Resource::Nofile), Err(Errno::Esrch));
    assert_eq!(table.len(), 1);
}

#[test]
fn hash_state_is_deterministic_across_insertion_orders() {
    let mut t1: RlimitTable<8> = RlimitTable::new();
    assert_eq!(t1.insert_process(Pid(20), ProcessRlimits::new()), Ok(()));
    assert_eq!(t1.insert_process(Pid(5), ProcessRlimits::new()), Ok(()));
    assert_eq!(
        t1.setrlimit(
            Pid(5),
            Resource::Cpu,
            Rlimit { cur: 10, max: 60 },
            true
        ),
        Ok(())
    );

    let mut t2: RlimitTable<8> = RlimitTable::new();
    assert_eq!(t2.insert_process(Pid(5), ProcessRlimits::new()), Ok(()));
    assert_eq!(t2.insert_process(Pid(20), ProcessRlimits::new()), Ok(()));
    assert_eq!(
        t2.setrlimit(
            Pid(5),
            Resource::Cpu,
            Rlimit { cur: 10, max: 60 },
            true
        ),
        Ok(())
    );

    let mut h1 = DeterministicHasher::new();
    t1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    t2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    // Changing a limit changes the hash
    assert_eq!(
        t2.setrlimit(
            Pid(5),
            Resource::Cpu,
            Rlimit { cur: 20, max: 60 },
            true
        ),
        Ok(())
    );
    let mut h3 = DeterministicHasher::new();
    t2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
