use ferrux_security::cred::{
    CAP_NET_BIND_SERVICE, CAP_NET_RAW, CAP_SETGID, CAP_SETPCAP, CAP_SETUID, CapSet, Cred, FileCaps,
};
use ferrux_types::{Errno, Gid, Uid};

#[test]
fn setresuid_and_setresgid_privilege_rules() {
    let mut cred: Cred = Cred::root();
    cred.setgroups(&[Gid(10), Gid(20)]).unwrap();
    assert!(cred.in_group(Gid(10)));
    assert!(cred.in_group(Gid(20)));
    assert!(!cred.in_group(Gid(30)));

    // Dropping root clears effective/permitted/ambient.
    cred.setresgid(Some(Gid(1000)), Some(Gid(1000)), Some(Gid(1000)))
        .unwrap();
    cred.setresuid(Some(Uid(1000)), Some(Uid(1000)), Some(Uid(1000)))
        .unwrap();
    assert_eq!(cred.caps.effective, CapSet::EMPTY);
    assert_eq!(cred.caps.permitted, CapSet::EMPTY);
    assert_eq!(cred.caps.ambient, CapSet::EMPTY);

    // Unprivileged process cannot change UID/GID to arbitrary values or call setgroups.
    assert_eq!(cred.setresuid(None, Some(Uid(0)), None), Err(Errno::Eperm));
    assert_eq!(cred.setresgid(None, Some(Gid(0)), None), Err(Errno::Eperm));
    assert_eq!(cred.setgroups(&[Gid(0)]), Err(Errno::Eperm));

    // Allowed to swap within {uid, euid, suid}.
    assert_eq!(cred.setresuid(Some(Uid(1000)), None, None), Ok(()));
}

#[test]
fn capset_subset_and_ambient_pruning() {
    let mut cred: Cred = Cred::root();
    let bind = CapSet::from_bit(CAP_NET_BIND_SERVICE).unwrap();
    let raw = CapSet::from_bit(CAP_NET_RAW).unwrap();
    let setpcap = CapSet::from_bit(CAP_SETPCAP).unwrap();

    // Narrow permitted to {CAP_NET_BIND_SERVICE, CAP_SETPCAP}, raise inheritable.
    let target = bind.union(setpcap);
    cred.capset(target, target, bind).unwrap();
    assert_eq!(cred.caps.permitted, target);
    assert_eq!(cred.caps.inheritable, bind);

    // Cannot raise permitted back up to include CAP_NET_RAW.
    assert_eq!(
        cred.capset(target, target.union(raw), bind),
        Err(Errno::Eperm)
    );
    // Effective must be subset of permitted.
    assert_eq!(cred.capset(raw, target, bind), Err(Errno::Eperm));

    // Ambient raise succeeds for bit in both permitted and inheritable, fails otherwise.
    assert_eq!(cred.raise_ambient_cap(CAP_NET_BIND_SERVICE), Ok(()));
    assert_eq!(cred.raise_ambient_cap(CAP_NET_RAW), Err(Errno::Eperm));
    assert!(cred.caps.ambient.has_bit(CAP_NET_BIND_SERVICE));

    // Clearing inheritable automatically prunes ambient.
    cred.capset(target, target, CapSet::EMPTY).unwrap();
    assert_eq!(cred.caps.ambient, CapSet::EMPTY);
}

#[test]
fn drop_bounding_cap_requires_setpcap() {
    let mut cred: Cred = Cred::root();
    assert!(cred.caps.bounding.has_bit(CAP_NET_RAW));
    cred.drop_bounding_cap(CAP_NET_RAW).unwrap();
    assert!(!cred.caps.bounding.has_bit(CAP_NET_RAW));

    assert_eq!(cred.drop_bounding_cap(64), Err(Errno::Einval));

    // Remove CAP_SETPCAP from effective -> further bounding drops fail with EPERM.
    let no_setpcap = cred.caps.effective.without_bit(CAP_SETPCAP);
    cred.capset(no_setpcap, cred.caps.permitted, cred.caps.inheritable)
        .unwrap();
    assert_eq!(cred.drop_bounding_cap(CAP_SETUID), Err(Errno::Eperm));
    assert_eq!(cred.drop_bounding_cap(CAP_SETGID), Err(Errno::Eperm));
}

#[test]
fn execve_transition_preserves_ambient_and_respects_bounding() {
    let bind = CapSet::from_bit(CAP_NET_BIND_SERVICE).unwrap();
    let raw = CapSet::from_bit(CAP_NET_RAW).unwrap();

    // Unprivileged execve of plain binary preserves ambient in permitted and effective.
    let mut cred: Cred = Cred::unprivileged(Uid(1000), Gid(1000));
    cred.caps.permitted = bind;
    cred.caps.inheritable = bind;
    cred.raise_ambient_cap(CAP_NET_BIND_SERVICE).unwrap();

    cred.execve_transition(FileCaps::NONE, None, None);
    assert_eq!(cred.caps.ambient, bind);
    assert_eq!(cred.caps.permitted, bind);
    assert_eq!(cred.caps.effective, bind);

    // Privileged file caps clear ambient and intersect file permitted with bounding.
    cred.caps.bounding = cred.caps.bounding.without_bit(CAP_NET_RAW);
    let fcaps = FileCaps {
        permitted: raw.union(bind),
        inheritable: CapSet::EMPTY,
        effective: true,
    };
    cred.execve_transition(fcaps, None, None);
    assert_eq!(cred.caps.ambient, CapSet::EMPTY);
    assert!(cred.caps.permitted.has_bit(CAP_NET_BIND_SERVICE));
    assert!(!cred.caps.permitted.has_bit(CAP_NET_RAW));
    assert_eq!(cred.caps.effective, cred.caps.permitted);
}

#[test]
fn deterministic_hash_state_reflects_mutations() {
    let mut a: Cred = Cred::unprivileged(Uid(500), Gid(500));
    let mut b: Cred = Cred::unprivileged(Uid(500), Gid(500));
    assert_eq!(a.hash_state(), b.hash_state());

    a.caps.inheritable = CapSet::from_bit(CAP_NET_BIND_SERVICE).unwrap();
    assert_ne!(a.hash_state(), b.hash_state());

    b.caps.inheritable = CapSet::from_bit(CAP_NET_BIND_SERVICE).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
}

#[test]
fn no_new_privs_blocks_setuid_and_clamps_file_caps_on_exec() {
    let bind = CapSet::from_bit(CAP_NET_BIND_SERVICE).unwrap();
    let raw = CapSet::from_bit(CAP_NET_RAW).unwrap();

    let mut cred: Cred = Cred::unprivileged(Uid(1000), Gid(1000));
    cred.caps.permitted = bind;
    cred.caps.inheritable = bind;
    cred.raise_ambient_cap(CAP_NET_BIND_SERVICE).unwrap();
    assert!(!cred.no_new_privs());
    assert!(cred.verify_invariants());

    let before_hash = cred.hash_state();
    cred.set_no_new_privs();
    assert!(cred.no_new_privs());
    assert_ne!(cred.hash_state(), before_hash);

    // Attempted setuid(0), setgid(0), and extra file cap CAP_NET_RAW must all be denied/clamped.
    let fcaps = FileCaps {
        permitted: bind.union(raw),
        inheritable: CapSet::EMPTY,
        effective: true,
    };
    cred.execve_transition(fcaps, Some(Uid(0)), Some(Gid(0)));
    assert_eq!(cred.euid, Uid(1000));
    assert_eq!(cred.egid, Gid(1000));
    assert_eq!(cred.caps.ambient, CapSet::EMPTY);
    assert!(cred.caps.permitted.has_bit(CAP_NET_BIND_SERVICE));
    assert!(!cred.caps.permitted.has_bit(CAP_NET_RAW));
    assert_eq!(cred.caps.effective, bind);
    assert!(cred.verify_invariants());
}

#[test]
fn root_bounding_set_and_setuid_clear_ambient_on_exec() {
    let bind = CapSet::from_bit(CAP_NET_BIND_SERVICE).unwrap();
    let raw = CapSet::from_bit(CAP_NET_RAW).unwrap();

    // Unprivileged exec with setuid change clears ambient caps even without no_new_privs.
    let mut cred: Cred = Cred::unprivileged(Uid(1000), Gid(1000));
    cred.caps.permitted = bind;
    cred.caps.inheritable = bind;
    cred.raise_ambient_cap(CAP_NET_BIND_SERVICE).unwrap();
    cred.execve_transition(FileCaps::NONE, Some(Uid(1001)), None);
    assert_eq!(cred.euid, Uid(1001));
    assert_eq!(cred.caps.ambient, CapSet::EMPTY);
    assert_eq!(cred.caps.permitted, CapSet::EMPTY);
    assert_eq!(cred.caps.effective, CapSet::EMPTY);
    assert!(cred.verify_invariants());

    // Root exec respects dropped bounding bits.
    let mut root: Cred = Cred::root();
    root.drop_bounding_cap(CAP_NET_RAW).unwrap();
    root.execve_transition(FileCaps::NONE, None, None);
    assert!(!root.caps.permitted.has_bit(CAP_NET_RAW));
    assert!(!root.caps.effective.has_bit(CAP_NET_RAW));
    assert!(root.caps.permitted.has_bit(CAP_NET_BIND_SERVICE));
    assert!(root.verify_invariants());
    let _ = raw;
}

#[test]
fn verify_invariants_detects_invalid_cap_subsets() {
    let bind = CapSet::from_bit(CAP_NET_BIND_SERVICE).unwrap();
    let mut cred: Cred = Cred::unprivileged(Uid(1000), Gid(1000));
    assert!(cred.verify_invariants());

    cred.caps.effective = bind;
    assert!(!cred.verify_invariants());

    cred.caps.effective = CapSet::EMPTY;
    cred.caps.ambient = bind;
    assert!(!cred.verify_invariants());
}

#[test]
fn execve_unconditionally_syncs_suid_and_sgid_to_effective_ids() {
    // Regression: stale saved UID/GID must never survive execve when setuid/setgid is None
    // or when PR_SET_NO_NEW_PRIVS is latched.
    let mut cred: Cred = Cred::root();
    cred.setresgid(Some(Gid(1000)), Some(Gid(1000)), Some(Gid(0)))
        .unwrap();
    cred.setresuid(Some(Uid(1000)), Some(Uid(1000)), Some(Uid(0)))
        .unwrap();
    assert_eq!(cred.suid, Uid(0));
    assert_eq!(cred.sgid, Gid(0));

    // Plain execve (no setuid/setgid binary) must clear suid/sgid to euid/egid.
    cred.execve_transition(FileCaps::NONE, None, None);
    assert_eq!(cred.euid, Uid(1000));
    assert_eq!(cred.suid, Uid(1000));
    assert_eq!(cred.fsuid, Uid(1000));
    assert_eq!(cred.egid, Gid(1000));
    assert_eq!(cred.sgid, Gid(1000));
    assert_eq!(cred.fsgid, Gid(1000));
    assert!(cred.verify_invariants());

    // Even with no_new_privs latched and setuid(0) suppressed, suid/sgid still sync to euid/egid.
    let mut nnp_cred: Cred = Cred::root();
    nnp_cred
        .setresgid(Some(Gid(2000)), Some(Gid(2000)), Some(Gid(0)))
        .unwrap();
    nnp_cred
        .setresuid(Some(Uid(2000)), Some(Uid(2000)), Some(Uid(0)))
        .unwrap();
    nnp_cred.set_no_new_privs();
    nnp_cred.execve_transition(FileCaps::NONE, Some(Uid(0)), Some(Gid(0)));
    assert_eq!(nnp_cred.euid, Uid(2000));
    assert_eq!(nnp_cred.suid, Uid(2000));
    assert_eq!(nnp_cred.egid, Gid(2000));
    assert_eq!(nnp_cred.sgid, Gid(2000));
}

#[test]
fn capability_bit_bounds_enforced_at_cap_last_cap() {
    use ferrux_security::cred::{CAP_LAST_CAP, CAP_VALID_MASK};

    assert_eq!(CAP_LAST_CAP, 40);
    assert_eq!(CapSet::FULL.0, CAP_VALID_MASK);
    assert!(CapSet::from_bit(CAP_LAST_CAP).is_ok());
    assert_eq!(CapSet::from_bit(CAP_LAST_CAP + 1), Err(Errno::Einval));
    assert_eq!(CapSet::EMPTY.with_bit(41), Err(Errno::Einval));
    assert!(!CapSet(u64::MAX).has_bit(41));

    let mut cred: Cred = Cred::root();
    assert_eq!(cred.drop_bounding_cap(41), Err(Errno::Einval));
    assert_eq!(cred.raise_ambient_cap(41), Err(Errno::Einval));
    assert_eq!(cred.lower_ambient_cap(41), Err(Errno::Einval));
    assert_eq!(
        cred.capset(CapSet(1u64 << 41), CapSet::FULL, CapSet::EMPTY),
        Err(Errno::Einval)
    );

    // Invalid bit in Cred::caps fails verify_invariants.
    cred.caps.bounding = CapSet(1u64 << 41);
    assert!(!cred.verify_invariants());
}
