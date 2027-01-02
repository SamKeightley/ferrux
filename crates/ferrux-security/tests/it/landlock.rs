use ferrux_security::landlock::{
    ACCESS_FS_ALL, AccessFs, EXECUTE, LandlockError, LandlockTable, MAKE_BLOCK, MAKE_CHAR,
    MAKE_DIR, MAKE_FIFO, MAKE_REG, MAKE_SOCK, MAKE_SYM, READ_DIR, READ_FILE, REFER, REMOVE_DIR,
    REMOVE_FILE, RulesetId, TRUNCATE, WRITE_FILE,
};

#[test]
fn ancestor_chain_matching_and_unhandled_passthrough() {
    let mut ll: LandlockTable<4, 8, 4> = LandlockTable::new();
    let Ok(handled) = AccessFs::from_raw(READ_FILE | WRITE_FILE | READ_DIR) else {
        return;
    };
    let Ok(ro) = AccessFs::from_raw(READ_FILE | READ_DIR) else {
        return;
    };
    let Ok(wr) = AccessFs::from_raw(WRITE_FILE) else {
        return;
    };
    let Ok(exec_trunc) = AccessFs::from_raw(EXECUTE | TRUNCATE) else {
        return;
    };

    // Unrestricted task allows everything.
    assert_eq!(ll.check_access(&[1, 10, 100], ro), Ok(()));

    let Ok(rs) = ll.create_ruleset(handled) else {
        return;
    };
    // Ancestor 10 grants READ_FILE|READ_DIR; child 20 adds WRITE_FILE.
    assert_eq!(ll.add_rule(rs, 10, ro), Ok(()));
    assert_eq!(ll.add_rule(rs, 20, wr), Ok(()));
    assert_eq!(ll.restrict_self(rs), Ok(()));

    // Under inode 10 (e.g. /etc/passwd => [1, 10, 100]): read allowed, write denied.
    assert_eq!(ll.check_access(&[1, 10, 100], ro), Ok(()));
    assert_eq!(
        ll.check_access(&[1, 10, 100], wr),
        Err(LandlockError::Eacces)
    );

    // Under inode 10 -> 20 -> 200: union of ancestor rules allows read + write.
    assert_eq!(ll.check_access(&[1, 10, 20, 200], ro.union(wr)), Ok(()));

    // Outside any rule: handled rights denied.
    assert_eq!(
        ll.check_access(&[1, 99, 999], ro),
        Err(LandlockError::Eacces)
    );

    // Unhandled rights (EXECUTE | TRUNCATE) pass through unrestricted.
    assert_eq!(ll.check_access(&[1, 99, 999], exec_trunc), Ok(()));
}

#[test]
fn stacked_rulesets_intersect_active_domains() {
    let mut ll: LandlockTable<4, 8, 4> = LandlockTable::new();
    let Ok(all_rw) = AccessFs::from_raw(READ_FILE | WRITE_FILE | REMOVE_FILE | REFER) else {
        return;
    };
    let Ok(rw) = AccessFs::from_raw(READ_FILE | WRITE_FILE) else {
        return;
    };
    let Ok(r_only) = AccessFs::from_raw(READ_FILE) else {
        return;
    };
    let Ok(refer) = AccessFs::from_raw(REFER) else {
        return;
    };

    // Outer domain handles READ_FILE | WRITE_FILE | REMOVE_FILE | REFER; grants RW on inode 10.
    let Ok(outer) = ll.create_ruleset(all_rw) else {
        return;
    };
    assert_eq!(ll.add_rule(outer, 10, rw), Ok(()));
    assert_eq!(ll.restrict_self(outer), Ok(()));
    assert_eq!(ll.check_access(&[1, 10, 50], rw), Ok(()));

    // Inner domain handles READ_FILE | WRITE_FILE; grants only READ_FILE on inode 10.
    let Ok(inner) = ll.create_ruleset(rw) else {
        return;
    };
    assert_eq!(ll.add_rule(inner, 10, r_only), Ok(()));
    assert_eq!(ll.restrict_self(inner), Ok(()));
    assert_eq!(ll.domain_depth(), 2);

    // Intersection: READ_FILE allowed, WRITE_FILE denied by inner, REFER denied by outer.
    assert_eq!(ll.check_access(&[1, 10, 50], r_only), Ok(()));
    assert_eq!(
        ll.check_access(&[1, 10, 50], rw),
        Err(LandlockError::Eacces)
    );
    assert_eq!(
        ll.check_access(&[1, 10, 50], refer),
        Err(LandlockError::Eacces)
    );
}

#[test]
fn capacity_validation_and_all_access_bits() {
    let expected_all = EXECUTE
        | WRITE_FILE
        | READ_FILE
        | READ_DIR
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM
        | REFER
        | TRUNCATE;
    assert_eq!(ACCESS_FS_ALL, expected_all);
    assert_eq!(AccessFs::from_raw(1 << 15), Err(LandlockError::Einval));

    let mut ll: LandlockTable<2, 2, 1> = LandlockTable::new();
    let Ok(read_only) = AccessFs::from_raw(READ_FILE) else {
        return;
    };
    let Ok(write_only) = AccessFs::from_raw(WRITE_FILE) else {
        return;
    };

    // Empty handled mask rejected.
    assert_eq!(
        ll.create_ruleset(AccessFs::empty()),
        Err(LandlockError::Einval)
    );
    assert_eq!(
        ll.add_rule(RulesetId(99), 1, read_only),
        Err(LandlockError::Ebadf)
    );

    let Ok(rs1) = ll.create_ruleset(read_only) else {
        return;
    };
    // Rule outside handled mask rejected.
    assert_eq!(ll.add_rule(rs1, 1, write_only), Err(LandlockError::Einval));
    assert_eq!(ll.add_rule(rs1, 1, read_only), Ok(()));
    assert_eq!(ll.add_rule(rs1, 2, read_only), Ok(()));
    // Rule capacity enforced.
    assert_eq!(ll.add_rule(rs1, 3, read_only), Err(LandlockError::Enospc));

    // Ruleset capacity enforced.
    let Ok(rs2) = ll.create_ruleset(read_only) else {
        return;
    };
    assert_eq!(ll.create_ruleset(read_only), Err(LandlockError::Enospc));

    // Restrict self once succeeds; adding rules after restrict fails; second restrict hits E2BIG.
    assert_eq!(ll.restrict_self(rs1), Ok(()));
    assert_eq!(ll.add_rule(rs1, 1, read_only), Err(LandlockError::Einval));
    assert_eq!(ll.restrict_self(rs2), Err(LandlockError::E2big));
}

#[test]
fn deterministic_hash_state_matches_identical_runs() {
    fn trace() -> u64 {
        let mut ll: LandlockTable<4, 8, 4> = LandlockTable::new();
        let Ok(handled) = AccessFs::from_raw(READ_FILE | WRITE_FILE | MAKE_DIR) else {
            return 0;
        };
        let Ok(rs) = ll.create_ruleset(handled) else {
            return 0;
        };
        let Ok(r) = AccessFs::from_raw(READ_FILE) else {
            return 0;
        };
        let _ = ll.add_rule(rs, 42, r);
        let _ = ll.restrict_self(rs);
        ll.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}

#[test]
fn restrict_self_checked_requires_no_new_privs_and_invariants_hold() {
    let mut ll: LandlockTable<4, 8, 4> = LandlockTable::new();
    let handled = AccessFs::from_raw(READ_FILE | WRITE_FILE).unwrap();
    let read_only = AccessFs::from_raw(READ_FILE).unwrap();
    let rs = ll.create_ruleset(handled).unwrap();
    ll.add_rule(rs, 10, read_only).unwrap();
    assert!(!ll.no_new_privs());
    assert!(ll.verify_invariants());

    assert_eq!(ll.restrict_self_checked(rs), Err(LandlockError::Eperm));
    assert_eq!(LandlockError::Eperm.to_kernel_ret(), -1);
    assert_eq!(ll.domain_depth(), 0);
    assert!(ll.verify_invariants());

    let before_hash = ll.hash_state();
    ll.set_no_new_privs();
    assert!(ll.no_new_privs());
    assert_ne!(ll.hash_state(), before_hash);

    assert_eq!(ll.restrict_self_checked(rs), Ok(()));
    assert_eq!(ll.domain_depth(), 1);
    assert!(ll.verify_invariants());
    assert_eq!(ll.check_access(&[1, 10, 20], read_only), Ok(()));
    assert_eq!(
        ll.check_access(&[1, 10, 20], handled),
        Err(LandlockError::Eacces)
    );
}

#[test]
fn implicit_refer_denial_and_cross_scope_checks() {
    // Domain that does NOT handle REFER still implicitly denies REFER / cross-dir moves.
    let mut ll: LandlockTable<4, 8, 4> = LandlockTable::new();
    let handled_no_refer =
        AccessFs::from_raw(READ_FILE | WRITE_FILE | REMOVE_FILE | MAKE_REG).unwrap();
    let rs = ll.create_ruleset(handled_no_refer).unwrap();
    ll.add_rule(rs, 10, handled_no_refer).unwrap();
    ll.add_rule(rs, 20, handled_no_refer).unwrap();
    ll.restrict_self(rs).unwrap();

    let refer = AccessFs::from_raw(REFER).unwrap();
    let rem = AccessFs::from_raw(REMOVE_FILE).unwrap();
    let mk = AccessFs::from_raw(MAKE_REG).unwrap();

    // Direct check_access for REFER is implicitly denied even when REFER wasn't handled.
    assert_eq!(ll.check_access(&[1, 10], refer), Err(LandlockError::Eacces));
    // Same-directory rename does NOT need REFER.
    assert_eq!(ll.check_refer(&[1, 10], &[1, 10], rem, mk), Ok(()));
    // Cross-directory rename MUST be denied with EXDEV when REFER is not handled.
    assert_eq!(
        ll.check_refer(&[1, 10], &[1, 20], rem, mk),
        Err(LandlockError::Exdev)
    );
    assert_eq!(LandlockError::Exdev.to_kernel_ret(), -18);

    // Explicit REFER ruleset allows cross-dir rename only when both src & dst grant REFER
    // and dst does not widen granted access rights beyond src.
    let mut ll2: LandlockTable<4, 8, 4> = LandlockTable::new();
    let handled_with_refer =
        AccessFs::from_raw(READ_FILE | WRITE_FILE | REMOVE_FILE | MAKE_REG | REFER).unwrap();
    let src_rights = AccessFs::from_raw(READ_FILE | REMOVE_FILE | MAKE_REG | REFER).unwrap();
    let dst_same = AccessFs::from_raw(READ_FILE | MAKE_REG | REFER).unwrap();
    let dst_wider = AccessFs::from_raw(READ_FILE | WRITE_FILE | MAKE_REG | REFER).unwrap();
    let rs2 = ll2.create_ruleset(handled_with_refer).unwrap();
    ll2.add_rule(rs2, 10, src_rights).unwrap();
    ll2.add_rule(rs2, 20, dst_same).unwrap();
    ll2.add_rule(rs2, 30, dst_wider).unwrap();
    ll2.restrict_self(rs2).unwrap();

    // src (10) -> dst (20): both have REFER and dst ⊆ src -> allowed.
    assert_eq!(ll2.check_refer(&[1, 10], &[1, 20], rem, mk), Ok(()));
    // src (10) -> dst (30): dst grants WRITE_FILE which src does not -> denied with EXDEV!
    assert_eq!(
        ll2.check_refer(&[1, 10], &[1, 30], rem, mk),
        Err(LandlockError::Exdev)
    );
    // Missing base right prioritizes EACCES over EXDEV.
    let write = AccessFs::from_raw(WRITE_FILE).unwrap();
    assert_eq!(
        ll2.check_refer(&[1, 10], &[1, 20], write, mk),
        Err(LandlockError::Eacces)
    );
}
