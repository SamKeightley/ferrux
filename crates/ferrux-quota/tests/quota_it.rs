use ferrux_quota::{
    GRPQUOTA, PRJQUOTA, QuotaError, QuotaKey, QuotaLimits, QuotaTable, QuotaType, USRQUOTA,
};
use ferrux_types::LogicalTick;

#[test]
fn quota_kinds_and_hard_limit_enforcement() {
    let mut tbl: QuotaTable<8> = QuotaTable::with_grace_period(100);
    assert_eq!(QuotaType::from_raw(USRQUOTA), Ok(QuotaType::Usr));
    assert_eq!(QuotaType::from_raw(GRPQUOTA), Ok(QuotaType::Grp));
    assert_eq!(QuotaType::from_raw(PRJQUOTA), Ok(QuotaType::Prj));
    assert_eq!(QuotaType::from_raw(99), Err(QuotaError::Einval));

    let usr = QuotaKey::user(1000);
    let grp = QuotaKey::group(1000);
    let prj = QuotaKey::project(42);
    let limits = QuotaLimits {
        bsoftlimit: 10,
        bhardlimit: 20,
        isoftlimit: 2,
        ihardlimit: 3,
    };

    assert_eq!(tbl.set_limits(usr, limits), Ok(()));
    assert_eq!(tbl.set_limits(grp, limits), Ok(()));
    assert_eq!(tbl.set_limits(prj, limits), Ok(()));

    // Charging beyond hard limit fails immediately with EDQUOT and leaves usage unchanged.
    assert_eq!(tbl.charge_blocks(usr, 21), Err(QuotaError::Edquot));
    assert_eq!(tbl.get_quota(usr).map(|q| q.cur_blocks), Ok(0));

    assert_eq!(tbl.charge_blocks(usr, 20), Ok(()));
    assert_eq!(tbl.charge_blocks(usr, 1), Err(QuotaError::Edquot));
    assert_eq!(tbl.get_quota(usr).map(|q| q.cur_blocks), Ok(20));

    // Inode hard limit enforced immediately.
    assert_eq!(tbl.charge_inode(prj), Ok(()));
    assert_eq!(tbl.charge_inode(prj), Ok(()));
    assert_eq!(tbl.charge_inode(prj), Ok(()));
    assert_eq!(tbl.charge_inode(prj), Err(QuotaError::Edquot));
    assert_eq!(tbl.get_quota(prj).map(|q| q.cur_inodes), Ok(3));

    // Invalid soft > hard rejected.
    let bad = QuotaLimits {
        bsoftlimit: 30,
        bhardlimit: 20,
        isoftlimit: 0,
        ihardlimit: 0,
    };
    assert_eq!(tbl.set_limits(usr, bad), Err(QuotaError::Einval));
}

#[test]
fn soft_limit_grace_expiration_and_release_recovery() {
    let mut tbl: QuotaTable<8> = QuotaTable::with_grace_period(500);
    let key = QuotaKey::group(500);
    let limits = QuotaLimits {
        bsoftlimit: 100,
        bhardlimit: 200,
        isoftlimit: 2,
        ihardlimit: 5,
    };
    assert_eq!(tbl.set_limits(key, limits), Ok(()));

    tbl.set_tick(LogicalTick(1_000));
    // Exceeding soft limit starts grace timer at 1_500.
    assert_eq!(tbl.charge_blocks(key, 120), Ok(()));
    assert_eq!(
        tbl.get_quota(key).map(|q| q.btime),
        Ok(Some(LogicalTick(1_500)))
    );

    // Still allowed before grace expires.
    tbl.advance_tick(499);
    assert_eq!(tbl.charge_blocks(key, 10), Ok(()));
    assert_eq!(tbl.get_quota(key).map(|q| q.cur_blocks), Ok(130));

    // At grace expiration tick (1_500), further charges fail with EDQUOT.
    tbl.advance_tick(1);
    assert_eq!(tbl.charge_blocks(key, 1), Err(QuotaError::Edquot));
    assert_eq!(tbl.get_quota(key).map(|q| q.cur_blocks), Ok(130));

    // Releasing back to soft limit clears grace timer and allows charging again.
    assert_eq!(tbl.release_blocks(key, 30), Ok(()));
    assert_eq!(tbl.get_quota(key).map(|q| q.btime), Ok(None));
    assert_eq!(tbl.charge_blocks(key, 10), Ok(()));
    assert_eq!(
        tbl.get_quota(key).map(|q| q.btime),
        Ok(Some(LogicalTick(2_000)))
    );

    // Same grace/recovery cycle for inodes.
    assert_eq!(tbl.charge_inode(key), Ok(()));
    assert_eq!(tbl.charge_inode(key), Ok(()));
    assert_eq!(tbl.charge_inode(key), Ok(()));
    assert_eq!(
        tbl.get_quota(key).map(|q| q.itime),
        Ok(Some(LogicalTick(2_000)))
    );
    tbl.advance_tick(500);
    assert_eq!(tbl.charge_inode(key), Err(QuotaError::Edquot));
    assert_eq!(tbl.release_inode(key), Ok(()));
    assert_eq!(tbl.get_quota(key).map(|q| q.itime), Ok(None));
    assert_eq!(tbl.charge_inode(key), Ok(()));
}

#[test]
fn capacity_limits_missing_keys_and_deterministic_hash_state() {
    let mut tbl: QuotaTable<2> = QuotaTable::new();
    let limits = QuotaLimits {
        bsoftlimit: 50,
        bhardlimit: 100,
        isoftlimit: 10,
        ihardlimit: 20,
    };

    assert_eq!(
        tbl.get_quota(QuotaKey::user(1)),
        Err(QuotaError::Esrch)
    );
    assert_eq!(tbl.set_limits(QuotaKey::user(1), limits), Ok(()));
    assert_eq!(tbl.set_limits(QuotaKey::user(2), limits), Ok(()));
    assert_eq!(
        tbl.set_limits(QuotaKey::user(3), limits),
        Err(QuotaError::Enospc)
    );

    // Updating an existing entry succeeds even at full capacity.
    assert_eq!(
        tbl.set_limits(
            QuotaKey::user(1),
            QuotaLimits {
                bsoftlimit: 60,
                bhardlimit: 120,
                isoftlimit: 10,
                ihardlimit: 20,
            },
        ),
        Ok(())
    );

    fn trace() -> u64 {
        let mut t: QuotaTable<4> = QuotaTable::with_grace_period(250);
        let k = QuotaKey::project(7);
        let _ = t.set_limits(
            k,
            QuotaLimits {
                bsoftlimit: 10,
                bhardlimit: 20,
                isoftlimit: 1,
                ihardlimit: 3,
            },
        );
        t.set_tick(LogicalTick(40));
        let _ = t.charge_blocks(k, 12);
        let _ = t.charge_inode(k);
        t.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}
