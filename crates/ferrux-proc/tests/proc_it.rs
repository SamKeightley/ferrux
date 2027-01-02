#![forbid(unsafe_code)]

use ferrux_proc::{DEFAULT_UMASK, MAX_CWD_LEN, MAX_PROCS, ProcMeta, ProcTable, ROOT_PPID};
use ferrux_types::{Errno, Gid, Pid, Uid};

#[test]
fn root_defaults_and_multigeneration_inheritance() -> Result<(), Errno> {
    assert_eq!(DEFAULT_UMASK, 0o022);
    assert_eq!(ROOT_PPID, Pid(0));

    let standalone = ProcMeta::new_root(Pid(1), Uid(500), Gid(600));
    assert_eq!(standalone.ppid, ROOT_PPID);
    assert_eq!(standalone.pgid, Pid(1));
    assert_eq!(standalone.sid, Pid(1));
    assert_eq!(standalone.uid, Uid(500));
    assert_eq!(standalone.euid, Uid(500));
    assert_eq!(standalone.gid, Gid(600));
    assert_eq!(standalone.egid, Gid(600));
    assert_eq!(standalone.umask, DEFAULT_UMASK);
    assert_eq!(standalone.cwd_bytes(), b"/");
    assert_eq!(standalone.cwd_str()?, "/");

    let mut table: ProcTable = ProcTable::default();
    assert!(table.is_empty());
    assert_eq!(table.capacity(), MAX_PROCS);

    let _ = table.register_root(Pid(1), Uid(1000), Gid(1001))?;
    table.set_cwd(Pid(1), "/srv/app")?;

    let _ = table.spawn_child(Pid(1), Pid(2))?;
    let _ = table.spawn_child(Pid(2), Pid(3))?;
    assert_eq!(table.len(), 3);

    assert_eq!(table.getppid(Pid(1))?, ROOT_PPID);
    assert_eq!(table.getppid(Pid(2))?, Pid(1));
    assert_eq!(table.getppid(Pid(3))?, Pid(2));

    let grandchild = table.get(Pid(3)).ok_or(Errno::Esrch)?;
    assert_eq!(grandchild.pgid, Pid(1));
    assert_eq!(grandchild.sid, Pid(1));
    assert_eq!(grandchild.uid, Uid(1000));
    assert_eq!(grandchild.euid, Uid(1000));
    assert_eq!(grandchild.gid, Gid(1001));
    assert_eq!(grandchild.egid, Gid(1001));
    assert_eq!(grandchild.umask, DEFAULT_UMASK);
    assert_eq!(table.get_cwd(Pid(3))?, "/srv/app");

    // Mutating child cwd must not alter parent or grandchild.
    table.set_cwd(Pid(2), "/var/tmp")?;
    assert_eq!(table.get_cwd(Pid(1))?, "/srv/app");
    assert_eq!(table.get_cwd(Pid(2))?, "/var/tmp");
    assert_eq!(table.get_cwd(Pid(3))?, "/srv/app");

    table.verify_invariants()
}

#[test]
fn setpgid_posix_rules_and_cross_session_guard() -> Result<(), Errno> {
    let mut table: ProcTable = ProcTable::new();
    let _ = table.register_root(Pid(1), Uid(0), Gid(0))?;
    let _ = table.register_root(Pid(100), Uid(1000), Gid(1000))?;
    let _ = table.spawn_child(Pid(1), Pid(10))?;
    let _ = table.spawn_child(Pid(1), Pid(11))?;
    let _ = table.spawn_child(Pid(100), Pid(101))?;

    // Session leader can keep its own group via Pid(0) or self PID, but cannot leave.
    table.setpgid(Pid(1), Pid(0))?;
    table.setpgid(Pid(1), Pid(1))?;
    assert_eq!(table.setpgid(Pid(1), Pid(10)), Err(Errno::Eperm));
    assert_eq!(table.setpgid(Pid(100), Pid(101)), Err(Errno::Eperm));

    // Non-leader creates its own group with Pid(0) shorthand.
    table.setpgid(Pid(10), Pid(0))?;
    assert_eq!(table.getpgid(Pid(10))?, Pid(10));

    // Sibling in same session joins the existing group.
    table.setpgid(Pid(11), Pid(10))?;
    assert_eq!(table.getpgid(Pid(11))?, Pid(10));

    // Process in another session cannot join Pid(10)'s group.
    assert_eq!(table.setpgid(Pid(101), Pid(10)), Err(Errno::Eperm));
    // Non-existent group and unknown PID are rejected.
    assert_eq!(table.setpgid(Pid(11), Pid(555)), Err(Errno::Eperm));
    assert_eq!(table.setpgid(Pid(999), Pid(0)), Err(Errno::Esrch));
    assert_eq!(table.getppid(Pid(999)), Err(Errno::Esrch));
    assert_eq!(table.getpgid(Pid(999)), Err(Errno::Esrch));

    table.verify_invariants()
}

#[test]
fn cwd_validation_bounds_and_missing_pid() -> Result<(), Errno> {
    let mut table: ProcTable = ProcTable::new();
    let _ = table.register_root(Pid(1), Uid(0), Gid(0))?;

    assert_eq!(table.set_cwd(Pid(1), ""), Err(Errno::Einval));
    assert_eq!(table.set_cwd(Pid(1), "relative/dir"), Err(Errno::Einval));
    assert_eq!(table.set_cwd(Pid(1), "/nul\0byte"), Err(Errno::Einval));
    assert_eq!(table.get_cwd(Pid(1))?, "/");

    let mut exact = [b'a'; MAX_CWD_LEN];
    if let Some(first) = exact.first_mut() {
        *first = b'/';
    }
    let exact_str = core::str::from_utf8(&exact).map_err(|_| Errno::Einval)?;
    table.set_cwd(Pid(1), exact_str)?;
    assert_eq!(table.get_cwd(Pid(1))?, exact_str);
    assert_eq!(
        table.get(Pid(1)).ok_or(Errno::Esrch)?.cwd_bytes().len(),
        MAX_CWD_LEN
    );

    let mut too_long = [b'b'; MAX_CWD_LEN.saturating_add(1)];
    if let Some(first) = too_long.first_mut() {
        *first = b'/';
    }
    let too_long_str = core::str::from_utf8(&too_long).map_err(|_| Errno::Einval)?;
    assert_eq!(table.set_cwd(Pid(1), too_long_str), Err(Errno::Einval));
    assert_eq!(table.get_cwd(Pid(1))?, exact_str);

    assert_eq!(table.set_cwd(Pid(42), "/tmp"), Err(Errno::Esrch));
    assert_eq!(table.get_cwd(Pid(42)), Err(Errno::Esrch));
    table.verify_invariants()
}

#[test]
fn pid_uniqueness_and_custom_table_capacity() -> Result<(), Errno> {
    let mut small: ProcTable<3> = ProcTable::new();
    assert_eq!(small.capacity(), 3);

    assert_eq!(
        small.register_root(Pid(0), Uid(0), Gid(0)),
        Err(Errno::Einval)
    );
    let _ = small.register_root(Pid(1), Uid(0), Gid(0))?;
    assert_eq!(
        small.register_root(Pid(1), Uid(1), Gid(1)),
        Err(Errno::Eexist)
    );
    assert_eq!(small.spawn_child(Pid(1), Pid(0)), Err(Errno::Einval));
    assert_eq!(small.spawn_child(Pid(1), Pid(1)), Err(Errno::Eexist));
    assert_eq!(small.spawn_child(Pid(88), Pid(2)), Err(Errno::Esrch));

    let _ = small.spawn_child(Pid(1), Pid(2))?;
    let _ = small.spawn_child(Pid(2), Pid(3))?;
    assert_eq!(small.len(), 3);
    assert!(small.spawn_child(Pid(3), Pid(4)).is_err());

    small.verify_invariants()
}

#[test]
fn deterministic_hash_replay_and_state_sensitivity() -> Result<(), Errno> {
    let mut a: ProcTable = ProcTable::new();
    let _ = a.register_root(Pid(1), Uid(10), Gid(20))?;
    let _ = a.spawn_child(Pid(1), Pid(2))?;
    a.set_cwd(Pid(2), "/opt")?;

    let mut b: ProcTable = ProcTable::new();
    let _ = b.register_root(Pid(1), Uid(10), Gid(20))?;
    let _ = b.spawn_child(Pid(1), Pid(2))?;
    b.set_cwd(Pid(2), "/opt")?;

    assert_eq!(a.hash_state(), b.hash_state());

    // Changing pgid changes hash.
    b.setpgid(Pid(2), Pid(0))?;
    assert_ne!(a.hash_state(), b.hash_state());
    a.setpgid(Pid(2), Pid(0))?;
    assert_eq!(a.hash_state(), b.hash_state());

    // Changing cwd changes hash.
    b.set_cwd(Pid(2), "/tmp")?;
    assert_ne!(a.hash_state(), b.hash_state());
    Ok(())
}

#[test]
fn remove_process_reparents_orphans_to_pid1() -> Result<(), Errno> {
    let mut table: ProcTable = ProcTable::new();
    let _ = table.register_root(Pid(1), Uid(0), Gid(0))?;
    let _ = table.spawn_child(Pid(1), Pid(10))?;
    let _ = table.spawn_child(Pid(10), Pid(20))?;
    let _ = table.spawn_child(Pid(10), Pid(21))?;

    // Removing PID 1 while it has children is forbidden.
    assert_eq!(table.remove_process(Pid(1)), Err(Errno::Eperm));

    // Removing parent Pid(10) reparents Pid(20) and Pid(21) to PID 1.
    let removed = table.remove_process(Pid(10))?;
    assert_eq!(removed.pid, Pid(10));
    assert!(table.get(Pid(10)).is_none());
    assert_eq!(table.getppid(Pid(20))?, Pid(1));
    assert_eq!(table.getppid(Pid(21))?, Pid(1));
    assert_eq!(table.len(), 3);
    table.verify_invariants()?;

    // Removing leaf processes succeeds cleanly.
    let _ = table.remove_process(Pid(20))?;
    let _ = table.remove_process(Pid(21))?;
    assert_eq!(table.len(), 1);
    assert_eq!(table.remove_process(Pid(999)), Err(Errno::Esrch));
    table.verify_invariants()
}

#[test]
fn setpgid_checked_enforces_child_exec_and_session_rules() -> Result<(), Errno> {
    let mut table: ProcTable = ProcTable::new();
    let _ = table.register_root(Pid(1), Uid(0), Gid(0))?;
    let _ = table.spawn_child(Pid(1), Pid(10))?;
    let _ = table.spawn_child(Pid(10), Pid(20))?;
    let _ = table.spawn_child(Pid(10), Pid(21))?;
    let _ = table.spawn_child(Pid(10), Pid(22))?;

    // Unrelated caller (Pid(20)) cannot modify sibling Pid(21) -> ESRCH.
    assert_eq!(
        table.setpgid_checked(Pid(20), Pid(21), Pid(0)),
        Err(Errno::Esrch)
    );
    // Grandparent (Pid(1)) cannot modify grandchild Pid(20) -> ESRCH.
    assert_eq!(
        table.setpgid_checked(Pid(1), Pid(20), Pid(0)),
        Err(Errno::Esrch)
    );

    // Session leader (Pid(1)) cannot call setpgid on itself -> EPERM.
    assert_eq!(
        table.setpgid_checked(Pid(1), Pid(0), Pid(0)),
        Err(Errno::Eperm)
    );

    // Parent Pid(10) can change pre-exec child Pid(20) into its own process group.
    table.setpgid_checked(Pid(10), Pid(20), Pid(0))?;
    assert_eq!(table.getpgid(Pid(20))?, Pid(20));

    // Once child Pid(21) calls execve, parent gets EACCES.
    table.mark_exec(Pid(21))?;
    assert!(table.get(Pid(21)).ok_or(Errno::Esrch)?.has_execed());
    assert_eq!(
        table.setpgid_checked(Pid(10), Pid(21), Pid(0)),
        Err(Errno::Eacces)
    );
    // Child Pid(21) can still set its own pgid after execve.
    table.setpgid_checked(Pid(21), Pid(0), Pid(20))?;
    assert_eq!(table.getpgid(Pid(21))?, Pid(20));

    // Child Pid(22) starts a new session -> parent Pid(10) gets EPERM (different session).
    assert_eq!(table.setsid(Pid(22))?, Pid(22));
    assert_eq!(
        table.setpgid_checked(Pid(10), Pid(22), Pid(0)),
        Err(Errno::Eperm)
    );

    table.verify_invariants()
}
