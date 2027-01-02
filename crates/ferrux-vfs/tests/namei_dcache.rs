#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Gid, Uid};
use ferrux_vfs::{
    Credentials, Dcache, DentryState, InodeKind, InodePermissions, LOOKUP_DIRECTORY,
    LOOKUP_FOLLOW, LOOKUP_NOFOLLOW, MAX_DENTRIES, MAX_PATH_LEN, MAX_SYMLINK_DEPTH, MAY_EXEC,
    MAY_READ, MAY_WRITE, NameiError, VfsState, normalize_path,
};

fn state_hash(vfs: &VfsState) -> u64 {
    let mut hasher = DeterministicHasher::new();
    vfs.hash_state(&mut hasher);
    hasher.finish()
}

// ---------------------------------------------------------------------------
// Path normalization (. / .. / repeated slashes / root clamp / bounds)
// ---------------------------------------------------------------------------

#[test]
fn normalize_path_handles_dots_slashes_and_root_clamp() -> Result<(), NameiError> {
    let p1 = normalize_path(b"/etc/./hostname", b"/")?;
    assert_eq!(p1.as_bytes(), b"/etc/hostname");
    assert!(!p1.trailing_slash);

    let p2 = normalize_path(b"///etc//foo/../hostname", b"/")?;
    assert_eq!(p2.as_bytes(), b"/etc/hostname");
    assert!(!p2.trailing_slash);

    // Clamping past root stays at "/".
    let p3 = normalize_path(b"/../../../../etc/hostname", b"/")?;
    assert_eq!(p3.as_bytes(), b"/etc/hostname");

    let p4 = normalize_path(b"/../../..", b"/")?;
    assert_eq!(p4.as_bytes(), b"/");

    // Relative path against cwd.
    let p5 = normalize_path(b"../proc/version", b"/etc")?;
    assert_eq!(p5.as_bytes(), b"/proc/version");

    // Trailing slash detection.
    let p6 = normalize_path(b"/etc/", b"/")?;
    assert_eq!(p6.as_bytes(), b"/etc");
    assert!(p6.trailing_slash);

    let p7 = normalize_path(b"/", b"/")?;
    assert_eq!(p7.as_bytes(), b"/");
    assert!(p7.trailing_slash);

    Ok(())
}

#[test]
fn normalize_path_rejects_empty_nul_and_overlong() {
    assert_eq!(normalize_path(b"", b"/"), Err(NameiError::Enoent));
    assert_eq!(normalize_path(b"/etc/\0bad", b"/"), Err(NameiError::Einval));
    assert_eq!(normalize_path(b"a", b"/bad\0cwd"), Err(NameiError::Einval));

    let too_long = [b'a'; MAX_PATH_LEN];
    // Adding leading '/' pushes normalized length to MAX_PATH_LEN + 1.
    assert_eq!(normalize_path(&too_long, b"/"), Err(NameiError::Enametoolong));
    assert_eq!(NameiError::Enametoolong.to_kernel_ret(), -36);
}

// ---------------------------------------------------------------------------
// Trailing slash & LOOKUP_DIRECTORY handling
// ---------------------------------------------------------------------------

#[test]
fn trailing_slash_and_lookup_directory_enforced() -> Result<(), NameiError> {
    let mut vfs = VfsState::new();

    // Directory with trailing slash succeeds.
    let res = vfs.lookup_path(b"/etc/", LOOKUP_FOLLOW)?;
    assert_eq!(res.resolved_bytes(), b"/etc");

    // Regular file with trailing slash returns ENOTDIR.
    assert_eq!(
        vfs.lookup_path(b"/etc/hostname/", LOOKUP_FOLLOW),
        Err(NameiError::Enotdir)
    );

    // Regular file with LOOKUP_DIRECTORY returns ENOTDIR.
    assert_eq!(
        vfs.lookup_path(b"/etc/hostname", LOOKUP_DIRECTORY),
        Err(NameiError::Enotdir)
    );

    // Root directory satisfies LOOKUP_DIRECTORY.
    let root = vfs.lookup_path(b"/", LOOKUP_DIRECTORY)?;
    assert_eq!(root.resolved_bytes(), b"/");

    // Regular file used as an intermediate path component returns ENOTDIR.
    assert_eq!(
        vfs.lookup_path(b"/etc/hostname/child", LOOKUP_FOLLOW),
        Err(NameiError::Enotdir)
    );

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Symlinks, relative targets, LOOKUP_NOFOLLOW, and ELOOP cap
// ---------------------------------------------------------------------------

#[test]
fn symlink_resolution_absolute_relative_nofollow_and_trailing_slash() -> Result<(), NameiError> {
    let mut vfs = VfsState::new();
    let host_id = vfs.find_inode(b"/etc/hostname").ok_or(NameiError::Enoent)?;
    let etc_id = vfs.find_inode(b"/etc").ok_or(NameiError::Enoent)?;

    let link_abs = vfs.create_symlink(b"/host_abs", b"/etc/hostname")?;
    let _link_rel = vfs.create_symlink(b"/etc/host_rel", b"hostname")?;
    let _link_dir = vfs.create_symlink(b"/etc_link", b"/etc")?;

    // Absolute symlink resolves to target inode.
    let r1 = vfs.lookup_path(b"/host_abs", LOOKUP_FOLLOW)?;
    assert_eq!(r1.inode, host_id);
    assert_eq!(r1.resolved_bytes(), b"/etc/hostname");

    // Relative symlink resolves relative to symlink's parent directory.
    let r2 = vfs.lookup_path(b"/etc/host_rel", LOOKUP_FOLLOW)?;
    assert_eq!(r2.inode, host_id);
    assert_eq!(r2.resolved_bytes(), b"/etc/hostname");

    // LOOKUP_NOFOLLOW returns the symlink inode itself.
    let r3 = vfs.lookup_path(b"/host_abs", LOOKUP_NOFOLLOW)?;
    assert_eq!(r3.inode, link_abs);
    assert_eq!(r3.resolved_bytes(), b"/host_abs");

    // POSIX: trailing slash forces symlink resolution even with LOOKUP_NOFOLLOW.
    let r4 = vfs.lookup_path(b"/etc_link/", LOOKUP_NOFOLLOW)?;
    assert_eq!(r4.inode, etc_id);
    assert_eq!(r4.resolved_bytes(), b"/etc");

    assert_eq!(
        vfs.lookup_path(b"/host_abs/", LOOKUP_NOFOLLOW),
        Err(NameiError::Enotdir)
    );

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn symlink_cycles_and_max_depth_return_eloop() -> Result<(), NameiError> {
    let mut vfs = VfsState::new();

    // Direct self-loop: /self -> /self
    let _ = vfs.create_symlink(b"/self", b"/self")?;
    assert_eq!(vfs.lookup_path(b"/self", LOOKUP_FOLLOW), Err(NameiError::Eloop));
    assert_eq!(NameiError::Eloop.to_kernel_ret(), -40);

    // Mutual cycle: /a -> /b, /b -> /a
    let _ = vfs.create_symlink(b"/a", b"/b")?;
    let _ = vfs.create_symlink(b"/b", b"/a")?;
    assert_eq!(vfs.lookup_path(b"/a", LOOKUP_FOLLOW), Err(NameiError::Eloop));

    // Confirm LOOKUP_NOFOLLOW still succeeds on a looping symlink without following it.
    let r = vfs.lookup_path(b"/self", LOOKUP_NOFOLLOW)?;
    assert_eq!(r.resolved_bytes(), b"/self");

    // Verify MAX_SYMLINK_DEPTH matches Linux MAXSYMLINKS (40).
    assert_eq!(MAX_SYMLINK_DEPTH, 40);
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Dcache positive hits, negative dentry caching/invalidation, LRU eviction
// ---------------------------------------------------------------------------

#[test]
fn dcache_caches_positive_and_negative_dentries_and_invalidates_on_create() -> Result<(), NameiError> {
    let mut vfs = VfsState::new();

    // First lookup of existing file misses dcache and populates positive entry.
    let r1 = vfs.lookup_path(b"/etc/hostname", LOOKUP_FOLLOW)?;
    assert!(!r1.from_dcache);
    assert_eq!(vfs.dcache_stats().misses, 1);
    assert_eq!(vfs.dcache_stats().hits, 0);

    // Second lookup hits positive dcache.
    let r2 = vfs.lookup_path(b"/etc/./hostname", LOOKUP_FOLLOW)?;
    assert!(r2.from_dcache);
    assert_eq!(r2.inode, r1.inode);
    assert_eq!(vfs.dcache_stats().hits, 1);

    // Lookup of missing path caches negative dentry.
    assert_eq!(
        vfs.lookup_path(b"/etc/missing", LOOKUP_FOLLOW),
        Err(NameiError::Enoent)
    );
    assert_eq!(vfs.dcache().peek(b"/etc/missing"), Some(DentryState::Negative));
    assert_eq!(vfs.dcache_stats().negative_hits, 0);

    // Repeat lookup hits negative dcache directly.
    assert_eq!(
        vfs.lookup_path(b"/etc/missing", LOOKUP_FOLLOW),
        Err(NameiError::Enoent)
    );
    assert_eq!(vfs.dcache_stats().negative_hits, 1);

    // Creating the file invalidates the negative dentry automatically.
    let created = vfs
        .create_static_file(b"/etc/missing", b"now-here\n")
        .map_err(|_| NameiError::Einval)?;
    assert_eq!(vfs.dcache().peek(b"/etc/missing"), None);

    let r3 = vfs.lookup_path(b"/etc/missing", LOOKUP_FOLLOW)?;
    assert!(!r3.from_dcache);
    assert_eq!(r3.inode, created);

    // Explicit invalidation and full flush work cleanly.
    assert!(vfs.invalidate_dentry(b"/etc/missing"));
    assert!(!vfs.invalidate_dentry(b"/etc/missing"));
    vfs.flush_dcache();
    assert!(vfs.dcache().is_empty());

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn dcache_lru_eviction_is_deterministic_and_handles_prefix_invalidation() -> Result<(), Errno> {
    let mut cache = Dcache::new();

    for i in 0..MAX_DENTRIES {
        let path = format!("/d/{i}");
        assert!(cache.insert_negative(path.as_bytes()));
    }
    assert_eq!(cache.len(), MAX_DENTRIES);

    // Touch /d/0 so /d/1 becomes the least recently used entry.
    assert_eq!(cache.lookup(b"/d/0"), Some(DentryState::Negative));

    // Inserting one more evicts /d/1 (not /d/0).
    assert!(cache.insert_negative(b"/d/overflow"));
    assert_eq!(cache.len(), MAX_DENTRIES);
    assert_eq!(cache.stats().evictions, 1);
    assert_eq!(cache.peek(b"/d/0"), Some(DentryState::Negative));
    assert_eq!(cache.peek(b"/d/1"), None);
    assert_eq!(cache.peek(b"/d/overflow"), Some(DentryState::Negative));

    // Inserting /other into a full cache evicts /d/2, leaving 63 /d/* entries.
    assert!(cache.insert_negative(b"/other"));
    let removed = cache.invalidate_prefix(b"/d");
    assert_eq!(removed, MAX_DENTRIES.saturating_sub(1));
    assert_eq!(cache.peek(b"/other"), Some(DentryState::Negative));

    Ok(())
}

// ---------------------------------------------------------------------------
// POSIX DAC permission checks
// ---------------------------------------------------------------------------

#[test]
fn permission_triads_enforce_owner_group_other_and_root_semantics() {
    let p = InodePermissions::new(0o750, Uid(1000), Gid(2000));
    let owner = Credentials {
        uid: Uid(1000),
        gid: Gid(9999),
    };
    let group = Credentials {
        uid: Uid(3000),
        gid: Gid(2000),
    };
    let other = Credentials {
        uid: Uid(3000),
        gid: Gid(4000),
    };

    assert!(p.allows(&owner, MAY_READ | MAY_WRITE | MAY_EXEC, false));
    assert!(p.allows(&group, MAY_READ | MAY_EXEC, false));
    assert!(!p.allows(&group, MAY_WRITE, false));
    assert!(!p.allows(&other, MAY_READ, false));
    assert!(!p.allows(&other, MAY_EXEC, true));

    // Root bypasses read/write and directory traversal, but needs +x bit for regular exec.
    let no_exec = InodePermissions::new(0o600, Uid(1000), Gid(2000));
    assert!(no_exec.allows(&Credentials::ROOT, MAY_READ | MAY_WRITE, false));
    assert!(no_exec.allows(&Credentials::ROOT, MAY_EXEC, true));
    assert!(!no_exec.allows(&Credentials::ROOT, MAY_EXEC, false));
}

#[test]
fn lookup_enforces_intermediate_directory_exec_permission() -> Result<(), NameiError> {
    let mut vfs = VfsState::new();
    let _ = vfs
        .create_inode(b"/secret", InodeKind::Directory)
        .map_err(|_| NameiError::Einval)?;
    let _ = vfs
        .create_static_file(b"/secret/flag", b"ok\n")
        .map_err(|_| NameiError::Einval)?;
    vfs.set_inode_mode(b"/secret", 0o700)?;
    vfs.set_inode_owner(b"/secret", Uid(1000), Gid(1000))?;

    let owner = Credentials {
        uid: Uid(1000),
        gid: Gid(1000),
    };
    let stranger = Credentials {
        uid: Uid(2000),
        gid: Gid(2000),
    };

    // Owner and root can traverse /secret.
    let _ = vfs.lookup_path_with_creds(b"/", b"/secret/flag", LOOKUP_FOLLOW, &owner)?;
    let _ = vfs.lookup_path_with_creds(b"/", b"/secret/flag", LOOKUP_FOLLOW, &Credentials::ROOT)?;

    // Stranger is denied traversal with EACCES even when /secret/flag is in dcache.
    assert_eq!(
        vfs.lookup_path_with_creds(b"/", b"/secret/flag", LOOKUP_FOLLOW, &stranger),
        Err(NameiError::Eacces)
    );

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------

#[test]
fn identical_namei_and_dcache_workloads_produce_identical_hashes() -> Result<(), NameiError> {
    fn run() -> Result<u64, NameiError> {
        let mut vfs = VfsState::new();
        let _ = vfs.create_symlink(b"/host", b"/etc/hostname")?;
        let _ = vfs.lookup_path(b"/host", LOOKUP_FOLLOW)?;
        let _ = vfs.lookup_path(b"/etc/./hostname", LOOKUP_FOLLOW)?;
        let _ = vfs.lookup_path(b"/nope", LOOKUP_FOLLOW);
        let _ = vfs.lookup_path(b"/nope", LOOKUP_FOLLOW);
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(state_hash(&vfs))
    }

    assert_eq!(run()?, run()?);
    Ok(())
}
