use ferrux_mount::{
    FsId, MNT_DETACH, MS_BIND, MS_NODEV, MS_NOEXEC, MS_NOSUID, MS_RDONLY, MS_REC, MS_REMOUNT,
    MountFlags, MountTable,
};
use ferrux_types::Errno;

#[test]
fn longest_prefix_resolution_respects_boundaries() {
    let mut tbl: MountTable<8, 64> = MountTable::new();
    let root = tbl.mount(FsId(1), "/", MountFlags::EMPTY).unwrap();
    let mnt = tbl.mount(FsId(2), "/mnt", MountFlags::EMPTY).unwrap();
    let data = tbl
        .mount(
            FsId(3),
            "/mnt/data/",
            MountFlags::from_raw(MS_NOEXEC).unwrap(),
        )
        .unwrap();

    assert_eq!(tbl.resolve("/"), Ok((root, "")));
    assert_eq!(tbl.resolve("/etc/passwd"), Ok((root, "etc/passwd")));
    assert_eq!(tbl.resolve("/mnt"), Ok((mnt, "")));
    assert_eq!(tbl.resolve("/mnt/file"), Ok((mnt, "file")));
    assert_eq!(tbl.resolve("/mnt/data"), Ok((data, "")));
    assert_eq!(tbl.resolve("/mnt/data/a/b"), Ok((data, "a/b")));
    // Must not match prefix without directory boundary.
    assert_eq!(tbl.resolve("/mnt/data2/x"), Ok((mnt, "data2/x")));
    assert_eq!(tbl.resolve("relative/path"), Err(Errno::Einval));
}

#[test]
fn bind_mount_inherits_fs_id_and_merges_flags() {
    let mut tbl: MountTable<8, 64> = MountTable::new();
    let root = tbl
        .mount(FsId(1), "/", MountFlags::from_raw(MS_NOSUID).unwrap())
        .unwrap();
    let src = tbl
        .mount(FsId(42), "/src", MountFlags::from_raw(MS_RDONLY).unwrap())
        .unwrap();
    let bind = tbl
        .bind_mount(
            "/src/sub",
            "/dst",
            MountFlags::from_raw(MS_BIND | MS_REC | MS_NODEV).unwrap(),
        )
        .unwrap();

    assert_eq!(tbl.fs_id_of(bind), Ok(FsId(42)));
    assert_eq!(tbl.bind_source_of(bind), Ok(Some(src)));
    assert_eq!(tbl.effective_flags_of(root).unwrap().raw(), MS_NOSUID);

    let eff = tbl.effective_flags_of(bind).unwrap();
    assert!(eff.contains(MS_RDONLY));
    assert!(eff.contains(MS_NOSUID));
    assert!(eff.contains(MS_NODEV));
}

#[test]
fn remount_updates_flags_and_propagates_to_children() {
    let mut tbl: MountTable<8, 64> = MountTable::new();
    let root = tbl.mount(FsId(1), "/", MountFlags::EMPTY).unwrap();
    let child = tbl
        .mount(FsId(2), "/var", MountFlags::from_raw(MS_NODEV).unwrap())
        .unwrap();

    // Remount requires MS_REMOUNT.
    assert_eq!(
        tbl.remount("/", MountFlags::from_raw(MS_RDONLY).unwrap()),
        Err(Errno::Einval)
    );

    let new_root_eff = tbl
        .remount("/", MountFlags::from_raw(MS_REMOUNT | MS_RDONLY).unwrap())
        .unwrap();
    assert!(new_root_eff.contains(MS_RDONLY));
    assert_eq!(tbl.effective_flags_of(root), Ok(new_root_eff));

    // Independent child mount does NOT inherit MS_RDONLY from parent, while keeping MS_NODEV.
    let child_eff = tbl.effective_flags_of(child).unwrap();
    assert!(!child_eff.contains(MS_RDONLY));
    assert!(child_eff.contains(MS_NODEV));

    // Parent security flags (MS_NOSUID) DO propagate to children, and clearing clears them.
    tbl.remount("/", MountFlags::from_raw(MS_REMOUNT | MS_NOSUID).unwrap())
        .unwrap();
    assert!(tbl.effective_flags_of(child).unwrap().contains(MS_NOSUID));
    tbl.remount("/", MountFlags::from_raw(MS_REMOUNT).unwrap())
        .unwrap();
    assert!(!tbl.effective_flags_of(child).unwrap().contains(MS_NOSUID));
    assert!(tbl.effective_flags_of(child).unwrap().contains(MS_NODEV));
}

#[test]
fn umount_enforces_ebusy_and_supports_mnt_detach() {
    let mut tbl: MountTable<8, 64> = MountTable::new();
    let _root = tbl.mount(FsId(1), "/", MountFlags::EMPTY).unwrap();
    let mnt = tbl.mount(FsId(2), "/mnt", MountFlags::EMPTY).unwrap();
    let _child = tbl.mount(FsId(3), "/mnt/sub", MountFlags::EMPTY).unwrap();

    // Cannot unmount /mnt while /mnt/sub exists.
    assert_eq!(tbl.umount("/mnt", 0), Err(Errno::Ebusy));

    // Active ref prevents unmount of /mnt/sub.
    let sub_id = tbl.resolve("/mnt/sub").unwrap().0;
    assert_eq!(tbl.acquire_ref(sub_id), Ok(1));
    assert_eq!(tbl.umount("/mnt/sub", 0), Err(Errno::Ebusy));

    // MNT_DETACH on /mnt hides both /mnt and /mnt/sub immediately; /mnt is
    // reclaimed now, while /mnt/sub remains until its last ref is released.
    assert_eq!(tbl.umount("/mnt", MNT_DETACH), Ok(()));
    assert_eq!(
        tbl.resolve("/mnt/sub/file").unwrap().0,
        tbl.resolve("/").unwrap().0
    );
    assert_eq!(tbl.acquire_ref(mnt), Err(Errno::Enoent));
    assert_eq!(tbl.len(), 2);

    assert_eq!(tbl.release_ref(sub_id), Ok(0));
    assert_eq!(tbl.len(), 1);
}

#[test]
fn capacity_limit_and_deterministic_hash_state() {
    let mut a: MountTable<2, 32> = MountTable::new();
    let mut b: MountTable<2, 32> = MountTable::new();

    assert_eq!(MountFlags::from_raw(1 << 30), Err(Errno::Einval));

    a.mount(FsId(1), "/", MountFlags::EMPTY).unwrap();
    a.mount(FsId(2), "/tmp", MountFlags::from_raw(MS_NOEXEC).unwrap())
        .unwrap();
    assert_eq!(
        a.mount(FsId(3), "/var", MountFlags::EMPTY),
        Err(Errno::Enomem)
    );
    // Duplicate mountpoint rejected with EBUSY.
    assert_eq!(
        a.mount(FsId(3), "/tmp", MountFlags::EMPTY),
        Err(Errno::Ebusy)
    );

    b.mount(FsId(1), "/", MountFlags::EMPTY).unwrap();
    b.mount(FsId(2), "/tmp", MountFlags::from_raw(MS_NOEXEC).unwrap())
        .unwrap();
    assert_eq!(a.hash_state(), b.hash_state());

    b.remount(
        "/tmp",
        MountFlags::from_raw(MS_REMOUNT | MS_RDONLY).unwrap(),
    )
    .unwrap();
    assert_ne!(a.hash_state(), b.hash_state());
}
