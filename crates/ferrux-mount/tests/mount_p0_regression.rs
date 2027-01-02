use ferrux_mount::{FsId, MS_BIND, MS_RDONLY, MS_REMOUNT, MountFlags, MountTable};
use ferrux_types::Errno;

#[test]
fn resolve_canonicalizes_slashes_dots_dotdot_and_rejects_nul() -> Result<(), Errno> {
    let mut tbl: MountTable<8, 64> = MountTable::new();
    let root = tbl.mount(FsId(1), "/", MountFlags::EMPTY)?;
    let mnt = tbl.mount(FsId(2), "/mnt", MountFlags::EMPTY)?;
    let data = tbl.mount(FsId(3), "/mnt/data", MountFlags::EMPTY)?;

    // Repeated slashes and `.` resolve cleanly.
    assert_eq!(tbl.resolve("//mnt//data/./file"), Ok((data, "file")));
    // `..` climbs out of `/mnt/data` back to `/mnt`.
    assert_eq!(tbl.resolve("/mnt/data/.."), Ok((mnt, "")));
    assert_eq!(tbl.resolve("/mnt/data/../other"), Ok((mnt, "other")));
    // `..` climbs all the way to root and clamps at `/`.
    assert_eq!(
        tbl.resolve("/mnt/data/../../../etc/passwd"),
        Ok((root, "etc/passwd"))
    );

    // Full canonical rewrite via resolve_canonical handles mid-path `..`.
    let mut out = [0u8; 64];
    let (mid, len) = tbl.resolve_canonical("/mnt/a/b/../c", &mut out)?;
    assert_eq!(mid, mnt);
    assert_eq!(out.get(..len), Some(b"a/c".as_slice()));

    // Embedded NUL byte rejected everywhere.
    assert_eq!(tbl.resolve("/mnt\0/evil"), Err(Errno::Einval));
    assert_eq!(
        tbl.mount(FsId(4), "/tmp\0x", MountFlags::EMPTY),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn umount_blocks_referenced_bind_mount_source_with_ebusy() -> Result<(), Errno> {
    let mut tbl: MountTable<8, 64> = MountTable::new();
    let _root = tbl.mount(FsId(1), "/", MountFlags::EMPTY)?;
    let _src = tbl.mount(FsId(2), "/src", MountFlags::EMPTY)?;
    let _dst = tbl.bind_mount("/src", "/dst", MountFlags::from_raw(MS_BIND)?)?;

    // Unmounting /src while /dst is an active bind mount referencing /src must return EBUSY.
    assert_eq!(tbl.umount("/src", 0), Err(Errno::Ebusy));

    // Once the bind mount /dst is unmounted, /src can be unmounted cleanly.
    assert_eq!(tbl.umount("/dst", 0), Ok(()));
    assert_eq!(tbl.umount("/src", 0), Ok(()));
    Ok(())
}

#[test]
fn writable_child_under_ro_parent_does_not_inherit_ms_rdonly() -> Result<(), Errno> {
    let mut tbl: MountTable<8, 64> = MountTable::new();
    let ro = MountFlags::from_raw(MS_RDONLY)?;
    let root = tbl.mount(FsId(1), "/", ro)?;
    let tmp = tbl.mount(FsId(2), "/tmp", MountFlags::EMPTY)?;

    assert!(tbl.effective_flags_of(root)?.contains(MS_RDONLY));
    assert!(!tbl.effective_flags_of(tmp)?.contains(MS_RDONLY));

    // Remounting root read-only still leaves independent child /tmp writable.
    let _ = tbl.remount("/", MountFlags::from_raw(MS_REMOUNT | MS_RDONLY)?)?;
    assert!(!tbl.effective_flags_of(tmp)?.contains(MS_RDONLY));

    // Bind-mounting a read-only source DOES inherit MS_RDONLY from the bind source.
    let bind = tbl.bind_mount("/", "/ro_bind", MountFlags::from_raw(MS_BIND)?)?;
    assert!(tbl.effective_flags_of(bind)?.contains(MS_RDONLY));
    Ok(())
}
