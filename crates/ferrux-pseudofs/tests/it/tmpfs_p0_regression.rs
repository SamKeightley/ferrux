use ferrux_pseudofs::tmpfs::{MAX_NAME_LEN, Tmpfs, TmpfsError};
use ferrux_types::Errno;

#[test]
fn dot_and_dotdot_on_non_directory_return_enotdir() -> Result<(), TmpfsError> {
    let mut fs: Tmpfs = Tmpfs::new()?;
    fs.create("/file", 0o644)?;

    assert_eq!(fs.stat("/file/."), Err(TmpfsError::Enotdir));
    assert_eq!(fs.stat("/file/.."), Err(TmpfsError::Enotdir));
    assert_eq!(fs.stat("/file/../file"), Err(TmpfsError::Enotdir));
    assert_eq!(fs.lstat("/file/."), Err(TmpfsError::Enotdir));
    Ok(())
}

#[test]
fn long_component_propagates_enametoolong_instead_of_truncating() -> Result<(), TmpfsError> {
    let mut fs: Tmpfs = Tmpfs::new()?;
    fs.mkdir("/dir", 0o755)?;

    let long_name = "a".repeat(MAX_NAME_LEN.saturating_add(1));
    let long_path = format!("/dir/{long_name}");
    assert_eq!(fs.stat(&long_path), Err(TmpfsError::Enametoolong));
    assert_eq!(fs.vfs_stat(&long_path), Err(Errno::Enametoolong));
    assert_eq!(fs.create(&long_path, 0o644), Err(TmpfsError::Enametoolong));
    Ok(())
}

#[test]
fn rejects_embedded_nul_and_trailing_slash_on_non_dir() -> Result<(), TmpfsError> {
    let mut fs: Tmpfs = Tmpfs::new()?;
    fs.mkdir("/dir", 0o755)?;
    fs.create("/dir/reg", 0o644)?;
    fs.symlink("/dir/reg", "/dir/link_reg")?;
    fs.symlink("/dir", "/dir/link_dir")?;

    // Embedded NUL rejected everywhere.
    assert_eq!(fs.create("/dir/bad\0name", 0o644), Err(TmpfsError::Einval));
    assert_eq!(fs.stat("/dir/reg\0"), Err(TmpfsError::Einval));
    assert_eq!(fs.symlink("bad\0target", "/dir/s"), Err(TmpfsError::Einval));

    // Trailing `/` on regular file or symlink-to-regular fails with ENOTDIR.
    assert_eq!(fs.stat("/dir/reg/"), Err(TmpfsError::Enotdir));
    assert_eq!(fs.lstat("/dir/reg/"), Err(TmpfsError::Enotdir));
    assert_eq!(fs.lstat("/dir/link_reg/"), Err(TmpfsError::Enotdir));
    assert_eq!(fs.create("/dir/newfile/", 0o644), Err(TmpfsError::Enotdir));
    assert_eq!(fs.unlink("/dir/reg/"), Err(TmpfsError::Enotdir));
    assert_eq!(
        fs.rename("/dir/reg/", "/dir/reg2"),
        Err(TmpfsError::Enotdir)
    );

    // Trailing `/` on directory or symlink-to-directory succeeds.
    assert!(fs.stat("/dir/").is_ok());
    assert!(fs.lstat("/dir/link_dir/").is_ok());
    Ok(())
}
