use ferrux_fs_extras::xattr::{XattrContext, XattrError, XattrInodeKind, XattrStore};

#[test]
fn trusted_namespace_enforces_cap_sys_admin() {
    let mut store: XattrStore<16, 4, 64, 64> = XattrStore::new();
    let unpriv_reg = XattrContext::unprivileged(XattrInodeKind::Regular);
    let priv_reg = XattrContext::privileged(XattrInodeKind::Regular);

    // Unprivileged caller cannot write trusted.* -> EPERM.
    assert_eq!(
        store.setxattr_checked(1, unpriv_reg, "trusted.sec", b"v1", 0),
        Err(XattrError::PermissionDenied)
    );
    assert_eq!(XattrError::PermissionDenied.errno(), 1);
    assert_eq!(XattrError::PermissionDenied.to_kernel_ret(), -1);

    // Privileged CAP_SYS_ADMIN caller can set, get, list, and remove trusted.*.
    assert_eq!(
        store.setxattr_checked(1, priv_reg, "trusted.sec", b"v1", 0),
        Ok(())
    );
    assert_eq!(
        store.setxattr_checked(1, unpriv_reg, "user.pub", b"ok", 0),
        Ok(())
    );

    let mut buf = [0u8; 64];
    // Unprivileged get on trusted.* returns ENODATA (hides existence per Linux fs/xattr.c).
    assert_eq!(
        store.getxattr_checked(1, unpriv_reg, "trusted.sec", &mut buf),
        Err(XattrError::NoData)
    );
    assert_eq!(
        store.removexattr_checked(1, unpriv_reg, "trusted.sec"),
        Err(XattrError::PermissionDenied)
    );

    // Unprivileged listxattr hides trusted.* while still listing user.*.
    let n_unpriv = store.listxattr_checked(1, unpriv_reg, &mut buf);
    assert_eq!(n_unpriv, Ok(b"user.pub\0".len()));
    assert_eq!(
        buf.get(..b"user.pub\0".len()),
        Some(b"user.pub\0".as_slice())
    );

    // Privileged caller sees both trusted.sec and user.pub.
    let expected_priv = b"trusted.sec\0user.pub\0";
    let n_priv = store.listxattr_checked(1, priv_reg, &mut buf);
    assert_eq!(n_priv, Ok(expected_priv.len()));
    assert_eq!(
        buf.get(..expected_priv.len()),
        Some(expected_priv.as_slice())
    );
    assert_eq!(
        store.getxattr_checked(1, priv_reg, "trusted.sec", &mut buf),
        Ok(2)
    );
    assert_eq!(
        store.removexattr_checked(1, priv_reg, "trusted.sec"),
        Ok(())
    );
}

#[test]
fn user_namespace_restricted_to_regular_files_and_directories() {
    let mut store: XattrStore<16, 4, 64, 64> = XattrStore::new();
    let reg = XattrContext::unprivileged(XattrInodeKind::Regular);
    let dir = XattrContext::unprivileged(XattrInodeKind::Directory);
    let sym = XattrContext::privileged(XattrInodeKind::Symlink);
    let fifo = XattrContext::privileged(XattrInodeKind::Fifo);
    let chr = XattrContext::privileged(XattrInodeKind::CharDevice);

    assert_eq!(store.setxattr_checked(1, reg, "user.k", b"1", 0), Ok(()));
    assert_eq!(store.setxattr_checked(2, dir, "user.k", b"2", 0), Ok(()));

    // Symlink, FIFO, char device rejected even with CAP_SYS_ADMIN for user.*.
    for (ino, ctx) in [(3, sym), (4, fifo), (5, chr)] {
        assert_eq!(
            store.setxattr_checked(ino, ctx, "user.k", b"no", 0),
            Err(XattrError::PermissionDenied)
        );
        let mut buf = [0u8; 16];
        assert_eq!(
            store.getxattr_checked(ino, ctx, "user.k", &mut buf),
            Err(XattrError::NoData)
        );
        assert_eq!(
            store.removexattr_checked(ino, ctx, "user.k"),
            Err(XattrError::PermissionDenied)
        );
    }
}
