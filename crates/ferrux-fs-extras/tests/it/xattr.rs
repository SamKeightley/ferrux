use ferrux_fs_extras::xattr::{
    XATTR_CREATE, XATTR_REPLACE, XattrError, XattrNamespace, XattrStore, validate_name,
};
use ferrux_types::DeterministicHasher;

#[test]
fn namespace_validation_accepts_known_and_rejects_invalid() {
    assert_eq!(
        validate_name("user.mime_type", 255),
        Ok(XattrNamespace::User)
    );
    assert_eq!(
        validate_name("trusted.overlay.opaque", 255),
        Ok(XattrNamespace::Trusted)
    );
    assert_eq!(
        validate_name("security.selinux", 255),
        Ok(XattrNamespace::Security)
    );
    assert_eq!(
        validate_name("system.posix_acl_access", 255),
        Ok(XattrNamespace::System)
    );

    // Unknown namespace
    assert_eq!(
        validate_name("custom.attr", 255),
        Err(XattrError::InvalidArgument)
    );
    assert_eq!(
        validate_name("no_dot", 255),
        Err(XattrError::InvalidArgument)
    );
    // Empty suffix after namespace prefix
    assert_eq!(
        validate_name("user.", 255),
        Err(XattrError::InvalidArgument)
    );
    assert_eq!(
        validate_name("security.", 255),
        Err(XattrError::InvalidArgument)
    );
    // Embedded NUL byte
    assert_eq!(
        validate_name("user.bad\0name", 255),
        Err(XattrError::InvalidArgument)
    );
    // Name length bound
    assert_eq!(
        validate_name("user.toolong", 8),
        Err(XattrError::NameTooLong)
    );
}

#[test]
fn setxattr_create_replace_and_flag_validation() {
    let mut store: XattrStore<16, 4, 64, 64> = XattrStore::new();

    // Invalid flag combinations
    assert_eq!(
        store.setxattr(1, "user.a", b"v", XATTR_CREATE | XATTR_REPLACE),
        Err(XattrError::InvalidArgument)
    );
    assert_eq!(
        store.setxattr(1, "user.a", b"v", 0x80),
        Err(XattrError::InvalidArgument)
    );

    // Value too long
    let big = [0xAAu8; 65];
    assert_eq!(
        store.setxattr(1, "user.a", &big, 0),
        Err(XattrError::ValueTooLong)
    );

    // XATTR_REPLACE on missing attribute -> ENODATA
    assert_eq!(
        store.setxattr(1, "user.a", b"v1", XATTR_REPLACE),
        Err(XattrError::NoData)
    );
    assert_eq!(XattrError::NoData.errno(), 61);
    assert_eq!(XattrError::NoData.to_kernel_ret(), -61);

    // XATTR_CREATE succeeds once, then fails with EEXIST
    assert_eq!(store.setxattr(1, "user.a", b"v1", XATTR_CREATE), Ok(()));
    assert_eq!(
        store.setxattr(1, "user.a", b"v2", XATTR_CREATE),
        Err(XattrError::Exists)
    );
    assert_eq!(XattrError::Exists.errno(), 17);

    // XATTR_REPLACE succeeds on existing attribute
    assert_eq!(store.setxattr(1, "user.a", b"v2", XATTR_REPLACE), Ok(()));
    let mut buf = [0u8; 16];
    let n = store.getxattr(1, "user.a", &mut buf);
    assert_eq!(n, Ok(2));
    assert_eq!(buf.get(..2), Some(&b"v2"[..]));

    // Default flags (0) overwrite existing attribute
    assert_eq!(store.setxattr(1, "user.a", b"v33", 0), Ok(()));
    let n2 = store.getxattr(1, "user.a", &mut buf);
    assert_eq!(n2, Ok(3));
    assert_eq!(buf.get(..3), Some(&b"v33"[..]));
}

#[test]
fn getxattr_size_query_and_erange_semantics() {
    let mut store: XattrStore<16, 4, 64, 64> = XattrStore::new();
    assert_eq!(store.setxattr(42, "user.tag", b"hello-world", 0), Ok(()));

    // Empty buffer queries required size
    let mut empty: [u8; 0] = [];
    assert_eq!(store.getxattr(42, "user.tag", &mut empty), Ok(11));

    // Non-empty buffer smaller than value returns ERANGE
    let mut small = [0u8; 5];
    assert_eq!(
        store.getxattr(42, "user.tag", &mut small),
        Err(XattrError::Range)
    );
    assert_eq!(XattrError::Range.errno(), 34);

    // Exact-sized buffer succeeds
    let mut exact = [0u8; 11];
    assert_eq!(store.getxattr(42, "user.tag", &mut exact), Ok(11));
    assert_eq!(&exact, b"hello-world");

    // Missing attribute returns ENODATA
    assert_eq!(
        store.getxattr(42, "user.missing", &mut exact),
        Err(XattrError::NoData)
    );
}

#[test]
fn listxattr_nul_delimited_canonical_order_and_erange() {
    let mut store: XattrStore<16, 4, 64, 64> = XattrStore::new();
    assert_eq!(store.setxattr(7, "user.zeta", b"1", 0), Ok(()));
    assert_eq!(store.setxattr(7, "security.cap", b"2", 0), Ok(()));
    assert_eq!(store.setxattr(7, "user.alpha", b"3", 0), Ok(()));
    // Unrelated inode must not appear in inode 7's listing
    assert_eq!(store.setxattr(99, "user.other", b"4", 0), Ok(()));

    let expected = b"security.cap\0user.alpha\0user.zeta\0";

    // Size query
    let mut empty: [u8; 0] = [];
    assert_eq!(store.listxattr(7, &mut empty), Ok(expected.len()));

    // Too small -> ERANGE
    let mut too_small = [0u8; 10];
    assert_eq!(store.listxattr(7, &mut too_small), Err(XattrError::Range));

    // Full listing in canonical sorted order
    let mut buf = [0u8; 64];
    assert_eq!(store.listxattr(7, &mut buf), Ok(expected.len()));
    assert_eq!(buf.get(..expected.len()), Some(&expected[..]));
}

#[test]
fn per_inode_limit_remove_and_inode_cleanup() {
    let mut store: XattrStore<16, 2, 64, 64> = XattrStore::new();

    assert_eq!(store.setxattr(10, "user.k1", b"a", 0), Ok(()));
    assert_eq!(store.setxattr(10, "user.k2", b"b", 0), Ok(()));
    assert_eq!(
        store.setxattr(10, "user.k3", b"c", 0),
        Err(XattrError::NoSpace)
    );
    assert_eq!(store.inode_attr_count(10), 2);

    // Separate inode still has its own budget
    assert_eq!(store.setxattr(11, "user.k1", b"x", 0), Ok(()));
    assert_eq!(store.len(), 3);

    // Removing missing attribute -> ENODATA
    assert_eq!(store.removexattr(10, "user.k3"), Err(XattrError::NoData));

    // Removing one attribute frees a slot on inode 10
    assert_eq!(store.removexattr(10, "user.k1"), Ok(()));
    assert_eq!(store.inode_attr_count(10), 1);
    assert_eq!(store.setxattr(10, "user.k3", b"c", 0), Ok(()));

    // Cleanup inode 10 removes both attributes and leaves inode 11 intact
    assert_eq!(store.remove_inode(10), 2);
    assert_eq!(store.inode_attr_count(10), 0);
    assert_eq!(store.inode_attr_count(11), 1);
    assert_eq!(store.len(), 1);
    assert_eq!(store.remove_inode(10), 0);
}

#[test]
fn hash_state_is_deterministic_across_insertion_orders() {
    let mut s1: XattrStore<16, 4, 64, 64> = XattrStore::new();
    assert_eq!(s1.setxattr(2, "user.b", b"val_b", 0), Ok(()));
    assert_eq!(s1.setxattr(1, "security.a", b"val_a", 0), Ok(()));
    assert_eq!(s1.setxattr(2, "user.a", b"val_2a", 0), Ok(()));

    let mut s2: XattrStore<16, 4, 64, 64> = XattrStore::new();
    assert_eq!(s2.setxattr(2, "user.a", b"val_2a", 0), Ok(()));
    assert_eq!(s2.setxattr(2, "user.b", b"val_b", 0), Ok(()));
    assert_eq!(s2.setxattr(1, "security.a", b"val_a", 0), Ok(()));

    let mut h1 = DeterministicHasher::new();
    s1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    s2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    // Mutating state changes the hash
    assert_eq!(s2.setxattr(1, "security.a", b"changed", 0), Ok(()));
    let mut h3 = DeterministicHasher::new();
    s2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
