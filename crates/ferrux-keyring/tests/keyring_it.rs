use ferrux_keyring::{
    KEY_GRP_READ, KEY_OTH_VIEW, KEY_POS_ALL, KEY_POS_SEARCH, KEY_USR_ALL, KEY_USR_READ,
    KEY_USR_SEARCH, KEY_USR_SETATTR, KEY_USR_VIEW, KEY_USR_WRITE, KeyCreds, KeyError, KeyPerm,
    KeySerial, KeyType, KeyringTable, MAX_LINKS_PER_KEYRING,
};
use ferrux_types::{Gid, LogicalTick, Uid};

fn owner() -> KeyCreds {
    KeyCreds {
        uid: Uid(1000),
        gid: Gid(1000),
    }
}

fn group_peer() -> KeyCreds {
    KeyCreds {
        uid: Uid(1001),
        gid: Gid(1000),
    }
}

fn other_user() -> KeyCreds {
    KeyCreds {
        uid: Uid(2000),
        gid: Gid(2000),
    }
}

#[test]
fn keyring_linking_recursive_request_and_unlink() {
    let mut tbl: KeyringTable<16> = KeyringTable::new();
    let Ok(kr_perm) = KeyPerm::from_raw(KEY_POS_ALL | KEY_USR_ALL) else {
        return;
    };

    let Ok(root_kr) = tbl.add_key(KeyType::Keyring, "root", &[], None, kr_perm, owner(), None)
    else {
        return;
    };
    let Ok(sub_kr) = tbl.add_key(
        KeyType::Keyring,
        "sub",
        &[],
        Some(root_kr),
        kr_perm,
        owner(),
        None,
    ) else {
        return;
    };
    let Ok(secret) = tbl.add_key(
        KeyType::User,
        "api-token",
        b"ferrux-secret",
        Some(sub_kr),
        kr_perm,
        owner(),
        None,
    ) else {
        return;
    };

    // Unique monotonic serial IDs.
    assert_ne!(root_kr, sub_kr);
    assert_ne!(sub_kr, secret);
    assert_eq!(
        tbl.request_key(KeyType::User, "api-token", root_kr, owner()),
        Ok(secret)
    );

    // Read payload.
    let mut buf = [0u8; 32];
    assert_eq!(tbl.read(secret, &mut buf, owner(), false), Ok(13));
    assert_eq!(buf.get(..13), Some(&b"ferrux-secret"[..]));

    // Update payload.
    assert_eq!(tbl.update(secret, b"rotated", owner(), false), Ok(()));
    assert_eq!(tbl.read(secret, &mut buf, owner(), false), Ok(7));
    assert_eq!(buf.get(..7), Some(&b"rotated"[..]));

    // Read keyring returns little-endian u32 serials.
    let mut kr_buf = [0u8; 8];
    assert_eq!(tbl.read(sub_kr, &mut kr_buf, owner(), false), Ok(4));
    assert_eq!(kr_buf.get(..4), Some(&secret.raw().to_le_bytes()[..]));

    // Unlink removes discovery path without deleting the key itself.
    assert_eq!(tbl.unlink(secret, sub_kr, owner(), false), Ok(()));
    assert_eq!(
        tbl.request_key(KeyType::User, "api-token", root_kr, owner()),
        Err(KeyError::Enokey)
    );
    assert_eq!(
        tbl.unlink(secret, sub_kr, owner(), false),
        Err(KeyError::Enokey)
    );
    assert_eq!(tbl.link(secret, root_kr, owner(), false), Ok(()));
    assert_eq!(
        tbl.request_key(KeyType::User, "api-token", root_kr, owner()),
        Ok(secret)
    );
}

#[test]
fn permission_enforcement_across_pos_usr_grp_oth() {
    let mut tbl: KeyringTable<8> = KeyringTable::new();
    let Ok(perm) = KeyPerm::from_raw(
        KEY_POS_SEARCH | KEY_USR_VIEW | KEY_USR_READ | KEY_USR_WRITE | KEY_GRP_READ | KEY_OTH_VIEW,
    ) else {
        return;
    };
    let Ok(kr_perm) = KeyPerm::from_raw(KEY_POS_ALL | KEY_USR_ALL) else {
        return;
    };

    let Ok(kr) = tbl.add_key(
        KeyType::Keyring,
        "session",
        &[],
        None,
        kr_perm,
        owner(),
        None,
    ) else {
        return;
    };
    let Ok(k) = tbl.add_key(KeyType::User, "cred", b"pw", Some(kr), perm, owner(), None) else {
        return;
    };

    let mut buf = [0u8; 8];
    // Owner can read and write.
    assert_eq!(tbl.read(k, &mut buf, owner(), false), Ok(2));
    assert_eq!(tbl.update(k, b"pw2", owner(), false), Ok(()));

    // Group peer can read, cannot write or revoke.
    assert_eq!(tbl.read(k, &mut buf, group_peer(), false), Ok(3));
    assert_eq!(
        tbl.update(k, b"bad", group_peer(), false),
        Err(KeyError::Eacces)
    );
    assert_eq!(tbl.revoke(k, group_peer(), false), Err(KeyError::Eacces));

    // Other user cannot read or search without possession.
    assert_eq!(
        tbl.read(k, &mut buf, other_user(), false),
        Err(KeyError::Eacces)
    );
    // Other user cannot invalidate without search.
    assert_eq!(
        tbl.invalidate(k, other_user(), false),
        Err(KeyError::Eacces)
    );
    // Invalid raw perm bits rejected.
    assert_eq!(KeyPerm::from_raw(0x8000_0000), Err(KeyError::Einval));
}

#[test]
fn revoke_expiry_and_invalidate_errors() {
    let mut tbl: KeyringTable<8> = KeyringTable::new();
    let Ok(perm) = KeyPerm::from_raw(KEY_POS_ALL | KEY_USR_ALL) else {
        return;
    };
    let Ok(setattr_only) = KeyPerm::from_raw(KEY_USR_SETATTR | KEY_USR_SEARCH) else {
        return;
    };

    let Ok(kr) = tbl.add_key(KeyType::Keyring, "kr", &[], None, perm, owner(), None) else {
        return;
    };
    let Ok(expiring) = tbl.add_key(
        KeyType::User,
        "temp",
        b"v1",
        Some(kr),
        perm,
        owner(),
        Some(LogicalTick(100)),
    ) else {
        return;
    };
    let Ok(revokable) = tbl.add_key(
        KeyType::User,
        "rev",
        b"v2",
        Some(kr),
        setattr_only,
        owner(),
        None,
    ) else {
        return;
    };

    // Valid before expiry.
    tbl.set_tick(LogicalTick(99));
    assert_eq!(
        tbl.request_key(KeyType::User, "temp", kr, owner()),
        Ok(expiring)
    );

    // Expired at tick 100.
    tbl.advance_tick(1);
    let mut buf = [0u8; 8];
    assert_eq!(
        tbl.read(expiring, &mut buf, owner(), false),
        Err(KeyError::Ekeyexpired)
    );
    assert_eq!(
        tbl.update(expiring, b"v2", owner(), false),
        Err(KeyError::Ekeyexpired)
    );
    assert_eq!(
        tbl.request_key(KeyType::User, "temp", kr, owner()),
        Err(KeyError::Ekeyexpired)
    );

    // Revoke via SETATTR permission.
    assert_eq!(tbl.revoke(revokable, owner(), false), Ok(()));
    assert_eq!(
        tbl.read(revokable, &mut buf, owner(), false),
        Err(KeyError::Ekeyrevoked)
    );
    assert_eq!(
        tbl.request_key(KeyType::User, "rev", kr, owner()),
        Err(KeyError::Ekeyrevoked)
    );

    // Invalidate removes key and cleans up links.
    assert_eq!(tbl.invalidate(revokable, owner(), false), Ok(()));
    assert_eq!(
        tbl.read(revokable, &mut buf, owner(), false),
        Err(KeyError::Enokey)
    );
    assert_eq!(
        tbl.request_key(KeyType::User, "rev", kr, owner()),
        Err(KeyError::Enokey)
    );
    assert_eq!(
        tbl.read(KeySerial(999), &mut buf, owner(), false),
        Err(KeyError::Enokey)
    );
}

#[test]
fn capacity_limits_and_deterministic_hash_state() {
    let mut tbl: KeyringTable<3> = KeyringTable::new();
    let Ok(perm) = KeyPerm::from_raw(KEY_POS_ALL | KEY_USR_ALL) else {
        return;
    };

    assert!(
        tbl.add_key(KeyType::User, "k1", b"a", None, perm, owner(), None)
            .is_ok()
    );
    assert!(
        tbl.add_key(KeyType::User, "k2", b"b", None, perm, owner(), None)
            .is_ok()
    );
    assert!(
        tbl.add_key(KeyType::User, "k3", b"c", None, perm, owner(), None)
            .is_ok()
    );
    assert_eq!(
        tbl.add_key(KeyType::User, "k4", b"d", None, perm, owner(), None),
        Err(KeyError::Enospc)
    );

    // Enforce per-keyring link limit.
    let mut link_tbl: KeyringTable<32> = KeyringTable::new();
    let Ok(kr) = link_tbl.add_key(KeyType::Keyring, "full", &[], None, perm, owner(), None) else {
        return;
    };
    for i in 0..MAX_LINKS_PER_KEYRING {
        let desc = format!("k{i}");
        assert!(
            link_tbl
                .add_key(KeyType::User, &desc, b"x", Some(kr), perm, owner(), None)
                .is_ok()
        );
    }
    assert_eq!(
        link_tbl.add_key(
            KeyType::User,
            "overflow",
            b"x",
            Some(kr),
            perm,
            owner(),
            None
        ),
        Err(KeyError::Enospc)
    );

    // Deterministic hash_state matches across identical runs.
    fn trace() -> u64 {
        let mut t: KeyringTable<8> = KeyringTable::new();
        let Ok(p) = KeyPerm::from_raw(KEY_POS_ALL | KEY_USR_ALL) else {
            return 0;
        };
        let Ok(kr) = t.add_key(KeyType::Keyring, "root", &[], None, p, owner(), None) else {
            return 0;
        };
        let _ = t.add_key(
            KeyType::User,
            "tok",
            b"abc",
            Some(kr),
            p,
            owner(),
            Some(LogicalTick(50)),
        );
        t.advance_tick(10);
        t.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}
