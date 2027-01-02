// SPDX-License-Identifier: GPL-2.0-only

use ferrux_pseudofs::devtmpfs::{
    DEV_CONSOLE, DEV_FULL, DEV_KMSG, DEV_MAX_NODES, DEV_NULL, DEV_PTMX, DEV_RANDOM, DEV_TTY,
    DEV_URANDOM, DEV_ZERO, DevKind, DevNode, DevNum, DevTmpFs,
};
use ferrux_types::{Errno, LogicalTick};

#[test]
fn standard_builtin_devices_present_with_canonical_numbers() {
    let fs = DevTmpFs::new(LogicalTick(1));
    assert_eq!(fs.len(), 9);
    assert!(!fs.is_empty());

    let expected = [
        (b"null".as_slice(), DEV_NULL, 0o666),
        (b"zero".as_slice(), DEV_ZERO, 0o666),
        (b"full".as_slice(), DEV_FULL, 0o666),
        (b"random".as_slice(), DEV_RANDOM, 0o666),
        (b"urandom".as_slice(), DEV_URANDOM, 0o666),
        (b"tty".as_slice(), DEV_TTY, 0o666),
        (b"ptmx".as_slice(), DEV_PTMX, 0o666),
        (b"console".as_slice(), DEV_CONSOLE, 0o600),
        (b"kmsg".as_slice(), DEV_KMSG, 0o644),
    ];

    for (name, rdev, mode) in expected {
        let node = fs.lookup(name);
        assert!(node.is_ok());
        if let Ok(n) = node {
            assert_eq!(n.kind, DevKind::Char);
            assert_eq!(n.rdev, rdev);
            assert_eq!(n.mode, mode);
            assert!(n.builtin);
        }
        let st = fs.stat(name);
        assert!(st.is_ok());
        if let Ok(s) = st {
            assert_eq!(s.rdev, rdev);
            assert_eq!(s.mode, mode);
        }
    }

    let mut nodes = [DevNode {
        id: 0,
        name: ferrux_pseudofs::devtmpfs::DevName::new(b"x").unwrap_or_else(|_| unreachable!()),
        kind: DevKind::Char,
        rdev: DEV_NULL,
        mode: 0,
        builtin: false,
        ctime: LogicalTick(0),
        mtime: LogicalTick(0),
    }; DEV_MAX_NODES];
    assert_eq!(fs.list(&mut nodes), 9);
    assert!(fs.verify_invariants());
}

#[test]
fn null_zero_and_full_io_semantics() {
    let mut fs = DevTmpFs::new(LogicalTick(10));

    // /dev/null: read returns EOF (0), write discards all bytes
    let mut buf = [0xAAu8; 16];
    assert_eq!(fs.read(b"null", &mut buf), Ok(0));
    assert_eq!(buf, [0xAAu8; 16]);
    assert_eq!(fs.write(b"null", b"discard me", LogicalTick(11)), Ok(10));
    assert_eq!(fs.stat(b"null").map(|s| s.mtime), Ok(LogicalTick(11)));

    // /dev/zero: read fills zeroes, write discards all bytes
    assert_eq!(fs.read(b"zero", &mut buf), Ok(16));
    assert_eq!(buf, [0u8; 16]);
    assert_eq!(fs.write(b"zero", b"sink", LogicalTick(12)), Ok(4));
    assert_eq!(fs.stat(b"zero").map(|s| s.mtime), Ok(LogicalTick(12)));

    // /dev/full: read fills zeroes, write returns ENOSPC
    buf.fill(0x55);
    assert_eq!(fs.read(b"full", &mut buf), Ok(16));
    assert_eq!(buf, [0u8; 16]);
    assert_eq!(
        fs.write(b"full", b"overflow", LogicalTick(13)),
        Err(Errno::Enospc)
    );
    assert_eq!(fs.stat(b"full").map(|s| s.mtime), Ok(LogicalTick(10)));

    // Unbacked built-in device returns ENODEV
    assert_eq!(fs.read(b"random", &mut buf), Err(Errno::Enodev));
    assert_eq!(
        fs.write(b"kmsg", b"log", LogicalTick(14)),
        Err(Errno::Enodev)
    );

    assert!(fs.verify_invariants());
}

#[test]
fn mknod_duplicate_eexist_and_unlink_errors() {
    let mut fs = DevTmpFs::new(LogicalTick(1));

    // Duplicate mknod on built-in -> EEXIST
    assert_eq!(
        fs.mknod(b"null", DevKind::Char, DEV_NULL, 0o666, LogicalTick(2)),
        Err(Errno::Eexist)
    );

    // Invalid names -> EINVAL
    assert_eq!(
        fs.mknod(
            b"",
            DevKind::Char,
            DevNum::new(10, 1),
            0o660,
            LogicalTick(2)
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        fs.mknod(
            b"sub/node",
            DevKind::Char,
            DevNum::new(10, 1),
            0o660,
            LogicalTick(2)
        ),
        Err(Errno::Einval)
    );

    // Create custom block device
    let id = fs.mknod(
        b"vda",
        DevKind::Block,
        DevNum::new(254, 0),
        0o660,
        LogicalTick(3),
    );
    assert!(id.is_ok());
    assert_eq!(fs.len(), 10);

    // Duplicate custom mknod -> EEXIST
    assert_eq!(
        fs.mknod(
            b"vda",
            DevKind::Block,
            DevNum::new(254, 0),
            0o660,
            LogicalTick(4)
        ),
        Err(Errno::Eexist)
    );

    // Unlink built-in -> EPERM
    assert_eq!(fs.unlink(b"null"), Err(Errno::Eperm));
    // Unlink missing -> ENOENT
    assert_eq!(fs.unlink(b"does_not_exist"), Err(Errno::Enoent));

    // Unlink custom node succeeds, second unlink returns ENOENT
    assert_eq!(fs.unlink(b"vda"), Ok(()));
    assert_eq!(fs.unlink(b"vda"), Err(Errno::Enoent));
    assert_eq!(fs.lookup(b"vda"), Err(Errno::Enoent));
    assert_eq!(fs.len(), 9);

    assert!(fs.verify_invariants());
}

#[test]
fn hash_state_is_deterministic() {
    let run = || {
        let mut fs = DevTmpFs::new(LogicalTick(1));
        let h0 = fs.hash_state();
        let _ = fs.mknod(
            b"loop0",
            DevKind::Block,
            DevNum::new(7, 0),
            0o660,
            LogicalTick(2),
        );
        let h1 = fs.hash_state();
        let _ = fs.unlink(b"loop0");
        let h2 = fs.hash_state();
        (h0, h1, h2)
    };

    let (a0, a1, a2) = run();
    let (b0, b1, b2) = run();
    assert_eq!((a0, a1, a2), (b0, b1, b2));
    assert_ne!(a0, a1);
    assert_ne!(a1, a2);
    // next_id incremented, so post-unlink digest differs from initial digest
    assert_ne!(a0, a2);
}
