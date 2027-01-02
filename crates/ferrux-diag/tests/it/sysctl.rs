// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-sysctl`.

use ferrux_diag::sysctl::{SysctlInput, SysctlKind, SysctlPerm, SysctlTable};
use ferrux_types::Errno;

#[test]
fn defaults_contain_expected_standard_keys() {
    let table = SysctlTable::with_defaults();
    assert_eq!(table.len(), 7);
    assert_eq!(
        table.get(b"kernel.hostname").unwrap().as_str_bytes(),
        Some(b"ferrux".as_slice())
    );
    assert_eq!(
        table.get(b"kernel.domainname").unwrap().as_str_bytes(),
        Some(b"(none)".as_slice())
    );
    assert_eq!(
        table.get(b"kernel.ostype").unwrap().as_str_bytes(),
        Some(b"Linux".as_slice())
    );
    assert_eq!(
        table.get(b"kernel.osrelease").unwrap().as_str_bytes(),
        Some(b"7.4.0-ferrux".as_slice())
    );
    assert_eq!(table.get(b"kernel.pid_max").unwrap().as_int(), Some(32_768));
    assert_eq!(table.get(b"vm.swappiness").unwrap().as_int(), Some(60));
    assert_eq!(
        table.get(b"net.ipv4.ip_forward").unwrap().as_bool(),
        Some(false)
    );
    assert_eq!(table.get(b"does.not.exist"), Err(Errno::Enoent));
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn set_validates_type_bounds_and_read_only() {
    let mut table = SysctlTable::with_defaults();
    let hash_init = table.hash_state();

    // Read-only keys reject writes with EACCES.
    assert_eq!(
        table.set(b"kernel.osrelease", SysctlInput::Str(b"9.9.9")),
        Err(Errno::Eacces)
    );
    assert_eq!(
        table.set(b"kernel.ostype", SysctlInput::Str(b"Other")),
        Err(Errno::Eacces)
    );

    // Out-of-bounds integer -> ERANGE.
    assert_eq!(
        table.set(b"vm.swappiness", SysctlInput::Int(201)),
        Err(Errno::Erange)
    );
    assert_eq!(
        table.set(b"vm.swappiness", SysctlInput::Int(-1)),
        Err(Errno::Erange)
    );
    assert_eq!(
        table.set(b"kernel.pid_max", SysctlInput::Int(100)),
        Err(Errno::Erange)
    );

    // Type mismatch -> EINVAL.
    assert_eq!(
        table.set(b"vm.swappiness", SysctlInput::Bool(true)),
        Err(Errno::Einval)
    );
    assert_eq!(
        table.set(b"net.ipv4.ip_forward", SysctlInput::Int(1)),
        Err(Errno::Einval)
    );

    // Missing key -> ENOENT.
    assert_eq!(
        table.set(b"missing.key", SysctlInput::Int(1)),
        Err(Errno::Enoent)
    );

    // Failed writes leave state hash unchanged.
    assert_eq!(table.hash_state(), hash_init);

    // Valid updates succeed and mutate hash_state.
    assert_eq!(table.set(b"vm.swappiness", SysctlInput::Int(10)), Ok(()));
    assert_eq!(
        table.set(b"net.ipv4.ip_forward", SysctlInput::Bool(true)),
        Ok(())
    );
    assert_eq!(
        table.set(b"kernel.hostname", SysctlInput::Str(b"node-01")),
        Ok(())
    );
    assert_eq!(table.get(b"vm.swappiness").unwrap().as_int(), Some(10));
    assert_eq!(
        table.get(b"net.ipv4.ip_forward").unwrap().as_bool(),
        Some(true)
    );
    assert_eq!(
        table.get(b"kernel.hostname").unwrap().as_str_bytes(),
        Some(b"node-01".as_slice())
    );
    assert_ne!(table.hash_state(), hash_init);
    assert_eq!(table.verify_invariants(), Ok(()));
}

#[test]
fn list_prefix_returns_sorted_keys_and_capacity_is_enforced() {
    let table = SysctlTable::with_defaults();
    let mut out: [&[u8]; 8] = [&[]; 8];

    let count = table.list_prefix(b"kernel.", &mut out);
    assert_eq!(count, 5);
    assert_eq!(
        out.get(..count),
        Some(
            &[
                b"kernel.domainname".as_slice(),
                b"kernel.hostname".as_slice(),
                b"kernel.osrelease".as_slice(),
                b"kernel.ostype".as_slice(),
                b"kernel.pid_max".as_slice(),
            ][..]
        )
    );

    let net_count = table.list_prefix(b"net.", &mut out);
    assert_eq!(net_count, 1);
    assert_eq!(
        out.first().copied(),
        Some(b"net.ipv4.ip_forward".as_slice())
    );

    // Bounded caller buffer truncates cleanly.
    let mut small: [&[u8]; 2] = [&[]; 2];
    assert_eq!(table.list_prefix(b"kernel.", &mut small), 2);
    assert_eq!(
        small,
        [
            b"kernel.domainname".as_slice(),
            b"kernel.hostname".as_slice()
        ]
    );

    // Small custom registry verifies ENOSPC, EEXIST, and string max_len ERANGE.
    let mut reg: SysctlTable<2> = SysctlTable::empty();
    assert_eq!(
        reg.register(
            b"a.str",
            SysctlKind::String { max_len: 4 },
            SysctlPerm::ReadWrite,
            SysctlInput::Str(b"ok"),
        ),
        Ok(())
    );
    assert_eq!(
        reg.set(b"a.str", SysctlInput::Str(b"too-long")),
        Err(Errno::Erange)
    );
    assert_eq!(
        reg.register(
            b"a.str",
            SysctlKind::Bool,
            SysctlPerm::ReadWrite,
            SysctlInput::Bool(false),
        ),
        Err(Errno::Eexist)
    );
    assert_eq!(
        reg.register(
            b"b.flag",
            SysctlKind::Bool,
            SysctlPerm::ReadWrite,
            SysctlInput::Bool(true),
        ),
        Ok(())
    );
    assert_eq!(
        reg.register(
            b"c.full",
            SysctlKind::Bool,
            SysctlPerm::ReadWrite,
            SysctlInput::Bool(false),
        ),
        Err(Errno::Enospc)
    );
    assert_eq!(reg.verify_invariants(), Ok(()));
}

#[test]
fn deterministic_hash_independent_of_registration_order() {
    let mut t1: SysctlTable<4> = SysctlTable::empty();
    t1.register(
        b"z.key",
        SysctlKind::Int { min: 0, max: 10 },
        SysctlPerm::ReadWrite,
        SysctlInput::Int(7),
    )
    .unwrap();
    t1.register(
        b"a.key",
        SysctlKind::Bool,
        SysctlPerm::ReadOnly,
        SysctlInput::Bool(true),
    )
    .unwrap();

    let mut t2: SysctlTable<4> = SysctlTable::empty();
    t2.register(
        b"a.key",
        SysctlKind::Bool,
        SysctlPerm::ReadOnly,
        SysctlInput::Bool(true),
    )
    .unwrap();
    t2.register(
        b"z.key",
        SysctlKind::Int { min: 0, max: 10 },
        SysctlPerm::ReadWrite,
        SysctlInput::Int(7),
    )
    .unwrap();

    assert_eq!(t1.hash_state(), t2.hash_state());
}
