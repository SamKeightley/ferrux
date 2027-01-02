use ferrux_isolation::ns::{
    CLONE_NEW_ALL, CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID,
    CLONE_NEWTIME, CLONE_NEWUSER, CLONE_NEWUTS, IdMap, IdMapEntry, MAX_NS_DEPTH, NamespaceTable,
    NsId, NsKind, hash_state,
};
use ferrux_types::{DeterministicHasher, Errno, Gid, Uid};

#[test]
fn root_initialization_covers_all_eight_kinds() {
    let (table, root) = NamespaceTable::<16>::with_default_depth().expect("init table");
    assert_eq!(table.active_count(), NsKind::COUNT);
    assert_eq!(table.max_depth(), MAX_NS_DEPTH);
    assert!(table.verify_invariants().is_ok());

    for kind in NsKind::ALL {
        let id = root.get(kind);
        let slot = table.get(id).expect("root slot exists");
        assert_eq!(slot.kind, kind);
        assert_eq!(slot.parent, None);
        assert_eq!(slot.depth, 0);
        assert_eq!(slot.refcount, 1);
    }

    let root_user = root.get(NsKind::User);
    assert_eq!(
        table.map_uid_to_outside(root_user, Uid(1000)),
        Ok(Uid(1000))
    );
    assert_eq!(table.map_gid_to_inside(root_user, Gid(2000)), Ok(Gid(2000)));
}

#[test]
fn unshare_isolates_selected_namespaces_and_updates_owner() {
    let (mut table, root) = NamespaceTable::<32>::with_default_depth().expect("init table");
    let mut child = root;
    table.retain_set(&child).expect("retain child");

    let flags = CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWNET | CLONE_NEWPID;
    table.unshare(&mut child, flags).expect("unshare");
    assert!(table.verify_invariants().is_ok());

    // Isolated kinds receive new IDs with depth 1 and refcount 1.
    for kind in [NsKind::User, NsKind::Uts, NsKind::Net, NsKind::Pid] {
        assert_ne!(child.get(kind), root.get(kind));
        assert_eq!(table.depth(child.get(kind)), Some(1));
        assert_eq!(table.refcount(child.get(kind)), Some(1));
        assert_eq!(table.refcount(root.get(kind)), Some(1));
    }

    // Sibling namespaces created alongside CLONE_NEWUSER are owned by the new user ns.
    let new_user = child.get(NsKind::User);
    assert_eq!(table.get(child.get(NsKind::Net)).unwrap().user_ns, new_user);
    assert_eq!(table.get(child.get(NsKind::Uts)).unwrap().user_ns, new_user);
    assert_eq!(table.get(child.get(NsKind::Pid)).unwrap().user_ns, new_user);

    // Unselected kinds remain shared with root (refcount == 2).
    for kind in [NsKind::Mount, NsKind::Ipc, NsKind::Cgroup, NsKind::Time] {
        assert_eq!(child.get(kind), root.get(kind));
        assert_eq!(table.refcount(root.get(kind)), Some(2));
    }
}

#[test]
fn clone_and_unshare_reject_invalid_flags_atomically() {
    let (mut table, root) = NamespaceTable::<16>::with_default_depth().expect("init table");
    let before = hash_state(&table);
    let mut set = root;

    assert_eq!(table.clone_set(&root, 1 << 63), Err(Errno::Einval));
    assert_eq!(
        table.unshare(&mut set, CLONE_NEWNS | (1 << 40)),
        Err(Errno::Einval)
    );
    assert_eq!(set, root);
    assert_eq!(hash_state(&table), before);
    assert!(table.verify_invariants().is_ok());
}

#[test]
fn nesting_depth_limit_is_enforced_and_atomic() {
    let (mut table, root) = NamespaceTable::<32>::new(2).expect("init table");
    let mut set = root;

    table.unshare(&mut set, CLONE_NEWPID).expect("depth 1");
    assert_eq!(table.depth(set.get(NsKind::Pid)), Some(1));

    table.unshare(&mut set, CLONE_NEWPID).expect("depth 2");
    assert_eq!(table.depth(set.get(NsKind::Pid)), Some(2));

    let before = hash_state(&table);
    let saved = set;
    assert_eq!(table.unshare(&mut set, CLONE_NEWPID), Err(Errno::Eoverflow));
    assert_eq!(set, saved);
    assert_eq!(hash_state(&table), before);
    assert!(table.verify_invariants().is_ok());
}

#[test]
fn table_capacity_exhaustion_rolls_back_cleanly() {
    // Only room for 8 root + 2 extra namespaces.
    let (mut table, root) = NamespaceTable::<10>::with_default_depth().expect("init table");
    let before = hash_state(&table);

    // Asking for 3 new namespaces must fail cleanly without leaking any slot or refcount.
    assert_eq!(
        table.clone_set(&root, CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET),
        Err(Errno::Enospc)
    );
    assert_eq!(table.active_count(), NsKind::COUNT);
    assert_eq!(hash_state(&table), before);
    assert!(table.verify_invariants().is_ok());
}

#[test]
fn setns_validates_type_existence_and_refcount_cleanup() {
    let (mut table, root) = NamespaceTable::<24>::with_default_depth().expect("init table");
    let task_a = table
        .clone_set(&root, CLONE_NEWNET | CLONE_NEWUTS)
        .expect("clone task_a");
    let mut task_b = root;
    table.retain_set(&task_b).expect("retain task_b");

    let net_a = task_a.get(NsKind::Net);
    let uts_a = task_a.get(NsKind::Uts);

    // Unknown namespace ID rejected.
    assert_eq!(table.setns(&mut task_b, NsId(9999), 0), Err(Errno::Enoent));

    // Invalid nstype (not zero and not a single valid flag).
    assert_eq!(
        table.setns(&mut task_b, net_a, CLONE_NEWNET | CLONE_NEWUTS),
        Err(Errno::Einval)
    );
    assert_eq!(table.setns(&mut task_b, net_a, 0x1), Err(Errno::Einval));

    // Mismatched nstype rejected.
    assert_eq!(
        table.setns(&mut task_b, net_a, CLONE_NEWUTS),
        Err(Errno::Einval)
    );

    // Joining with explicit matching flag succeeds and updates refcounts.
    table
        .setns(&mut task_b, net_a, CLONE_NEWNET)
        .expect("setns net");
    assert_eq!(task_b.get(NsKind::Net), net_a);
    assert_eq!(table.refcount(net_a), Some(2));
    assert_eq!(table.refcount(root.get(NsKind::Net)), Some(1));

    // Joining with nstype == 0 auto-detects kind.
    table.setns(&mut task_b, uts_a, 0).expect("setns uts any");
    assert_eq!(task_b.get(NsKind::Uts), uts_a);
    assert_eq!(table.refcount(uts_a), Some(2));

    // Self-join is a no-op.
    table
        .setns(&mut task_b, uts_a, CLONE_NEWUTS)
        .expect("self setns");
    assert_eq!(table.refcount(uts_a), Some(2));

    // Releasing task_a leaves task_b holding net_a and uts_a (refcount 1).
    table.release_set(&task_a).expect("release task_a");
    assert_eq!(table.refcount(net_a), Some(1));
    assert_eq!(table.refcount(uts_a), Some(1));

    // Releasing task_b reclaims both net_a and uts_a.
    table.release_set(&task_b).expect("release task_b");
    assert!(table.get(net_a).is_none());
    assert!(table.get(uts_a).is_none());
    assert_eq!(table.active_count(), NsKind::COUNT);
    assert!(table.verify_invariants().is_ok());

    // Releasing root cleans up all remaining slots.
    table.release_set(&root).expect("release root");
    assert_eq!(table.active_count(), 0);
    assert!(table.verify_invariants().is_ok());
}

#[test]
fn idmap_forward_reverse_and_edge_cases() {
    let mut map: IdMap<4> = IdMap::new();

    // Zero-length extent rejected.
    assert_eq!(IdMapEntry::new(0, 1000, 0), Err(Errno::Einval));
    // Overflowing inside or outside range rejected.
    assert_eq!(IdMapEntry::new(u32::MAX, 0, 2), Err(Errno::Einval));
    assert_eq!(IdMapEntry::new(0, u32::MAX, 2), Err(Errno::Einval));

    // Empty write rejected.
    assert_eq!(map.write_map(&[]), Err(Errno::Einval));

    let e1 = IdMapEntry::new(0, 1000, 10).expect("e1");
    let e_inside_overlap = IdMapEntry::new(9, 2000, 5).expect("inside overlap");
    let e_outside_overlap = IdMapEntry::new(20, 1009, 5).expect("outside overlap");
    let e2 = IdMapEntry::new(10, 2000, 5).expect("e2 adjacent");

    // Overlapping inside or outside ranges rejected atomically.
    assert_eq!(map.write_map(&[e1, e_inside_overlap]), Err(Errno::Einval));
    assert_eq!(map.write_map(&[e1, e_outside_overlap]), Err(Errno::Einval));
    assert!(map.is_empty());
    assert!(!map.is_written());

    // Valid adjacent extents succeed and lock the map (one-shot write).
    map.write_map(&[e1, e2]).expect("write valid map");
    assert_eq!(map.len(), 2);
    assert!(map.is_written());
    assert_eq!(map.write_map(&[e1]), Err(Errno::Eperm));
    assert_eq!(map.push_entry(e2), Err(Errno::Eperm));

    // Forward and reverse boundary translations.
    assert_eq!(map.map_to_outside(0), Ok(1000));
    assert_eq!(map.map_to_outside(9), Ok(1009));
    assert_eq!(map.map_to_outside(10), Ok(2000));
    assert_eq!(map.map_to_outside(14), Ok(2004));
    assert_eq!(map.map_to_outside(15), Err(Errno::Enoent));

    assert_eq!(map.map_to_inside(1000), Ok(0));
    assert_eq!(map.map_to_inside(1009), Ok(9));
    assert_eq!(map.map_to_inside(2000), Ok(10));
    assert_eq!(map.map_to_inside(2004), Ok(14));
    assert_eq!(map.map_to_inside(1500), Err(Errno::Enoent));
    assert_eq!(map.map_to_inside(2005), Err(Errno::Enoent));
}

#[test]
fn user_ns_uid_and_gid_maps_in_table() {
    let (mut table, root) = NamespaceTable::<24>::with_default_depth().expect("init table");
    let child = table
        .clone_set(&root, CLONE_NEWUSER)
        .expect("clone user ns");
    let user_ns = child.get(NsKind::User);

    // Unmapped before writing.
    assert_eq!(
        table.map_uid_to_outside(user_ns, Uid(0)),
        Err(Errno::Enoent)
    );
    assert_eq!(
        table.map_gid_to_inside(user_ns, Gid(1000)),
        Err(Errno::Enoent)
    );

    // Non-user namespace rejected for map operations.
    assert_eq!(
        table.write_uid_map(
            child.get(NsKind::Mount),
            &[IdMapEntry::new(0, 1000, 1).expect("entry")]
        ),
        Err(Errno::Einval)
    );

    table
        .write_uid_map(
            user_ns,
            &[IdMapEntry::new(0, 100_000, 65_536).expect("uid map")],
        )
        .expect("write uid map");
    table
        .write_gid_map(
            user_ns,
            &[IdMapEntry::new(0, 200_000, 65_536).expect("gid map")],
        )
        .expect("write gid map");

    assert_eq!(table.map_uid_to_outside(user_ns, Uid(0)), Ok(Uid(100_000)));
    assert_eq!(
        table.map_uid_to_outside(user_ns, Uid(1000)),
        Ok(Uid(101_000))
    );
    assert_eq!(
        table.map_uid_to_inside(user_ns, Uid(101_000)),
        Ok(Uid(1000))
    );
    assert_eq!(table.map_gid_to_outside(user_ns, Gid(42)), Ok(Gid(200_042)));
    assert_eq!(table.map_gid_to_inside(user_ns, Gid(200_042)), Ok(Gid(42)));
    assert_eq!(
        table.map_uid_to_inside(user_ns, Uid(99_999)),
        Err(Errno::Enoent)
    );
    assert!(table.verify_invariants().is_ok());
}

#[test]
fn hash_state_is_deterministic_across_identical_sequences() {
    let build = || {
        let (mut table, root) = NamespaceTable::<32>::with_default_depth().expect("init");
        let mut s1 = table
            .clone_set(
                &root,
                CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP | CLONE_NEWTIME,
            )
            .expect("clone s1");
        table
            .unshare(&mut s1, CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET)
            .expect("unshare s1");
        let mut h = DeterministicHasher::new();
        table.hash_state(&mut h);
        s1.hash_state(&mut h);
        (hash_state(&table), h.finish())
    };

    let (t1, c1) = build();
    let (t2, c2) = build();
    assert_eq!(t1, t2);
    assert_eq!(c1, c2);

    // Sanity check that CLONE_NEW_ALL covers all eight kinds.
    let mut sum = 0u64;
    for kind in NsKind::ALL {
        assert_eq!(NsKind::from_clone_flag(kind.clone_flag()), Some(kind));
        sum |= kind.clone_flag();
    }
    assert_eq!(sum, CLONE_NEW_ALL);
}

#[test]
fn idmap_rejects_invalid_uid_u32_max_and_enforces_parent_containment() {
    // u32::MAX (INVALID_UID / INVALID_GID) must be rejected in both inside and outside ranges.
    assert_eq!(IdMapEntry::new(u32::MAX, 0, 1), Err(Errno::Einval));
    assert_eq!(IdMapEntry::new(0, u32::MAX, 1), Err(Errno::Einval));
    assert_eq!(IdMapEntry::new(u32::MAX - 1, 0, 2), Err(Errno::Einval));
    assert_eq!(IdMapEntry::new(0, u32::MAX - 1, 2), Err(Errno::Einval));
    // Ending at u32::MAX - 1 is valid.
    assert!(IdMapEntry::new(u32::MAX - 1, 0, 1).is_ok());
    assert!(IdMapEntry::new(0, u32::MAX - 1, 1).is_ok());

    // Parent user_ns containment: grandchild cannot map outside parent's mapped inside extents.
    let (mut table, root) = NamespaceTable::<32>::with_default_depth().expect("init");
    let child_set = table.clone_set(&root, CLONE_NEWUSER).expect("child userns");
    let child_ns = child_set.get(NsKind::User);
    let grandchild_set = table
        .clone_set(&child_set, CLONE_NEWUSER)
        .expect("grandchild userns");
    let grandchild_ns = grandchild_set.get(NsKind::User);

    // Grandchild cannot write map while parent's map is unwritten.
    assert_eq!(
        table.write_uid_map(grandchild_ns, &[IdMapEntry::new(0, 0, 10).unwrap()]),
        Err(Errno::Eperm)
    );
    assert_eq!(
        table.write_gid_map(grandchild_ns, &[IdMapEntry::new(0, 0, 10).unwrap()]),
        Err(Errno::Eperm)
    );

    // Write parent maps covering inside IDs [0, 1000) for UID and [100, 200) for GID.
    table
        .write_uid_map(child_ns, &[IdMapEntry::new(0, 100_000, 1000).unwrap()])
        .expect("parent uid_map");
    table
        .write_gid_map(child_ns, &[IdMapEntry::new(100, 200_000, 100).unwrap()])
        .expect("parent gid_map");

    // Grandchild attempting to map outside parent's inside range fails with EPERM.
    assert_eq!(
        table.write_uid_map(grandchild_ns, &[IdMapEntry::new(0, 500, 600).unwrap()]),
        Err(Errno::Eperm)
    );
    assert_eq!(
        table.write_gid_map(grandchild_ns, &[IdMapEntry::new(0, 99, 10).unwrap()]),
        Err(Errno::Eperm)
    );

    // Grandchild mapping strictly within parent's inside extent succeeds.
    table
        .write_uid_map(grandchild_ns, &[IdMapEntry::new(0, 100, 500).unwrap()])
        .expect("grandchild uid_map");
    table
        .write_gid_map(grandchild_ns, &[IdMapEntry::new(0, 150, 50).unwrap()])
        .expect("grandchild gid_map");
    assert_eq!(
        table.map_uid_to_outside(grandchild_ns, Uid(42)),
        Ok(Uid(142))
    );
    assert_eq!(
        table.map_gid_to_outside(grandchild_ns, Gid(10)),
        Ok(Gid(160))
    );
    assert!(table.verify_invariants().is_ok());
}
