use ferrux_slotmap::{SlotKey, SlotMap};
use ferrux_types::Errno;

/// Non-Default Copy type to verify `const { None }` initialization works without `Default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Item(u32);

#[test]
fn insert_get_get_mut_and_capacity() {
    let mut map: SlotMap<Item, 3> = SlotMap::new();
    assert!(map.is_empty());
    assert!(!map.is_full());
    assert_eq!(map.len(), 0);
    assert_eq!(map.capacity(), 3);

    let k1 = match map.insert(Item(10)) {
        Ok(k) => k,
        Err(_) => panic!("insert k1"),
    };
    let k2 = match map.insert(Item(20)) {
        Ok(k) => k,
        Err(_) => panic!("insert k2"),
    };
    let k3 = match map.insert(Item(30)) {
        Ok(k) => k,
        Err(_) => panic!("insert k3"),
    };

    assert_eq!(map.len(), 3);
    assert!(map.is_full());
    assert_eq!(map.insert(Item(40)), Err(Errno::Enomem));

    assert_eq!(map.get(k1), Some(&Item(10)));
    assert_eq!(map.get(k2), Some(&Item(20)));
    assert_eq!(map.get(k3), Some(&Item(30)));
    assert!(map.contains_key(k2));

    if let Some(v) = map.get_mut(k2) {
        v.0 = 25;
    } else {
        panic!("expected mutable reference");
    }
    assert_eq!(map.get(k2), Some(&Item(25)));
}

#[test]
fn remove_aba_stale_key_rejection_and_oob() {
    let mut map: SlotMap<Item, 2> = SlotMap::new();
    let k1 = match map.insert(Item(1)) {
        Ok(k) => k,
        Err(_) => panic!("insert k1"),
    };
    let k2 = match map.insert(Item(2)) {
        Ok(k) => k,
        Err(_) => panic!("insert k2"),
    };

    assert_eq!(map.remove(k1), Some(Item(1)));
    assert_eq!(map.len(), 1);
    assert!(!map.is_full());
    assert!(!map.contains_key(k1));
    assert_eq!(map.get(k1), None);
    assert_eq!(map.remove(k1), None);

    // Reusing the freed slot must bump generation and reject the old key.
    let k1_new = match map.insert(Item(100)) {
        Ok(k) => k,
        Err(_) => panic!("re-insert into freed slot"),
    };
    assert_eq!(k1_new.index, k1.index);
    assert_ne!(k1_new.generation, k1.generation);
    assert_eq!(map.get(k1), None);
    assert_eq!(map.remove(k1), None);
    assert_eq!(map.get(k1_new), Some(&Item(100)));
    assert_eq!(map.get(k2), Some(&Item(2)));

    // Out-of-bounds keys are safely rejected.
    let oob = SlotKey {
        index: 99,
        generation: 0,
    };
    assert_eq!(map.get(oob), None);
    assert_eq!(map.get_mut(oob), None);
    assert!(!map.contains_key(oob));
    assert_eq!(map.remove(oob), None);
}

#[test]
fn clear_invalidates_old_keys() {
    let mut map: SlotMap<Item, 3> = SlotMap::new();
    let k1 = match map.insert(Item(7)) {
        Ok(k) => k,
        Err(_) => panic!("insert k1"),
    };
    let k2 = match map.insert(Item(8)) {
        Ok(k) => k,
        Err(_) => panic!("insert k2"),
    };

    map.clear();
    assert!(map.is_empty());
    assert_eq!(map.len(), 0);
    assert_eq!(map.get(k1), None);
    assert_eq!(map.get(k2), None);
    assert!(!map.contains_key(k1));
    assert_eq!(map.remove(k1), None);

    // New inserts after clear get fresh generations.
    let k3 = match map.insert(Item(99)) {
        Ok(k) => k,
        Err(_) => panic!("insert k3"),
    };
    assert_eq!(map.get(k1), None);
    assert_eq!(map.get(k2), None);
    assert_eq!(map.get(k3), Some(&Item(99)));
}

#[test]
fn zero_capacity_edge_case() {
    let mut map: SlotMap<Item, 0> = SlotMap::new();
    assert!(map.is_empty());
    assert!(map.is_full());
    assert_eq!(map.len(), 0);
    assert_eq!(map.capacity(), 0);
    assert_eq!(map.insert(Item(1)), Err(Errno::Enomem));
    let k = SlotKey {
        index: 0,
        generation: 0,
    };
    assert_eq!(map.get(k), None);
    assert_eq!(map.remove(k), None);
    map.clear();
    assert!(map.is_empty());
}