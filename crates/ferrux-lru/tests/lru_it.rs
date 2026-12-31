use ferrux_lru::LruCache;

#[test]
fn eviction_order_get_promotion_and_peek() {
    let mut cache: LruCache<u32, u32, 3> = LruCache::new();
    assert!(cache.is_empty());
    assert!(!cache.is_full());
    assert_eq!(cache.capacity(), 3);

    assert_eq!(cache.put(1, 10), None);
    assert_eq!(cache.put(2, 20), None);
    assert_eq!(cache.put(3, 30), None);
    assert!(cache.is_full());
    assert_eq!(cache.len(), 3);

    // peek() must not reorder.
    assert_eq!(cache.peek(&1), Some(&10));
    assert_eq!(cache.put(4, 40), Some((1, 10)));

    // get() promotes key 2 to MRU so key 3 becomes LRU.
    assert_eq!(cache.get(&2), Some(&20));
    assert_eq!(cache.put(5, 50), Some((3, 30)));

    assert_eq!(cache.peek(&2), Some(&20));
    assert_eq!(cache.peek(&4), Some(&40));
    assert_eq!(cache.peek(&5), Some(&50));
    assert_eq!(cache.peek(&3), None);
}

#[test]
fn overwrite_existing_promotes_without_evicting() {
    let mut cache: LruCache<u32, u32, 2> = LruCache::new();
    assert_eq!(cache.put(1, 10), None);
    assert_eq!(cache.put(2, 20), None);
    assert_eq!(cache.put(1, 100), None);
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.peek(&1), Some(&100));
    // Key 2 is now LRU.
    assert_eq!(cache.put(3, 30), Some((2, 20)));
}

#[test]
fn remove_middle_head_tail_and_clear() {
    let mut cache: LruCache<u32, u32, 4> = LruCache::new();
    cache.put(1, 10);
    cache.put(2, 20);
    cache.put(3, 30);
    cache.put(4, 40);
    // Order MRU->LRU: 4, 3, 2, 1

    // Remove middle.
    assert_eq!(cache.remove(&3), Some(30));
    assert_eq!(cache.len(), 3);
    // Remove head (MRU).
    assert_eq!(cache.remove(&4), Some(40));
    assert_eq!(cache.len(), 2);
    // Remove tail (LRU).
    assert_eq!(cache.remove(&1), Some(10));
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.remove(&99), None);
    assert_eq!(cache.peek(&2), Some(&20));

    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.peek(&2), None);
}

#[test]
fn single_element_and_zero_capacity_edge_cases() {
    let mut one: LruCache<u8, u8, 1> = LruCache::new();
    assert_eq!(one.put(1, 10), None);
    assert!(one.is_full());
    assert_eq!(one.put(2, 20), Some((1, 10)));
    assert_eq!(one.get(&2), Some(&20));
    assert_eq!(one.remove(&2), Some(20));
    assert!(one.is_empty());

    let mut zero: LruCache<u8, u8, 0> = LruCache::new();
    assert!(zero.is_empty() && zero.is_full());
    assert_eq!(zero.put(7, 70), Some((7, 70)));
    assert_eq!(zero.get(&7), None);
}