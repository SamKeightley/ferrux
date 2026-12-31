use ferrux_trie::PrefixTrie;
use ferrux_types::Errno;

/// Non-Default Copy type to verify `const { None }` initialization without `Default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Route(u16);

#[test]
fn exact_insert_overwrite_remove() {
    let mut trie: PrefixTrie<Route, 4, 16> = PrefixTrie::new();
    assert!(trie.is_empty());
    assert_eq!(trie.len(), 0);
    assert_eq!(trie.capacity(), 4);

    assert_eq!(trie.insert(b"/api", Route(1)), Ok(()));
    assert_eq!(trie.insert(b"/api/v1", Route(2)), Ok(()));
    assert_eq!(trie.len(), 2);
    assert!(!trie.is_empty());

    assert_eq!(trie.get_exact(b"/api"), Some(Route(1)));
    assert_eq!(trie.get_exact(b"/api/v1"), Some(Route(2)));
    assert_eq!(trie.get_exact(b"/ap"), None);

    // Overwrite existing key in place without consuming extra capacity.
    assert_eq!(trie.insert(b"/api", Route(10)), Ok(()));
    assert_eq!(trie.len(), 2);
    assert_eq!(trie.get_exact(b"/api"), Some(Route(10)));

    assert_eq!(trie.remove(b"/api"), Some(Route(10)));
    assert_eq!(trie.remove(b"/api"), None);
    assert_eq!(trie.len(), 1);
    assert_eq!(trie.get_exact(b"/api"), None);
    assert_eq!(trie.get_exact(b"/api/v1"), Some(Route(2)));
}

#[test]
fn longest_prefix_overlapping_paths() {
    let mut trie: PrefixTrie<Route, 8, 32> = PrefixTrie::new();
    assert_eq!(trie.insert(b"/", Route(1)), Ok(()));
    assert_eq!(trie.insert(b"/var", Route(2)), Ok(()));
    assert_eq!(trie.insert(b"/var/log", Route(3)), Ok(()));
    assert_eq!(trie.insert(b"/var/log/syslog", Route(4)), Ok(()));

    assert_eq!(trie.longest_prefix(b"/etc/hosts"), Some((1, Route(1))));
    assert_eq!(trie.longest_prefix(b"/var/run"), Some((4, Route(2))));
    assert_eq!(trie.longest_prefix(b"/var/log/auth.log"), Some((8, Route(3))));
    assert_eq!(
        trie.longest_prefix(b"/var/log/syslog"),
        Some((15, Route(4)))
    );
    assert_eq!(
        trie.longest_prefix(b"/var/log/syslog.1"),
        Some((15, Route(4)))
    );
    assert_eq!(trie.longest_prefix(b"relative"), None);
}

#[test]
fn empty_key_catch_all_prefix() {
    let mut trie: PrefixTrie<Route, 4, 8> = PrefixTrie::new();
    assert_eq!(trie.insert(b"", Route(99)), Ok(()));
    assert_eq!(trie.insert(b"abc", Route(1)), Ok(()));

    assert_eq!(trie.get_exact(b""), Some(Route(99)));
    assert_eq!(trie.longest_prefix(b""), Some((0, Route(99))));
    assert_eq!(trie.longest_prefix(b"xyz"), Some((0, Route(99))));
    assert_eq!(trie.longest_prefix(b"abcdef"), Some((3, Route(1))));
}

#[test]
fn key_too_long_capacity_atomicity_and_clear() {
    let mut trie: PrefixTrie<Route, 2, 4> = PrefixTrie::new();
    assert_eq!(trie.insert(b"12345", Route(1)), Err(Errno::Einval));
    assert_eq!(trie.get_exact(b"12345"), None);
    assert_eq!(trie.remove(b"12345"), None);
    assert!(trie.is_empty());

    assert_eq!(trie.insert(b"a", Route(1)), Ok(()));
    assert_eq!(trie.insert(b"ab", Route(2)), Ok(()));
    assert_eq!(trie.len(), 2);

    // Full insert fails with Enomem without modifying existing entries.
    assert_eq!(trie.insert(b"abc", Route(3)), Err(Errno::Enomem));
    assert_eq!(trie.len(), 2);
    assert_eq!(trie.get_exact(b"a"), Some(Route(1)));
    assert_eq!(trie.get_exact(b"ab"), Some(Route(2)));
    assert_eq!(trie.get_exact(b"abc"), None);

    // Updating an existing key still works when full.
    assert_eq!(trie.insert(b"ab", Route(22)), Ok(()));
    assert_eq!(trie.get_exact(b"ab"), Some(Route(22)));

    trie.clear();
    assert!(trie.is_empty());
    assert_eq!(trie.len(), 0);
    assert_eq!(trie.longest_prefix(b"abcd"), None);
    assert_eq!(trie.insert(b"abc", Route(3)), Ok(()));
    assert_eq!(trie.get_exact(b"abc"), Some(Route(3)));
}
