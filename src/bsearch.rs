// SPDX-License-Identifier: GPL-2.0-only
//! Binary search matching Linux `lib/bsearch.c` and `__inline_bsearch`.
//!
//! The array must already be sorted in ascending order under `cmp`. The key
//! need not have the same type as the elements. Comparison returns a negative
//! value when the key is smaller than the pivot, matching Linux `cmp_func_t`.

/// Linux `bsearch`. Returns the matching index, or `None` when the key is absent.
#[must_use]
pub fn bsearch<K, T, C>(key: &K, items: &[T], mut cmp: C) -> Option<usize>
where
    C: FnMut(&K, &T) -> i32,
{
    let mut base = 0usize;
    let mut num = items.len();
    while num > 0 {
        let pivot = base + (num >> 1);
        let result = cmp(key, &items[pivot]);
        if result == 0 {
            return Some(pivot);
        }
        if result > 0 {
            base = pivot + 1;
            num -= 1;
        }
        num >>= 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sort::cmp_int;

    fn cmp_u32(key: &u32, item: &u32) -> i32 {
        cmp_int(key, item)
    }

    fn linux_bsearch(key: u32, items: &[u32]) -> Option<usize> {
        let mut base = 0usize;
        let mut num = items.len();
        while num > 0 {
            let pivot = base + (num >> 1);
            let result = cmp_u32(&key, &items[pivot]);
            if result == 0 {
                return Some(pivot);
            }
            if result > 0 {
                base = pivot + 1;
                num -= 1;
            }
            num >>= 1;
        }
        None
    }

    #[test]
    fn empty_and_single_element() {
        assert_eq!(bsearch(&1, &[] as &[u32], cmp_u32), None);
        assert_eq!(bsearch(&7, &[7], cmp_u32), Some(0));
        assert_eq!(bsearch(&6, &[7], cmp_u32), None);
        assert_eq!(bsearch(&8, &[7], cmp_u32), None);
    }

    #[test]
    fn finds_every_sorted_value() {
        let items = [0u32, 1, 1, 3, 4, 5, 9];
        for value in items {
            let found = bsearch(&value, &items, cmp_u32);
            assert_eq!(found, linux_bsearch(value, &items));
            assert_eq!(items[found.unwrap()], value);
        }
        assert_eq!(bsearch(&2, &items, cmp_u32), None);
        assert_eq!(bsearch(&8, &items, cmp_u32), None);
        assert_eq!(bsearch(&10, &items, cmp_u32), None);
    }

    #[test]
    fn matches_linux_pivot_walk() {
        for len in 0..32 {
            let items: [u32; 32] = core::array::from_fn(|i| (i as u32) * 2);
            let slice = &items[..len];
            for key in 0..70 {
                assert_eq!(bsearch(&key, slice, cmp_u32), linux_bsearch(key, slice));
            }
        }
    }

    #[test]
    fn key_may_differ_from_element_type() {
        #[derive(Clone, Copy)]
        struct Entry {
            id: u32,
            name: &'static str,
        }
        let table = [
            Entry { id: 2, name: "two" },
            Entry {
                id: 5,
                name: "five",
            },
            Entry {
                id: 9,
                name: "nine",
            },
        ];
        let found = bsearch(&5, &table, |key, item| cmp_int(key, &item.id));
        assert_eq!(found, Some(1));
        assert_eq!(table[found.unwrap()].name, "five");
        assert_eq!(
            bsearch(&4, &table, |key, item| cmp_int(key, &item.id)),
            None
        );
    }
}
