// SPDX-License-Identifier: GPL-2.0
//! Heapsort matching Linux `lib/sort.c` `sort` / `sort_r`.
//!
//! Comparison returns a negative value when the left argument is smaller,
//! matching Linux `cmp_int`. The sort is in-place, O(n log n), and not stable.

/// Linux `cmp_int`.
#[must_use]
pub fn cmp_int<T: Ord>(left: &T, right: &T) -> i32 {
    match left.cmp(right) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

/// Linux `sort` with the default element swap.
pub fn sort<T, C>(items: &mut [T], cmp: C)
where
    C: FnMut(&T, &T) -> i32,
{
    sort_r(items, cmp, |slice, i, j| slice.swap(i, j));
}

/// Linux `sort_r`: heapsort with a caller-provided swap.
pub fn sort_r<T, C, S>(items: &mut [T], mut cmp: C, mut swap: S)
where
    C: FnMut(&T, &T) -> i32,
    S: FnMut(&mut [T], usize, usize),
{
    let num = items.len();
    if num < 2 {
        return;
    }
    let mut heap = num;
    let mut start = num / 2;
    while start > 0 {
        start -= 1;
        sift_down(items, start, heap, &mut cmp, &mut swap);
    }
    while heap > 1 {
        heap -= 1;
        swap(items, 0, heap);
        sift_down(items, 0, heap, &mut cmp, &mut swap);
    }
}

fn sift_down<T, C, S>(items: &mut [T], mut root: usize, heap: usize, cmp: &mut C, swap: &mut S)
where
    C: FnMut(&T, &T) -> i32,
    S: FnMut(&mut [T], usize, usize),
{
    loop {
        let left = root.saturating_mul(2).saturating_add(1);
        if left >= heap {
            break;
        }
        let right = left + 1;
        let mut child = left;
        if right < heap {
            let (Some(left_item), Some(right_item)) = (items.get(left), items.get(right)) else {
                break;
            };
            if cmp(left_item, right_item) < 0 {
                child = right;
            }
        }
        let (Some(root_item), Some(child_item)) = (items.get(root), items.get(child)) else {
            break;
        };
        if cmp(root_item, child_item) >= 0 {
            break;
        }
        swap(items, root, child);
        root = child;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmp_u32(left: &u32, right: &u32) -> i32 {
        cmp_int(left, right)
    }

    #[test]
    fn cmp_int_matches_linux_sign() {
        assert_eq!(cmp_int(&1, &2), -1);
        assert_eq!(cmp_int(&2, &2), 0);
        assert_eq!(cmp_int(&3, &2), 1);
    }

    #[test]
    fn sort_orders_reverse_and_duplicates() {
        let mut empty: [u32; 0] = [];
        sort(&mut empty, cmp_u32);
        let mut one = [7u32];
        sort(&mut one, cmp_u32);
        assert_eq!(one, [7]);
        let mut values = [5u32, 1, 4, 1, 3, 9, 0];
        sort(&mut values, cmp_u32);
        assert_eq!(values, [0, 1, 1, 3, 4, 5, 9]);
        let mut sorted = [1u32, 2, 3, 4];
        sort(&mut sorted, cmp_u32);
        assert_eq!(sorted, [1, 2, 3, 4]);
    }

    #[test]
    fn sort_r_uses_custom_swap() {
        let mut values = [3u32, 1, 2];
        let mut swaps = 0usize;
        sort_r(&mut values, cmp_u32, |slice, i, j| {
            swaps += 1;
            slice.swap(i, j);
        });
        assert_eq!(values, [1, 2, 3]);
        assert!(swaps > 0);
    }

    #[test]
    fn reverse_compare_sorts_descending() {
        let mut values = [1u32, 4, 2, 3];
        sort(&mut values, |left, right| cmp_int(right, left));
        assert_eq!(values, [4, 3, 2, 1]);
    }
}
