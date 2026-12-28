// SPDX-License-Identifier: GPL-2.0-only
//! Stable list mergesort matching Linux `lib/list_sort.c`.
//!
//! Comparison returns `> 0` when the first node should sort after the second.
//! Equal elements keep their original order.

use crate::errno::Errno;
use crate::list::{ListHead, ListNode, SENTINEL};

fn node_next<T>(nodes: &[ListNode<T>], index: usize) -> Result<usize, Errno> {
    nodes
        .get(index)
        .map(ListNode::next_index)
        .ok_or(Errno::Inval)
}

fn node_prev<T>(nodes: &[ListNode<T>], index: usize) -> Result<usize, Errno> {
    nodes
        .get(index)
        .map(ListNode::prev_index)
        .ok_or(Errno::Inval)
}

fn set_next<T>(nodes: &mut [ListNode<T>], index: usize, next: usize) -> Result<(), Errno> {
    nodes
        .get_mut(index)
        .ok_or(Errno::Inval)?
        .set_next_index(next);
    Ok(())
}

fn set_prev<T>(nodes: &mut [ListNode<T>], index: usize, prev: usize) -> Result<(), Errno> {
    nodes
        .get_mut(index)
        .ok_or(Errno::Inval)?
        .set_prev_index(prev);
    Ok(())
}

fn merge<T, C>(
    nodes: &mut [ListNode<T>],
    mut a: usize,
    mut b: usize,
    cmp: &mut C,
) -> Result<usize, Errno>
where
    C: FnMut(usize, usize) -> i32,
{
    let mut head = SENTINEL;
    let mut tail = SENTINEL;
    loop {
        if cmp(a, b) <= 0 {
            if tail == SENTINEL {
                head = a;
            } else {
                set_next(nodes, tail, a)?;
            }
            tail = a;
            a = node_next(nodes, a)?;
            if a == SENTINEL {
                set_next(nodes, tail, b)?;
                break;
            }
        } else {
            if tail == SENTINEL {
                head = b;
            } else {
                set_next(nodes, tail, b)?;
            }
            tail = b;
            b = node_next(nodes, b)?;
            if b == SENTINEL {
                set_next(nodes, tail, a)?;
                break;
            }
        }
    }
    Ok(head)
}

fn set_head_or_prev<T>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    tail: usize,
    next: usize,
) -> Result<(), Errno> {
    if tail == SENTINEL {
        head.set_next_index(next);
    } else {
        set_next(nodes, tail, next)?;
    }
    if next != SENTINEL {
        set_prev(nodes, next, tail)?;
    }
    Ok(())
}

fn merge_final<T, C>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    mut a: usize,
    mut b: usize,
    cmp: &mut C,
) -> Result<(), Errno>
where
    C: FnMut(usize, usize) -> i32,
{
    let mut tail = SENTINEL;
    loop {
        if cmp(a, b) <= 0 {
            set_head_or_prev(nodes, head, tail, a)?;
            tail = a;
            a = node_next(nodes, a)?;
            if a == SENTINEL {
                break;
            }
        } else {
            set_head_or_prev(nodes, head, tail, b)?;
            tail = b;
            b = node_next(nodes, b)?;
            if b == SENTINEL {
                b = a;
                break;
            }
        }
    }
    set_head_or_prev(nodes, head, tail, b)?;
    while b != SENTINEL {
        set_prev(nodes, b, tail)?;
        tail = b;
        b = node_next(nodes, b)?;
    }
    if tail != SENTINEL {
        set_next(nodes, tail, SENTINEL)?;
    }
    head.set_prev_index(tail);
    Ok(())
}

/// Linux `list_sort`. Empty and single-element lists are left unchanged.
pub fn list_sort<T, C>(
    nodes: &mut [ListNode<T>],
    head: &mut ListHead,
    mut cmp: C,
) -> Result<(), Errno>
where
    C: FnMut(usize, usize) -> i32,
{
    let mut list = head.next_index();
    if list == SENTINEL || list == head.prev_index() {
        return Ok(());
    }

    let mut pending = SENTINEL;
    let mut count = 0usize;
    loop {
        let mut bits = count;
        let mut slot_prev = None;
        while bits & 1 != 0 {
            bits >>= 1;
            let head_at_slot = match slot_prev {
                None => pending,
                Some(node) => node_prev(nodes, node)?,
            };
            slot_prev = Some(head_at_slot);
        }
        if bits != 0 {
            let a = match slot_prev {
                None => pending,
                Some(node) => node_prev(nodes, node)?,
            };
            let b = node_prev(nodes, a)?;
            let merged = merge(nodes, b, a, &mut cmp)?;
            set_prev(nodes, merged, node_prev(nodes, b)?)?;
            match slot_prev {
                None => pending = merged,
                Some(node) => set_prev(nodes, node, merged)?,
            }
        }

        let next = node_next(nodes, list)?;
        set_prev(nodes, list, pending)?;
        pending = list;
        list = next;
        set_next(nodes, pending, SENTINEL)?;
        count += 1;
        if list == SENTINEL {
            break;
        }
    }

    list = pending;
    pending = node_prev(nodes, pending)?;
    loop {
        let next = node_prev(nodes, pending)?;
        if next == SENTINEL {
            break;
        }
        list = merge(nodes, pending, list, &mut cmp)?;
        pending = next;
    }
    merge_final(nodes, head, pending, list, &mut cmp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::list::{list_add_tail, list_count_nodes};

    #[derive(Clone, Copy, Debug)]
    struct El {
        value: i32,
        serial: u32,
    }

    fn build(len: usize, values: &[i32]) -> ([ListNode<El>; 642], ListHead) {
        let mut nodes = core::array::from_fn(|i| {
            ListNode::new(El {
                value: values[i],
                serial: i as u32,
            })
        });
        let mut head = ListHead::new();
        for i in 0..len {
            list_add_tail(&mut nodes, &mut head, i).unwrap();
        }
        (nodes, head)
    }

    fn walk(nodes: &[ListNode<El>], head: ListHead) -> ([usize; 642], usize) {
        let mut out = [0usize; 642];
        let mut len = 0usize;
        let mut cursor = head.next_index();
        while cursor != SENTINEL {
            out[len] = cursor;
            len += 1;
            let next = nodes[cursor].next_index();
            if next != SENTINEL {
                assert_eq!(nodes[next].prev_index(), cursor);
            }
            cursor = next;
        }
        assert_eq!(
            head.prev_index(),
            if len == 0 { SENTINEL } else { out[len - 1] }
        );
        (out, len)
    }

    fn cmp_value(nodes: &[ListNode<El>], a: usize, b: usize) -> i32 {
        nodes[a].value.value - nodes[b].value.value
    }

    #[test]
    fn empty_and_single_are_unchanged() {
        let mut nodes = [ListNode::new(El {
            value: 1,
            serial: 0,
        })];
        let mut head = ListHead::new();
        list_sort(&mut nodes, &mut head, |_, _| 0).unwrap();
        assert!(head.is_empty());
        list_add_tail(&mut nodes, &mut head, 0).unwrap();
        list_sort(&mut nodes, &mut head, |_, _| 0).unwrap();
        assert_eq!(head.first(), Some(0));
        assert_eq!(head.last(), Some(0));
    }

    #[test]
    fn sorts_and_keeps_equal_order() {
        let values = [3, 1, 2, 1, 3, 2];
        let mut nodes: [ListNode<El>; 6] = core::array::from_fn(|i| {
            ListNode::new(El {
                value: values[i],
                serial: i as u32,
            })
        });
        let mut head = ListHead::new();
        for i in 0..6 {
            list_add_tail(&mut nodes, &mut head, i).unwrap();
        }
        let snapshot = nodes.clone();
        list_sort(&mut nodes, &mut head, |a, b| cmp_value(&snapshot, a, b)).unwrap();
        assert_eq!(list_count_nodes(&nodes, head).unwrap(), 6);
        let order = [1usize, 3, 2, 5, 0, 4];
        let mut cursor = head.first();
        for expected in order {
            assert_eq!(cursor, Some(expected));
            cursor = cursor.and_then(|i| {
                let next = nodes[i].next_index();
                if next == SENTINEL { None } else { Some(next) }
            });
        }
    }

    #[test]
    fn long_list_matches_linux_kunit_shape() {
        const LEN: usize = 512 + 128 + 2;
        let mut values = [0i32; 642];
        let mut state = 12345u32;
        for (i, slot) in values.iter_mut().enumerate().take(LEN) {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            *slot = (state as usize % (LEN / 3)) as i32;
            let _ = i;
        }
        let (mut nodes, mut head) = build(LEN, &values);
        let snapshot = nodes.clone();
        list_sort(&mut nodes, &mut head, |a, b| cmp_value(&snapshot, a, b)).unwrap();
        let (order, len) = walk(&nodes, head);
        assert_eq!(len, LEN);
        for i in 0..len - 1 {
            let a = order[i];
            let b = order[i + 1];
            assert!(nodes[a].value.value <= nodes[b].value.value);
            if nodes[a].value.value == nodes[b].value.value {
                assert!(nodes[a].value.serial <= nodes[b].value.serial);
            }
        }
    }
}
