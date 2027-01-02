// SPDX-License-Identifier: GPL-2.0-only
//! Min-heap helpers matching Linux `include/linux/min_heap.h`.
//!
//! The heap lives in a caller-owned slice. `less` is the partial order: a
//! min-heap uses ordinary less-than, and a max-heap uses greater-than.

use crate::errno::Errno;

/// Heap over a caller-owned slice, matching Linux `struct min_heap`.
#[derive(Debug)]
pub struct MinHeap<'a, T> {
    data: &'a mut [T],
    nr: usize,
}

impl<'a, T> MinHeap<'a, T> {
    /// Linux `min_heap_init`.
    #[must_use]
    pub fn new(data: &'a mut [T]) -> Self {
        Self { data, nr: 0 }
    }

    /// Current element count.
    #[must_use]
    pub const fn nr(&self) -> usize {
        self.nr
    }

    /// Capacity of the backing slice.
    #[must_use]
    pub fn size(&self) -> usize {
        self.data.len()
    }

    /// Linux `min_heap_peek`.
    #[must_use]
    pub fn peek(&self) -> Option<&T> {
        if self.nr == 0 {
            None
        } else {
            self.data.first()
        }
    }

    /// Linux `min_heap_full`.
    #[must_use]
    pub fn full(&self) -> bool {
        self.nr == self.data.len()
    }

    /// Treat the first `nr` elements as an unheapified array.
    pub fn set_nr(&mut self, nr: usize) -> Result<(), Errno> {
        if nr > self.data.len() {
            return Err(Errno::Inval);
        }
        self.nr = nr;
        Ok(())
    }
}

fn parent(i: usize) -> usize {
    (i - 1) / 2
}

/// Linux `min_heap_sift_down`.
pub fn min_heap_sift_down<T, L>(heap: &mut MinHeap<'_, T>, pos: usize, mut less: L)
where
    L: FnMut(&T, &T) -> bool,
{
    let n = heap.nr;
    if pos >= n {
        return;
    }
    let mut b = pos;
    while let Some(c) = b.checked_mul(2).and_then(|v| v.checked_add(1)) {
        if c >= n {
            break;
        }
        let d = c + 1;
        if d >= n {
            b = c;
            break;
        }
        b = if less(&heap.data[c], &heap.data[d]) {
            c
        } else {
            d
        };
    }
    while b != pos && less(&heap.data[pos], &heap.data[b]) {
        b = parent(b);
    }
    let dest = b;
    while b != pos {
        b = parent(b);
        heap.data.swap(b, dest);
    }
}

/// Linux `min_heap_sift_up`.
pub fn min_heap_sift_up<T, L>(heap: &mut MinHeap<'_, T>, idx: usize, mut less: L)
where
    L: FnMut(&T, &T) -> bool,
{
    if idx >= heap.nr {
        return;
    }
    let mut a = idx;
    while a != 0 {
        let b = parent(a);
        if less(&heap.data[b], &heap.data[a]) {
            break;
        }
        heap.data.swap(a, b);
        a = b;
    }
}

/// Linux `min_heapify_all`.
pub fn min_heapify_all<T, L>(heap: &mut MinHeap<'_, T>, mut less: L)
where
    L: FnMut(&T, &T) -> bool,
{
    if heap.nr < 2 {
        return;
    }
    let mut i = heap.nr / 2;
    while i > 0 {
        i -= 1;
        min_heap_sift_down(heap, i, &mut less);
    }
}

/// Linux `min_heap_pop`. Returns `false` on an empty heap.
pub fn min_heap_pop<T, L>(heap: &mut MinHeap<'_, T>, less: L) -> bool
where
    L: FnMut(&T, &T) -> bool,
{
    if heap.nr == 0 {
        return false;
    }
    heap.nr -= 1;
    if heap.nr != 0 {
        heap.data.swap(0, heap.nr);
        min_heap_sift_down(heap, 0, less);
    }
    true
}

/// Linux `min_heap_pop_push`. Replaces the root and sifts down.
pub fn min_heap_pop_push<T, L>(heap: &mut MinHeap<'_, T>, element: T, less: L)
where
    L: FnMut(&T, &T) -> bool,
{
    if heap.nr == 0 {
        return;
    }
    heap.data[0] = element;
    min_heap_sift_down(heap, 0, less);
}

/// Linux `min_heap_push`. Returns `false` when the heap is full.
pub fn min_heap_push<T, L>(heap: &mut MinHeap<'_, T>, element: T, less: L) -> bool
where
    L: FnMut(&T, &T) -> bool,
{
    if heap.nr >= heap.data.len() {
        return false;
    }
    let pos = heap.nr;
    heap.data[pos] = element;
    heap.nr += 1;
    min_heap_sift_up(heap, pos, less);
    true
}

/// Linux `min_heap_del`. Returns `false` on an empty heap or a bad index.
pub fn min_heap_del<T, L>(heap: &mut MinHeap<'_, T>, idx: usize, mut less: L) -> bool
where
    L: FnMut(&T, &T) -> bool,
{
    if heap.nr == 0 || idx >= heap.nr {
        return false;
    }
    heap.nr -= 1;
    if idx == heap.nr {
        return true;
    }
    heap.data.swap(idx, heap.nr);
    min_heap_sift_up(heap, idx, &mut less);
    min_heap_sift_down(heap, idx, less);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn less_than(lhs: &i32, rhs: &i32) -> bool {
        lhs < rhs
    }

    fn greater_than(lhs: &i32, rhs: &i32) -> bool {
        lhs > rhs
    }

    fn pop_verify(min_heap: bool, heap: &mut MinHeap<'_, i32>) {
        let mut last = *heap.peek().unwrap();
        let less: fn(&i32, &i32) -> bool = if min_heap { less_than } else { greater_than };
        assert!(min_heap_pop(heap, less));
        while heap.nr() > 0 {
            let cur = *heap.peek().unwrap();
            if min_heap {
                assert!(last <= cur);
            } else {
                assert!(last >= cur);
            }
            last = cur;
            assert!(min_heap_pop(heap, less));
        }
    }

    fn lcg(state: &mut u32) -> i32 {
        *state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        *state as i32
    }

    const HEAPIFY_VALUES: [i32; 13] = [
        3, 1, 2, 4, 0x8000000, 0x7FFFFFF, 0, -3, -1, -2, -4, 0x8000000, 0x7FFFFFF,
    ];
    const PUSH_VALUES: [i32; 13] = [
        3,
        1,
        2,
        4,
        0x80000000_u32 as i32,
        0x7FFFFFFF,
        0,
        -3,
        -1,
        -2,
        -4,
        0x80000000_u32 as i32,
        0x7FFFFFFF,
    ];

    #[test]
    fn heapify_all_matches_linux_kunit() {
        for min_heap in [true, false] {
            let mut values = HEAPIFY_VALUES;
            let mut heap = MinHeap::new(&mut values);
            heap.set_nr(HEAPIFY_VALUES.len()).unwrap();
            if min_heap {
                min_heapify_all(&mut heap, less_than);
            } else {
                min_heapify_all(&mut heap, greater_than);
            }
            pop_verify(min_heap, &mut heap);

            let mut values = [0i32; 13];
            let mut state = 1u32;
            for slot in &mut values {
                *slot = lcg(&mut state);
            }
            let mut heap = MinHeap::new(&mut values);
            heap.set_nr(13).unwrap();
            if min_heap {
                min_heapify_all(&mut heap, less_than);
            } else {
                min_heapify_all(&mut heap, greater_than);
            }
            pop_verify(min_heap, &mut heap);
        }
    }

    #[test]
    fn push_matches_linux_kunit() {
        for min_heap in [true, false] {
            let mut values = [0i32; 13];
            let mut heap = MinHeap::new(&mut values);
            for value in PUSH_VALUES {
                if min_heap {
                    assert!(min_heap_push(&mut heap, value, less_than));
                } else {
                    assert!(min_heap_push(&mut heap, value, greater_than));
                }
            }
            pop_verify(min_heap, &mut heap);

            let mut state = 2u32;
            while !heap.full() {
                let temp = lcg(&mut state);
                if min_heap {
                    assert!(min_heap_push(&mut heap, temp, less_than));
                } else {
                    assert!(min_heap_push(&mut heap, temp, greater_than));
                }
            }
            pop_verify(min_heap, &mut heap);
        }
    }

    #[test]
    fn pop_push_matches_linux_kunit() {
        for min_heap in [true, false] {
            let fill = if min_heap {
                0x80000000_u32 as i32
            } else {
                0x7FFFFFFF
            };
            let mut values = [0i32; 13];
            let mut heap = MinHeap::new(&mut values);
            for _ in 0..13 {
                if min_heap {
                    assert!(min_heap_push(&mut heap, fill, less_than));
                } else {
                    assert!(min_heap_push(&mut heap, fill, greater_than));
                }
            }
            for value in PUSH_VALUES {
                if min_heap {
                    min_heap_pop_push(&mut heap, value, less_than);
                } else {
                    min_heap_pop_push(&mut heap, value, greater_than);
                }
            }
            pop_verify(min_heap, &mut heap);

            heap.set_nr(0).unwrap();
            for _ in 0..13 {
                if min_heap {
                    assert!(min_heap_push(&mut heap, fill, less_than));
                } else {
                    assert!(min_heap_push(&mut heap, fill, greater_than));
                }
            }
            let mut state = 3u32;
            for _ in 0..13 {
                let temp = lcg(&mut state);
                if min_heap {
                    min_heap_pop_push(&mut heap, temp, less_than);
                } else {
                    min_heap_pop_push(&mut heap, temp, greater_than);
                }
            }
            pop_verify(min_heap, &mut heap);
        }
    }

    #[test]
    fn del_matches_linux_kunit() {
        for min_heap in [true, false] {
            let mut values = HEAPIFY_VALUES;
            let mut heap = MinHeap::new(&mut values);
            heap.set_nr(HEAPIFY_VALUES.len()).unwrap();
            if min_heap {
                min_heapify_all(&mut heap, less_than);
            } else {
                min_heapify_all(&mut heap, greater_than);
            }
            let mut state = 4u32;
            for _ in 0..HEAPIFY_VALUES.len() / 2 {
                let idx = (lcg(&mut state) as u32 as usize) % heap.nr();
                if min_heap {
                    assert!(min_heap_del(&mut heap, idx, less_than));
                } else {
                    assert!(min_heap_del(&mut heap, idx, greater_than));
                }
            }
            pop_verify(min_heap, &mut heap);
        }
    }

    #[test]
    fn empty_and_full_edges() {
        let mut values = [0i32; 2];
        let mut heap = MinHeap::new(&mut values);
        assert!(heap.peek().is_none());
        assert!(!min_heap_pop(&mut heap, less_than));
        assert!(min_heap_push(&mut heap, 2, less_than));
        assert!(min_heap_push(&mut heap, 1, less_than));
        assert!(heap.full());
        assert!(!min_heap_push(&mut heap, 0, less_than));
        assert_eq!(heap.peek(), Some(&1));
        assert!(!min_heap_del(&mut heap, 2, less_than));
        // Out-of-bounds sift_up / sift_down must be a safe no-op.
        min_heap_sift_up(&mut heap, 2, less_than);
        min_heap_sift_up(&mut heap, usize::MAX, less_than);
        min_heap_sift_down(&mut heap, usize::MAX, less_than);
    }
}
