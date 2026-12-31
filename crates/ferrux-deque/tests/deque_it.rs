use ferrux_deque::ArrayDeque;
use ferrux_types::Errno;

#[test]
fn interleaved_front_back_wraparound_and_get() {
    let mut dq = ArrayDeque::<i32, 4>::new();
    assert_eq!(dq.capacity(), 4);
    assert!(dq.is_empty());

    assert_eq!(dq.push_front(2), Ok(()));
    assert_eq!(dq.push_front(1), Ok(()));
    assert_eq!(dq.push_back(3), Ok(()));
    assert_eq!(dq.push_back(4), Ok(()));
    assert!(dq.is_full());
    assert_eq!(dq.push_front(0), Err(Errno::Enomem));
    assert_eq!(dq.push_back(5), Err(Errno::Enomem));

    assert_eq!(dq.front(), Some(&1));
    assert_eq!(dq.back(), Some(&4));
    assert_eq!(dq.get(0), Some(&1));
    assert_eq!(dq.get(1), Some(&2));
    assert_eq!(dq.get(2), Some(&3));
    assert_eq!(dq.get(3), Some(&4));
    assert_eq!(dq.get(4), None);

    assert_eq!(dq.pop_front(), Some(1));
    assert_eq!(dq.pop_back(), Some(4));
    assert_eq!(dq.push_back(40), Ok(()));
    assert_eq!(dq.push_front(10), Ok(()));

    assert_eq!(dq.get(0), Some(&10));
    assert_eq!(dq.get(1), Some(&2));
    assert_eq!(dq.get(2), Some(&3));
    assert_eq!(dq.get(3), Some(&40));

    assert_eq!(dq.pop_back(), Some(40));
    assert_eq!(dq.pop_back(), Some(3));
    assert_eq!(dq.pop_front(), Some(10));
    assert_eq!(dq.pop_front(), Some(2));
    assert!(dq.is_empty());
    assert_eq!(dq.pop_front(), None);
    assert_eq!(dq.pop_back(), None);
    assert_eq!(dq.front(), None);
    assert_eq!(dq.back(), None);
}

#[test]
fn single_zero_capacity_and_clear() {
    let mut one = ArrayDeque::<u8, 1>::new();
    assert_eq!(one.push_back(7), Ok(()));
    assert!(one.is_full());
    assert_eq!(one.push_front(8), Err(Errno::Enomem));
    assert_eq!(one.front(), Some(&7));
    assert_eq!(one.back(), Some(&7));
    one.clear();
    assert!(one.is_empty());
    assert_eq!(one.push_front(9), Ok(()));
    assert_eq!(one.pop_back(), Some(9));

    let mut zero = ArrayDeque::<u8, 0>::new();
    assert!(zero.is_empty());
    assert!(zero.is_full());
    assert_eq!(zero.push_front(1), Err(Errno::Enomem));
    assert_eq!(zero.push_back(1), Err(Errno::Enomem));
    assert_eq!(zero.pop_front(), None);
    assert_eq!(zero.pop_back(), None);
    assert_eq!(zero.get(0), None);
}
