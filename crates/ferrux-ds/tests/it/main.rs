// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use core::fmt::Write;
use ferrux_ds::{
    ByteReader, ByteRing, ByteWriter, FixedBytes, FixedMap, FixedStr, FixedVec, FullPolicy,
    InlineVec, RingBuf,
};
use ferrux_types::{DeterministicHasher, Errno, HashState, VerifyInvariants};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Key(u32);
impl HashState for Key {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_u32(self.0);
    }
}

#[test]
fn fixed_map_crud_unique_retain_and_invariants() -> Result<(), Errno> {
    let mut map: FixedMap<Key, Key, 3> = FixedMap::new();
    assert_eq!(map.insert_unique(Key(1), Key(10)), Ok(()));
    assert_eq!(map.insert_unique(Key(1), Key(99)), Err(Errno::Eexist));
    assert_eq!(map.insert(Key(1), Key(20)), Ok(Some(Key(10))));
    assert_eq!(map.insert_unique(Key(2), Key(30)), Ok(()));
    assert_eq!(map.insert_unique(Key(3), Key(40)), Ok(()));
    assert_eq!(map.insert_unique(Key(4), Key(50)), Err(Errno::Enospc));
    assert!(map.verify_invariants().is_ok());

    assert_eq!(map.remove(&Key(2)), Some(Key(30)));
    assert_eq!(map.len(), 2);
    map.retain(|k, _| k.0 != 3);
    assert_eq!(map.len(), 1);
    assert_eq!(map.get(&Key(1)), Some(&Key(20)));
    assert!(map.verify_invariants().is_ok());
    assert_ne!(map.state_digest(), 0);
    Ok(())
}

#[test]
fn fixed_vec_and_inline_vec_bounds() -> Result<(), Errno> {
    let mut v: FixedVec<Key, 2> = FixedVec::new();
    v.push(Key(1))?;
    v.push(Key(2))?;
    assert_eq!(v.push(Key(3)), Err(Errno::Enospc));
    assert_eq!(v.pop(), Some(Key(2)));
    assert!(v.verify_invariants().is_ok());

    let mut iv: InlineVec<u32, 3> = InlineVec::new(0);
    iv.push(7)?;
    iv.push(8)?;
    assert_eq!(iv.as_slice(), &[7, 8]);
    iv.truncate(1);
    assert_eq!(iv.as_slice(), &[7]);
    assert!(iv.verify_invariants().is_ok());
    Ok(())
}

#[test]
fn ring_buf_non_power_of_two_wraparound_and_policies() -> Result<(), Errno> {
    // Non-power-of-two capacity 3 tested across many wraparound cycles.
    let mut ring: RingBuf<Key, 3> = RingBuf::new();
    for i in 0u32..50 {
        ring.push(Key(i))?;
        assert_eq!(ring.pop(), Some(Key(i)));
        assert!(ring.verify_invariants().is_ok());
    }

    ring.push(Key(1))?;
    ring.push(Key(2))?;
    ring.push(Key(3))?;
    assert_eq!(
        ring.push_with_policy(Key(4), FullPolicy::Reject),
        Err(Errno::Eagain)
    );
    assert_eq!(
        ring.push_with_policy(Key(4), FullPolicy::OverwriteOldest),
        Ok(Some(Key(1)))
    );
    assert_eq!(ring.dropped(), 1);
    assert_eq!(ring.pop(), Some(Key(2)));
    assert_eq!(ring.pop(), Some(Key(3)));
    assert_eq!(ring.pop(), Some(Key(4)));
    assert!(ring.verify_invariants().is_ok());

    // Capacity 0 rejects cleanly without panicking.
    let mut zero: RingBuf<Key, 0> = RingBuf::new();
    assert_eq!(zero.push(Key(1)), Err(Errno::Eagain));
    assert_eq!(
        zero.push_with_policy(Key(1), FullPolicy::OverwriteOldest),
        Err(Errno::Enospc)
    );
    assert!(zero.verify_invariants().is_ok());
    Ok(())
}

#[test]
fn byte_ring_wraparound_atomic_write_and_peek() -> Result<(), Errno> {
    let mut ring: ByteRing<5> = ByteRing::new();
    assert_eq!(ring.write_all(b"abcdef"), Err(Errno::Eagain));
    assert!(ring.is_empty());
    ring.write_all(b"abc")?;
    let mut tmp = [0u8; 2];
    assert_eq!(ring.peek(&mut tmp), 2);
    assert_eq!(&tmp, b"ab");
    assert_eq!(ring.read(&mut tmp), 2);
    assert_eq!(&tmp, b"ab");
    ring.write_all(b"defg")?;
    assert!(ring.is_full());
    let mut out = [0u8; 5];
    assert_eq!(ring.read(&mut out), 5);
    assert_eq!(&out, b"cdefg");
    assert!(ring.verify_invariants().is_ok());
    Ok(())
}

#[test]
fn fixed_bytes_and_fixed_str_validation() -> Result<(), Errno> {
    let fb = FixedBytes::<4>::from_slice(b"abc")?;
    assert_eq!(fb.as_bytes(), b"abc");
    assert_eq!(
        FixedBytes::<4>::from_slice(b"abcde"),
        Err(Errno::Enametoolong)
    );

    assert_eq!(FixedStr::<16>::from_str_checked("a\0b"), Err(Errno::Einval));
    assert_eq!(
        FixedStr::<16>::from_nonempty_name(b".."),
        Err(Errno::Einval)
    );
    assert_eq!(
        FixedStr::<16>::from_nonempty_name(b"a/b"),
        Err(Errno::Einval)
    );
    let mut s = FixedStr::<16>::from_nonempty_name(b"tty0")?;
    assert!(write!(&mut s, ":ok").is_ok());
    assert_eq!(s.as_str(), "tty0:ok");
    assert!(s.verify_invariants().is_ok());
    Ok(())
}

#[test]
fn byte_reader_and_writer_roundtrip_and_bounds() -> Result<(), Errno> {
    let mut raw = [0u8; 17];
    {
        let mut w = ByteWriter::new(&mut raw);
        w.write_u8(0xAB)?;
        w.write_u16_le(0x1234)?;
        w.write_u16_be(0x5678)?;
        w.write_u32_le(0x89AB_CDEF)?;
        w.write_u64_be(0x0102_0304_0506_0708)?;
        assert_eq!(w.remaining(), 0);
        assert_eq!(w.write_u8(0), Err(Errno::Enospc));
    }
    let mut r = ByteReader::new(&raw);
    assert_eq!(r.read_u8()?, 0xAB);
    assert_eq!(r.read_u16_le()?, 0x1234);
    assert_eq!(r.read_u16_be()?, 0x5678);
    assert_eq!(r.read_u32_le()?, 0x89AB_CDEF);
    assert_eq!(r.read_u64_be()?, 0x0102_0304_0506_0708);
    assert!(r.is_empty());
    assert_eq!(r.read_u8(), Err(Errno::Einval));
    Ok(())
}
