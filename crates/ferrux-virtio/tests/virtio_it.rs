use ferrux_types::Errno;
use ferrux_virtio::{
    SplitVirtqueue, VRING_DESC_F_INDIRECT, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE, VirtqDesc,
    VirtqUsedElem,
};

#[test]
fn desc_and_used_elem_le_roundtrips() {
    let desc = VirtqDesc {
        addr: 0x0000_0001_2345_6789,
        len: 4096,
        flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
        next: 7,
    };
    let encoded = desc.encode();
    assert_eq!(encoded.len(), 16);
    assert_eq!(VirtqDesc::decode(&encoded), Ok(desc));
    assert!(desc.has_next());
    assert!(desc.is_write());
    assert!(!desc.is_indirect());
    assert_eq!(VirtqDesc::decode(&encoded[..15]), Err(Errno::Einval));

    let indirect = VirtqDesc {
        addr: 0x2000,
        len: 32,
        flags: VRING_DESC_F_INDIRECT,
        next: 0,
    };
    assert!(indirect.is_indirect());

    let used = VirtqUsedElem { id: 3, len: 512 };
    let used_bytes = used.encode();
    assert_eq!(used_bytes.len(), 8);
    assert_eq!(VirtqUsedElem::decode(&used_bytes), Ok(used));
    assert_eq!(VirtqUsedElem::decode(&used_bytes[..7]), Err(Errno::Einval));
}

#[test]
fn chained_descriptor_walk_and_cycle_rejection() {
    let mut vq: SplitVirtqueue<4> = SplitVirtqueue::new();

    vq.set_desc(
        0,
        VirtqDesc {
            addr: 0x1000,
            len: 512,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        },
    )
    .unwrap();
    vq.set_desc(
        1,
        VirtqDesc {
            addr: 0x2000,
            len: 1024,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        },
    )
    .unwrap();

    assert_eq!(vq.validate_chain(0), Ok((2, 1536)));
    assert_eq!(vq.validate_chain(4), Err(Errno::Einval));

    // Create a 2-node cycle: 2 -> 3 -> 2.
    vq.set_desc(
        2,
        VirtqDesc {
            addr: 0x3000,
            len: 64,
            flags: VRING_DESC_F_NEXT,
            next: 3,
        },
    )
    .unwrap();
    vq.set_desc(
        3,
        VirtqDesc {
            addr: 0x4000,
            len: 64,
            flags: VRING_DESC_F_NEXT,
            next: 2,
        },
    )
    .unwrap();

    assert_eq!(vq.validate_chain(2), Err(Errno::Einval));
    assert_eq!(vq.push_avail(2), Err(Errno::Einval));

    // Out-of-bounds `next` pointer rejected.
    vq.set_desc(
        2,
        VirtqDesc {
            addr: 0x3000,
            len: 64,
            flags: VRING_DESC_F_NEXT,
            next: 9,
        },
    )
    .unwrap();
    assert_eq!(vq.validate_chain(2), Err(Errno::Einval));
}

#[test]
fn avail_and_used_ring_wraparound_and_limits() {
    let mut vq: SplitVirtqueue<2> = SplitVirtqueue::new();
    vq.set_desc(
        0,
        VirtqDesc {
            addr: 0x1000,
            len: 64,
            flags: 0,
            next: 0,
        },
    )
    .unwrap();
    vq.set_desc(
        1,
        VirtqDesc {
            addr: 0x2000,
            len: 128,
            flags: 0,
            next: 0,
        },
    )
    .unwrap();

    assert_eq!(vq.pop_avail(), Err(Errno::Eagain));
    assert_eq!(vq.pop_used(), Err(Errno::Eagain));

    // Fill, overflow (ENOSPC), drain, and wrap around multiple times.
    for _ in 0..3 {
        assert_eq!(vq.push_avail(0), Ok(()));
        assert_eq!(vq.push_avail(1), Ok(()));
        assert_eq!(vq.push_avail(0), Err(Errno::Enospc));
        assert_eq!(vq.pop_avail(), Ok(0));
        assert_eq!(vq.pop_avail(), Ok(1));
        assert_eq!(vq.pop_avail(), Err(Errno::Eagain));

        assert_eq!(vq.push_used(VirtqUsedElem { id: 0, len: 64 }), Ok(()));
        assert_eq!(vq.push_used(VirtqUsedElem { id: 1, len: 128 }), Ok(()));
        assert_eq!(
            vq.push_used(VirtqUsedElem { id: 0, len: 0 }),
            Err(Errno::Enospc)
        );
        assert_eq!(vq.pop_used(), Ok(VirtqUsedElem { id: 0, len: 64 }));
        assert_eq!(vq.pop_used(), Ok(VirtqUsedElem { id: 1, len: 128 }));
        assert_eq!(vq.pop_used(), Err(Errno::Eagain));
    }

    // Invalid used element id rejected.
    assert_eq!(
        vq.push_used(VirtqUsedElem { id: 2, len: 0 }),
        Err(Errno::Einval)
    );
}

#[test]
fn deterministic_hash_state_matches_identical_queues() {
    let mut a: SplitVirtqueue<4> = SplitVirtqueue::new();
    let mut b: SplitVirtqueue<4> = SplitVirtqueue::new();
    assert_eq!(a.hash_state(), b.hash_state());

    let d = VirtqDesc {
        addr: 0x5000,
        len: 256,
        flags: 0,
        next: 0,
    };
    a.set_desc(0, d).unwrap();
    a.push_avail(0).unwrap();
    assert_ne!(a.hash_state(), b.hash_state());

    b.set_desc(0, d).unwrap();
    b.push_avail(0).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
}
