// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_drivers_virtio::{
    BLOCK_SECTOR_SIZE, DmaAddr, DmaWindow, FeatureSet, SplitVirtqueue, VIRTIO_BLK_F_BLK_SIZE,
    VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_RO, VIRTIO_CONSOLE_F_SIZE, VIRTIO_DESC_F_INDIRECT,
    VIRTIO_DESC_F_NEXT, VIRTIO_DESC_F_WRITE, VIRTIO_F_VERSION_1, VIRTIO_NET_F_MAC,
    VIRTIO_NET_F_STATUS, VRING_DESC_F_INDIRECT, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE, VirtioBlk,
    VirtioConsole, VirtioDevice, VirtioDeviceKind, VirtioLifecycle, VirtioNet, VirtioPhase,
    VirtioRng, VirtqDesc, VirtqUsedElem, Virtqueue, VringDesc,
};
use ferrux_traits::BlockDevice;
use ferrux_types::Errno;

#[test]
fn lifecycle_and_feature_negotiation_enforce_spec_order() -> Result<(), Errno> {
    let mut lc = VirtioLifecycle::new();
    assert_eq!(lc.phase(), VirtioPhase::Reset);
    assert_eq!(lc.set_driver(), Err(Errno::Einval));

    lc.acknowledge()?;
    lc.set_driver()?;

    let offered = FeatureSet(VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH);
    // Reject unoffered feature bit.
    assert_eq!(
        lc.negotiate_features(offered, FeatureSet(VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_RO)),
        Err(Errno::Einval)
    );
    // Negotiate valid subset without VIRTIO_F_VERSION_1 -> finalize rejects.
    let neg = lc.negotiate_features(offered, FeatureSet(VIRTIO_BLK_F_FLUSH))?;
    assert_eq!(neg, FeatureSet(VIRTIO_BLK_F_FLUSH));
    assert_eq!(lc.set_features_ok(), Err(Errno::Einval));

    lc.reset();
    let neg = lc.init_full(offered, offered)?;
    assert_eq!(neg, offered);
    assert!(lc.is_ready());
    lc.verify_invariants()?;
    Ok(())
}

#[test]
fn virtqueue_bounds_dma_window_cycles_and_ordering() -> Result<(), Errno> {
    assert_eq!(Virtqueue::<0>::new().err(), Some(Errno::Einval));
    assert_eq!(Virtqueue::<3>::new().err(), Some(Errno::Einval));

    let dma = DmaWindow {
        base: DmaAddr(0x10_0000),
        len: 0x4000,
    };
    let mut vq = Virtqueue::<4>::new()?;

    // Outside DMA window rejected.
    let bad_dma = VringDesc {
        addr: DmaAddr(0x20_0000),
        len: 512,
        flags: 0,
        next: 0,
    };
    assert_eq!(vq.set_desc(0, bad_dma, Some(dma)), Err(Errno::Efault));

    // Overflow rejected.
    let overflow = VringDesc {
        addr: DmaAddr(u64::MAX),
        len: 16,
        flags: 0,
        next: 0,
    };
    assert_eq!(vq.set_desc(0, overflow, None), Err(Errno::Eoverflow));

    // NEXT + INDIRECT rejected.
    let bad_flags = VringDesc {
        addr: DmaAddr(0x10_0000),
        len: 16,
        flags: VIRTIO_DESC_F_NEXT | VIRTIO_DESC_F_INDIRECT,
        next: 1,
    };
    assert_eq!(vq.set_desc(0, bad_flags, Some(dma)), Err(Errno::Einval));

    // Next index out of bounds rejected.
    let bad_next = VringDesc {
        addr: DmaAddr(0x10_0000),
        len: 16,
        flags: VIRTIO_DESC_F_NEXT,
        next: 4,
    };
    assert_eq!(vq.set_desc(0, bad_next, Some(dma)), Err(Errno::Erange));

    // Cycle detection (0 -> 1 -> 0).
    vq.set_desc(
        0,
        VringDesc {
            addr: DmaAddr(0x10_0000),
            len: 64,
            flags: VIRTIO_DESC_F_NEXT,
            next: 1,
        },
        Some(dma),
    )?;
    vq.set_desc(
        1,
        VringDesc {
            addr: DmaAddr(0x10_0100),
            len: 64,
            flags: VIRTIO_DESC_F_NEXT,
            next: 0,
        },
        Some(dma),
    )?;
    assert_eq!(vq.validate_chain(0, Some(dma)), Err(Errno::Einval));

    // Write-before-read ordering violation rejected.
    vq.reset();
    vq.set_desc(
        0,
        VringDesc {
            addr: DmaAddr(0x10_0000),
            len: 64,
            flags: VIRTIO_DESC_F_NEXT | VIRTIO_DESC_F_WRITE,
            next: 1,
        },
        Some(dma),
    )?;
    vq.set_desc(
        1,
        VringDesc {
            addr: DmaAddr(0x10_0100),
            len: 64,
            flags: 0,
            next: 0,
        },
        Some(dma),
    )?;
    assert_eq!(vq.validate_chain(0, Some(dma)), Err(Errno::Einval));

    // Valid read -> write chain publish, consume, complete.
    vq.reset();
    vq.set_desc(
        0,
        VringDesc {
            addr: DmaAddr(0x10_0000),
            len: 16,
            flags: VIRTIO_DESC_F_NEXT,
            next: 1,
        },
        Some(dma),
    )?;
    vq.set_desc(
        1,
        VringDesc {
            addr: DmaAddr(0x10_0100),
            len: 512,
            flags: VIRTIO_DESC_F_WRITE,
            next: 0,
        },
        Some(dma),
    )?;
    let summary = vq.validate_chain(0, Some(dma))?;
    assert_eq!(summary.segments, 2);
    assert_eq!(summary.readable_bytes, 16);
    assert_eq!(summary.writable_bytes, 512);

    assert_eq!(vq.push_avail(0, Some(dma))?, 0);
    assert_eq!(vq.in_flight_count(), 2);
    assert_eq!(vq.pop_avail(), Some(0));
    assert_eq!(vq.push_used(0, 513), Err(Errno::Eoverflow));
    assert_eq!(vq.push_used(0, 512)?, 0);
    assert_eq!(vq.in_flight_count(), 0);
    let elem = vq.pop_used().ok_or(Errno::Enoent)?;
    assert_eq!(elem.id, 0);
    assert_eq!(elem.len, 512);
    vq.verify_invariants()?;
    Ok(())
}

#[test]
fn virtio_blk_read_write_flush_and_readonly() -> Result<(), Errno> {
    let mut blk = VirtioBlk::<4, 8>::new(false)?;
    assert_eq!(blk.kind(), VirtioDeviceKind::Blk);

    let mut sector = [0x5au8; BLOCK_SECTOR_SIZE];
    // Reject before DriverOk.
    assert_eq!(blk.write_sectors(0, &sector), Err(Errno::Eagain));

    // Init without FLUSH -> flush returns Enosys.
    blk.init(FeatureSet(VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_BLK_SIZE))?;
    assert_eq!(blk.flush(), Err(Errno::Enosys));

    blk.reset();
    blk.init(blk.offered_features())?;
    assert_eq!(blk.write_sectors(0, &sector)?, BLOCK_SECTOR_SIZE);
    assert!(!blk.is_flushed());
    blk.flush()?;
    assert!(blk.is_flushed());

    let mut out = [0u8; BLOCK_SECTOR_SIZE];
    assert_eq!(blk.read_sectors(0, &mut out)?, BLOCK_SECTOR_SIZE);
    assert_eq!(out, sector);

    // Bounds & alignment checks.
    assert_eq!(blk.read_sectors(8, &mut out), Err(Errno::Erange));
    let mut unaligned = [0u8; 100];
    assert_eq!(blk.read_sectors(0, &mut unaligned), Err(Errno::Einval));
    blk.verify_invariants()?;

    // Read-only device rejects writes with Erofs.
    let mut ro = VirtioBlk::<4, 4>::new(true)?;
    ro.init(ro.offered_features())?;
    sector[0] = 0xaa;
    assert_eq!(ro.write_sectors(0, &sector), Err(Errno::Erofs));
    ro.verify_invariants()?;
    Ok(())
}

#[test]
fn virtio_blk_implements_dyn_block_device_trait() -> Result<(), Errno> {
    let mut blk = VirtioBlk::<4, 8>::new(false)?;
    blk.init(blk.offered_features())?;

    let dev: &mut dyn BlockDevice = &mut blk;
    assert_eq!(dev.sector_size(), 512);
    assert_eq!(dev.capacity_sectors(), 8);

    let pattern = [0xc3u8; BLOCK_SECTOR_SIZE];
    assert_eq!(dev.write_sectors(3, &pattern)?, BLOCK_SECTOR_SIZE);
    dev.flush()?;

    let mut readback = [0u8; BLOCK_SECTOR_SIZE];
    assert_eq!(dev.read_sectors(3, &mut readback)?, BLOCK_SECTOR_SIZE);
    assert_eq!(readback, pattern);

    // Out-of-range and unaligned accesses propagate errors through the trait object.
    assert_eq!(dev.read_sectors(8, &mut readback), Err(Errno::Erange));
    let mut short_buf = [0u8; 128];
    assert_eq!(dev.write_sectors(0, &short_buf), Err(Errno::Einval));
    assert_eq!(dev.read_sectors(0, &mut short_buf), Err(Errno::Einval));

    blk.verify_invariants()?;
    assert!(blk.is_flushed());
    Ok(())
}

#[test]
fn virtio_net_loopback_and_determinism() -> Result<(), Errno> {
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let mut net_a = VirtioNet::<4, 1514>::new(mac)?;
    let mut net_b = VirtioNet::<4, 1514>::new(mac)?;
    assert_eq!(net_a.kind(), VirtioDeviceKind::Net);

    let want = FeatureSet(VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS);
    net_a.init(want)?;
    net_b.init(want)?;

    let frame = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02];
    assert_eq!(net_a.transmit(&frame), Err(Errno::Eio));

    net_a.set_link_up(true);
    net_b.set_link_up(true);
    assert_eq!(net_a.transmit(&frame)?, frame.len());
    assert_eq!(net_b.transmit(&frame)?, frame.len());

    let mut wire = [0u8; 16];
    let n = net_a.drain_tx(&mut wire)?;
    let sent = wire.get(..n).ok_or(Errno::Erange)?;
    assert_eq!(sent, frame);
    net_a.inject_rx(sent)?;
    let mut rx_buf = [0u8; 16];
    let rx_n = net_a.receive(&mut rx_buf)?;
    assert_eq!(rx_buf.get(..rx_n), Some(frame.as_slice()));

    let mut wire_b = [0u8; 16];
    let nb = net_b.drain_tx(&mut wire_b)?;
    let sent_b = wire_b.get(..nb).ok_or(Errno::Erange)?;
    net_b.inject_rx(sent_b)?;
    let mut rx_buf_b = [0u8; 16];
    let _ = net_b.receive(&mut rx_buf_b)?;

    assert_eq!(net_a.state_digest(), net_b.state_digest());
    net_a.verify_invariants()?;
    net_b.verify_invariants()?;
    Ok(())
}

#[test]
fn virtio_rng_is_deterministic_per_seed() -> Result<(), Errno> {
    let mut r1 = VirtioRng::<4>::new(0x1234_5678)?;
    let mut r2 = VirtioRng::<4>::new(0x1234_5678)?;
    let mut r3 = VirtioRng::<4>::new(0xdead_beef)?;
    assert_eq!(r1.kind(), VirtioDeviceKind::Rng);

    let mut b1 = [0u8; 32];
    let mut b2 = [0u8; 32];
    let mut b3 = [0u8; 32];
    assert_eq!(r1.fill_bytes(&mut b1), Err(Errno::Eagain));

    r1.init(r1.offered_features())?;
    r2.init(r2.offered_features())?;
    r3.init(r3.offered_features())?;

    assert_eq!(r1.fill_bytes(&mut b1)?, 32);
    assert_eq!(r2.fill_bytes(&mut b2)?, 32);
    assert_eq!(r3.fill_bytes(&mut b3)?, 32);
    assert_eq!(b1, b2);
    assert_ne!(b1, b3);
    assert_eq!(r1.state_digest(), r2.state_digest());
    assert_ne!(r1.state_digest(), r3.state_digest());
    r1.verify_invariants()?;
    Ok(())
}

#[test]
fn virtio_console_ring_wraparound_and_invariants() -> Result<(), Errno> {
    let mut con = VirtioConsole::<4, 8>::new(80, 24)?;
    assert_eq!(con.kind(), VirtioDeviceKind::Console);
    con.init(FeatureSet(VIRTIO_F_VERSION_1 | VIRTIO_CONSOLE_F_SIZE))?;

    assert_eq!(con.write_tx(b"hello")?, 5);
    assert_eq!(con.tx_pending(), 5);
    let mut out = [0u8; 8];
    assert_eq!(con.drain_tx(&mut out)?, 5);
    assert_eq!(out.get(..5), Some(b"hello".as_slice()));

    // Wrap around the 8-byte ring buffer.
    assert_eq!(con.write_tx(b"abcdef")?, 6);
    assert_eq!(con.drain_tx(&mut out)?, 6);
    assert_eq!(out.get(..6), Some(b"abcdef".as_slice()));

    assert_eq!(con.inject_rx(b"0123456789")?, 8);
    assert_eq!(con.rx_pending(), 8);
    let mut rx = [0u8; 8];
    assert_eq!(con.read_rx(&mut rx)?, 8);
    assert_eq!(&rx, b"01234567");
    assert_eq!(con.rx_pending(), 0);
    con.verify_invariants()?;
    Ok(())
}

#[test]
fn virtqueue_rolls_back_in_flight_on_ebusy_and_validates_indirect_len() -> Result<(), Errno> {
    let dma = DmaWindow {
        base: DmaAddr(0x10_0000),
        len: 0x4000,
    };
    let mut vq = Virtqueue::<4>::new()?;

    // Indirect descriptor table length must be a positive multiple of 16 bytes.
    let bad_indirect = VringDesc {
        addr: DmaAddr(0x10_0000),
        len: 20,
        flags: VIRTIO_DESC_F_INDIRECT,
        next: 0,
    };
    assert_eq!(vq.set_desc(0, bad_indirect, Some(dma)), Err(Errno::Einval));
    let good_indirect = VringDesc {
        addr: DmaAddr(0x10_0000),
        len: 32,
        flags: VIRTIO_DESC_F_INDIRECT,
        next: 0,
    };
    assert_eq!(vq.set_desc(0, good_indirect, Some(dma)), Ok(()));

    // Roll back set_chain_in_flight cleanly when a later descriptor in the chain is already in-flight.
    vq.reset();
    vq.set_desc(
        1,
        VringDesc {
            addr: DmaAddr(0x10_0100),
            len: 64,
            flags: VIRTIO_DESC_F_WRITE,
            next: 0,
        },
        Some(dma),
    )?;
    // Publish descriptor 1 alone so slot 1 is in-flight.
    assert_eq!(vq.push_avail(1, Some(dma))?, 0);
    assert_eq!(vq.in_flight_count(), 1);

    // Program descriptor 0 -> 1 and attempt to publish head 0: must fail EBUSY and leave slot 0 NOT in-flight.
    vq.set_desc(
        0,
        VringDesc {
            addr: DmaAddr(0x10_0000),
            len: 64,
            flags: VIRTIO_DESC_F_NEXT,
            next: 1,
        },
        Some(dma),
    )?;
    assert_eq!(vq.push_avail(0, Some(dma)), Err(Errno::Ebusy));
    assert_eq!(vq.in_flight_count(), 1);
    // Slot 0 must remain modifiable (not leaked as in-flight).
    vq.set_desc(
        0,
        VringDesc {
            addr: DmaAddr(0x10_0200),
            len: 64,
            flags: 0,
            next: 0,
        },
        Some(dma),
    )?;
    vq.verify_invariants()?;
    Ok(())
}

// ============================================================================
// Wire-format transport SplitVirtqueue tests (folded from ferrux-virtio)
// ============================================================================

#[test]
fn desc_and_used_elem_le_roundtrips() -> Result<(), Errno> {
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
    let truncated_desc = encoded.get(..15).ok_or(Errno::Einval)?;
    assert_eq!(VirtqDesc::decode(truncated_desc), Err(Errno::Einval));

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
    let truncated_used = used_bytes.get(..7).ok_or(Errno::Einval)?;
    assert_eq!(VirtqUsedElem::decode(truncated_used), Err(Errno::Einval));
    Ok(())
}

#[test]
fn chained_descriptor_walk_and_cycle_rejection() -> Result<(), Errno> {
    let mut vq: SplitVirtqueue<4> = SplitVirtqueue::new();

    vq.set_desc(
        0,
        VirtqDesc {
            addr: 0x1000,
            len: 512,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        },
    )?;
    vq.set_desc(
        1,
        VirtqDesc {
            addr: 0x2000,
            len: 1024,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        },
    )?;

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
    )?;
    vq.set_desc(
        3,
        VirtqDesc {
            addr: 0x4000,
            len: 64,
            flags: VRING_DESC_F_NEXT,
            next: 2,
        },
    )?;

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
    )?;
    assert_eq!(vq.validate_chain(2), Err(Errno::Einval));
    Ok(())
}

#[test]
fn avail_and_used_ring_wraparound_and_limits() -> Result<(), Errno> {
    let mut vq: SplitVirtqueue<2> = SplitVirtqueue::new();
    vq.set_desc(
        0,
        VirtqDesc {
            addr: 0x1000,
            len: 64,
            flags: 0,
            next: 0,
        },
    )?;
    vq.set_desc(
        1,
        VirtqDesc {
            addr: 0x2000,
            len: 128,
            flags: 0,
            next: 0,
        },
    )?;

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
    Ok(())
}

#[test]
fn deterministic_hash_state_matches_identical_queues() -> Result<(), Errno> {
    let mut a: SplitVirtqueue<4> = SplitVirtqueue::new();
    let mut b: SplitVirtqueue<4> = SplitVirtqueue::new();
    assert_eq!(a.hash_state(), b.hash_state());

    let d = VirtqDesc {
        addr: 0x5000,
        len: 256,
        flags: 0,
        next: 0,
    };
    a.set_desc(0, d)?;
    a.push_avail(0)?;
    assert_ne!(a.hash_state(), b.hash_state());

    b.set_desc(0, d)?;
    b.push_avail(0)?;
    assert_eq!(a.hash_state(), b.hash_state());
    Ok(())
}
