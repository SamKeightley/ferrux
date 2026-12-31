#![forbid(unsafe_code)]

use ferrux_types::Errno;
use ferrux_virtio_mem::{
    VIRTIO_MEM_REQ_LEN, VIRTIO_MEM_REQ_PLUG, VIRTIO_MEM_REQ_STATE, VIRTIO_MEM_REQ_UNPLUG,
    VIRTIO_MEM_REQ_UNPLUG_ALL, VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_RESP_LEN, VIRTIO_MEM_RESP_NACK,
    VIRTIO_MEM_STATE_MIXED, VIRTIO_MEM_STATE_PLUGGED, VIRTIO_MEM_STATE_UNPLUGGED, VirtioMemReq,
    VirtioMemResp, VirtioMemTracker,
};

const BLOCK_2M: u64 = 2 * 1024 * 1024;
const BASE: u64 = 0x1_0000_0000;

#[test]
fn req_and_resp_roundtrips() -> Result<(), Errno> {
    let req = VirtioMemReq::new(VIRTIO_MEM_REQ_PLUG, BASE + BLOCK_2M, 4);
    let mut req_raw = [0u8; VIRTIO_MEM_REQ_LEN];
    assert_eq!(req.encode(&mut req_raw)?, VIRTIO_MEM_REQ_LEN);
    assert_eq!(VirtioMemReq::decode(&req_raw)?, req);
    assert_eq!(VirtioMemReq::decode(&[0u8; 8]), Err(Errno::Einval));
    assert_eq!(req.encode(&mut [0u8; 8]), Err(Errno::Enospc));

    let resp = VirtioMemResp::new(VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_MIXED);
    let mut resp_raw = [0u8; VIRTIO_MEM_RESP_LEN];
    assert_eq!(resp.encode(&mut resp_raw)?, VIRTIO_MEM_RESP_LEN);
    assert_eq!(VirtioMemResp::decode(&resp_raw)?, resp);
    assert_eq!(VirtioMemResp::decode(&[0u8; 8]), Err(Errno::Einval));
    assert_eq!(resp.encode(&mut [0u8; 8]), Err(Errno::Enospc));
    Ok(())
}

#[test]
fn plug_unplug_state_and_unplug_all_semantics() -> Result<(), Errno> {
    let mut mem = VirtioMemTracker::<8>::new(BASE, BLOCK_2M)?;
    mem.set_requested_size(4 * BLOCK_2M)?;

    // Plug blocks [0, 2).
    let r1 = mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_PLUG, BASE, 2))?;
    assert_eq!(r1.resp_type, VIRTIO_MEM_RESP_ACK);
    assert_eq!(mem.plugged_blocks(), 2);
    assert_eq!(mem.plugged_size()?, 2 * BLOCK_2M);

    // Double plug returns NACK.
    let dup = mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_PLUG, BASE, 1))?;
    assert_eq!(dup.resp_type, VIRTIO_MEM_RESP_NACK);

    // Exceeding requested_size returns NACK.
    let over = mem.handle_req(VirtioMemReq::new(
        VIRTIO_MEM_REQ_PLUG,
        BASE + 2 * BLOCK_2M,
        3,
    ))?;
    assert_eq!(over.resp_type, VIRTIO_MEM_RESP_NACK);

    // State queries: plugged, unplugged, mixed.
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_STATE, BASE, 2))?.state,
        VIRTIO_MEM_STATE_PLUGGED
    );
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(
            VIRTIO_MEM_REQ_STATE,
            BASE + 2 * BLOCK_2M,
            2
        ))?
        .state,
        VIRTIO_MEM_STATE_UNPLUGGED
    );
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_STATE, BASE, 4))?.state,
        VIRTIO_MEM_STATE_MIXED
    );

    // Unplug block 0, then unplug all.
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_UNPLUG, BASE, 1))?
            .resp_type,
        VIRTIO_MEM_RESP_ACK
    );
    assert_eq!(mem.plugged_blocks(), 1);
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_UNPLUG_ALL, 0, 0))?
            .resp_type,
        VIRTIO_MEM_RESP_ACK
    );
    assert_eq!(mem.plugged_blocks(), 0);
    Ok(())
}

#[test]
fn alignment_bounds_and_invalid_requests_rejected() -> Result<(), Errno> {
    assert_eq!(VirtioMemTracker::<4>::new(BASE, 0), Err(Errno::Einval));
    assert_eq!(VirtioMemTracker::<4>::new(BASE, 3), Err(Errno::Einval));
    assert_eq!(
        VirtioMemTracker::<4>::new(BASE + 4096, BLOCK_2M),
        Err(Errno::Einval)
    );

    let mut mem = VirtioMemTracker::<4>::new(BASE, BLOCK_2M)?;
    assert_eq!(mem.set_requested_size(123), Err(Errno::Einval));
    assert_eq!(mem.set_requested_size(5 * BLOCK_2M), Err(Errno::Einval));

    // Unaligned address, zero blocks, out-of-bounds, and unknown request type.
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_PLUG, BASE + 4096, 1)),
        Err(Errno::Einval)
    );
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_PLUG, BASE, 0)),
        Err(Errno::Einval)
    );
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_PLUG, BASE, 5)),
        Err(Errno::Einval)
    );
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_PLUG, BASE - BLOCK_2M, 1)),
        Err(Errno::Einval)
    );
    assert_eq!(
        mem.handle_req(VirtioMemReq::new(99, BASE, 1)),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let run = |nb_blocks: u16| -> Result<u64, Errno> {
        let mut mem = VirtioMemTracker::<8>::new(BASE, BLOCK_2M)?;
        let _ = mem.handle_req(VirtioMemReq::new(VIRTIO_MEM_REQ_PLUG, BASE, nb_blocks))?;
        Ok(mem.hash_state())
    };

    assert_eq!(run(2)?, run(2)?);
    assert_ne!(run(2)?, run(3)?);
    Ok(())
}
