#![forbid(unsafe_code)]

use ferrux_nvme::{
    NVME_ADMIN_IDENTIFY, NVME_CMD_READ, NVME_CMD_WRITE, NVME_CQE_LEN, NVME_SC_SUCCESS,
    NVME_SQE_LEN, NvmeCqe, NvmeQueuePair, NvmeSqe,
};
use ferrux_types::Errno;

#[test]
fn sqe_and_cqe_abi_roundtrip() -> Result<(), Errno> {
    let sqe = NvmeSqe {
        opcode: NVME_CMD_READ,
        flags: 0x02,
        cid: 0x0042,
        nsid: 1,
        rsvd2: 0,
        mptr: 0x1000,
        prp1: 0xDEAD_BEEF_0000_1000,
        prp2: 0xCAFE_BABE_0000_2000,
        cdw10: 0x1111_2222,
        cdw11: 0x3333_4444,
        cdw12: 0x5555_6666,
        cdw13: 0x7777_8888,
        cdw14: 0x9999_AAAA,
        cdw15: 0xBBBB_CCCC,
    };

    let mut sqe_raw = [0u8; NVME_SQE_LEN];
    assert_eq!(sqe.encode(&mut sqe_raw)?, NVME_SQE_LEN);
    assert_eq!(NvmeSqe::decode(&sqe_raw)?, sqe);
    assert_eq!(NvmeSqe::decode(&[0u8; 32]), Err(Errno::Einval));
    assert_eq!(sqe.encode(&mut [0u8; 32]), Err(Errno::Enospc));

    let cqe = NvmeCqe {
        result: 0x1234_5678,
        dw1: 0,
        sq_head: 3,
        sq_id: 1,
        cid: 0x0042,
        status: NvmeCqe::pack_status(0x000A, true),
    };
    assert!(cqe.phase());
    assert_eq!(cqe.status_field(), 0x000A);

    let mut cqe_raw = [0u8; NVME_CQE_LEN];
    assert_eq!(cqe.encode(&mut cqe_raw)?, NVME_CQE_LEN);
    assert_eq!(NvmeCqe::decode(&cqe_raw)?, cqe);
    assert_eq!(NvmeCqe::decode(&[0u8; 8]), Err(Errno::Einval));
    assert_eq!(cqe.encode(&mut [0u8; 8]), Err(Errno::Enospc));

    Ok(())
}

#[test]
fn queue_pair_phase_flip_across_wraparound() -> Result<(), Errno> {
    let mut qp = NvmeQueuePair::<3>::new(1);
    assert!(qp.cq_phase());
    assert!(qp.host_phase());

    // First full pass (depth = 3): phase tag must be true for all 3 completions.
    for i in 0..3u32 {
        let mut sqe = NvmeSqe::ZERO;
        sqe.opcode = NVME_CMD_WRITE;
        sqe.nsid = 1;
        sqe.cdw10 = i;
        let cid = qp.submit(sqe)?;
        let fetched = qp.pop_sqe()?;
        assert_eq!(fetched.cid, cid);
        let cqe = qp.complete(cid, i, NVME_SC_SUCCESS)?;
        assert!(cqe.phase());
    }
    // After 3 completions, cq_tail wrapped to 0 and cq_phase flipped to false.
    assert_eq!(qp.cq_tail(), 0);
    assert!(!qp.cq_phase());
    assert!(qp.host_phase());

    for i in 0..3u32 {
        let polled = qp.poll_cqe()?;
        assert!(polled.phase());
        assert_eq!(polled.result, i);
    }
    // After polling all 3 entries, host_phase flipped to false as well.
    assert_eq!(qp.cq_head(), 0);
    assert!(!qp.host_phase());

    // Second pass: phase tag must be false, and flip back to true on wraparound.
    for i in 3..6u32 {
        let mut sqe = NvmeSqe::ZERO;
        sqe.opcode = NVME_ADMIN_IDENTIFY;
        sqe.cdw10 = i;
        let cid = qp.submit(sqe)?;
        let _ = qp.pop_sqe()?;
        let cqe = qp.complete(cid, i, NVME_SC_SUCCESS)?;
        assert!(!cqe.phase());
        let polled = qp.poll_cqe()?;
        assert!(!polled.phase());
        assert_eq!(polled.result, i);
    }
    assert!(qp.cq_phase());
    assert!(qp.host_phase());
    assert_eq!(qp.in_flight_count(), 0);
    Ok(())
}

#[test]
fn full_queue_eagain_and_cid_tracking() -> Result<(), Errno> {
    let mut qp = NvmeQueuePair::<2>::new(2);
    assert_eq!(qp.pop_sqe(), Err(Errno::Eagain));
    assert_eq!(qp.poll_cqe(), Err(Errno::Eagain));

    let mut s1 = NvmeSqe::ZERO;
    s1.cid = 10;
    let mut s2 = NvmeSqe::ZERO;
    s2.cid = 10;
    assert_eq!(qp.submit(s1)?, 10);
    // Duplicate in-flight CID rejected.
    assert_eq!(qp.submit(s2), Err(Errno::Ebusy));

    s2.cid = 11;
    assert_eq!(qp.submit(s2)?, 11);
    // Full SQ returns EAGAIN.
    let mut s3 = NvmeSqe::ZERO;
    s3.cid = 12;
    assert_eq!(qp.submit(s3), Err(Errno::Eagain));

    // Completing unknown CID rejected.
    assert_eq!(qp.complete(99, 0, NVME_SC_SUCCESS), Err(Errno::Einval));

    // Fill CQ; third completion returns EAGAIN.
    let _ = qp.pop_sqe()?;
    let _ = qp.pop_sqe()?;
    let _ = qp.complete(10, 1, NVME_SC_SUCCESS)?;
    let _ = qp.complete(11, 2, NVME_SC_SUCCESS)?;
    assert_eq!(qp.submit(s3)?, 12);
    let _ = qp.pop_sqe()?;
    assert_eq!(qp.complete(12, 3, NVME_SC_SUCCESS), Err(Errno::Eagain));

    // Drain one CQE so completion 12 succeeds.
    assert_eq!(qp.poll_cqe()?.cid, 10);
    assert_eq!(qp.complete(12, 3, NVME_SC_SUCCESS)?.cid, 12);
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let run = |nsid: u32| -> Result<u64, Errno> {
        let mut qp = NvmeQueuePair::<4>::new(1);
        let mut sqe = NvmeSqe::ZERO;
        sqe.opcode = NVME_CMD_READ;
        sqe.nsid = nsid;
        let cid = qp.submit(sqe)?;
        let _ = qp.pop_sqe()?;
        let _ = qp.complete(cid, 7, NVME_SC_SUCCESS)?;
        Ok(qp.hash_state())
    };

    assert_eq!(run(1)?, run(1)?);
    assert_ne!(run(1)?, run(2)?);
    Ok(())
}
