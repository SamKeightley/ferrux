use ferrux_types::Errno;
use ferrux_virtio_vsock::{
    CreditTracker, VIRTIO_VSOCK_HDR_LEN, VirtioVsockHdr, VsockOp, VsockType,
};

#[test]
fn header_roundtrip_and_invalid_fields() {
    let ops = [
        VsockOp::Request,
        VsockOp::Response,
        VsockOp::Rst,
        VsockOp::Shutdown,
        VsockOp::Rw,
        VsockOp::CreditUpdate,
        VsockOp::CreditRequest,
    ];

    for op in ops {
        let hdr = VirtioVsockHdr {
            src_cid: 3,
            dst_cid: 2,
            src_port: 1024,
            dst_port: 5000,
            len: 256,
            sock_type: VsockType::SeqPacket,
            op,
            flags: 1,
            buf_alloc: 65_536,
            fwd_cnt: 4096,
        };
        let mut buf = [0u8; VIRTIO_VSOCK_HDR_LEN];
        assert_eq!(hdr.encode(&mut buf), Ok(VIRTIO_VSOCK_HDR_LEN));
        assert_eq!(VirtioVsockHdr::decode(&buf), Ok(hdr));
    }

    // Truncated buffers rejected with EINVAL.
    let short = [0u8; VIRTIO_VSOCK_HDR_LEN - 1];
    assert_eq!(VirtioVsockHdr::decode(&short), Err(Errno::Einval));
    let mut short_out = [0u8; VIRTIO_VSOCK_HDR_LEN - 1];
    let hdr = VirtioVsockHdr {
        src_cid: 3,
        dst_cid: 2,
        src_port: 1,
        dst_port: 2,
        len: 0,
        sock_type: VsockType::Stream,
        op: VsockOp::Request,
        flags: 0,
        buf_alloc: 4096,
        fwd_cnt: 0,
    };
    assert_eq!(hdr.encode(&mut short_out), Err(Errno::Einval));

    // Invalid sock_type and op rejected with EINVAL.
    let mut raw = [0u8; VIRTIO_VSOCK_HDR_LEN];
    assert_eq!(hdr.encode(&mut raw), Ok(VIRTIO_VSOCK_HDR_LEN));
    if let Some(dst) = raw.get_mut(0x1C..0x1E) {
        dst.copy_from_slice(&99u16.to_le_bytes());
    }
    assert_eq!(VirtioVsockHdr::decode(&raw), Err(Errno::Einval));

    assert_eq!(hdr.encode(&mut raw), Ok(VIRTIO_VSOCK_HDR_LEN));
    if let Some(dst) = raw.get_mut(0x1E..0x20) {
        dst.copy_from_slice(&0u16.to_le_bytes());
    }
    assert_eq!(VirtioVsockHdr::decode(&raw), Err(Errno::Einval));
}

#[test]
fn credit_window_wraparound_and_hash_determinism() {
    let mut c1 = CreditTracker {
        buf_alloc: 1024,
        peer_fwd_cnt: u32::MAX - 255,
        tx_cnt: u32::MAX - 255,
    };
    assert_eq!(c1.free_space(), 1024);

    // Send 512 bytes wrapping tx_cnt past u32::MAX.
    assert_eq!(c1.consume_tx(512), Ok(()));
    assert_eq!(c1.tx_cnt, 256);
    assert_eq!(c1.free_space(), 512);

    // Exceeding remaining credit returns EAGAIN without mutating tx_cnt.
    assert_eq!(c1.consume_tx(513), Err(Errno::Eagain));
    assert_eq!(c1.free_space(), 512);

    // Peer advances fwd_cnt past wrap boundary -> full window restored.
    c1.update_peer_credit(1024, 256);
    assert_eq!(c1.free_space(), 1024);

    let c2 = CreditTracker {
        buf_alloc: 1024,
        peer_fwd_cnt: 256,
        tx_cnt: 256,
    };
    assert_eq!(c1.state_hash(), c2.state_hash());
}
