use ferrux_types::Errno;
use ferrux_virtio_video::{
    StreamState, VIRTIO_VIDEO_CMD_GET_PARAMS, VIRTIO_VIDEO_CMD_HDR_SIZE,
    VIRTIO_VIDEO_CMD_QUERY_CAPABILITY, VIRTIO_VIDEO_CMD_RESOURCE_CREATE,
    VIRTIO_VIDEO_CMD_RESOURCE_DESTROY_ALL, VIRTIO_VIDEO_CMD_RESOURCE_QUEUE,
    VIRTIO_VIDEO_CMD_SET_PARAMS, VIRTIO_VIDEO_CMD_STREAM_CREATE, VIRTIO_VIDEO_CMD_STREAM_DESTROY,
    VIRTIO_VIDEO_CMD_STREAM_DRAIN, VIRTIO_VIDEO_RESP_ERR_INVALID_PARAMETER,
    VIRTIO_VIDEO_RESP_ERR_INVALID_STREAM_ID, VIRTIO_VIDEO_RESP_OK_NODATA, VideoStreamTable,
    VirtioVideoCmdHdr,
};

#[test]
fn header_roundtrip_and_constants() {
    let cmds = [
        VIRTIO_VIDEO_CMD_QUERY_CAPABILITY,
        VIRTIO_VIDEO_CMD_STREAM_CREATE,
        VIRTIO_VIDEO_CMD_STREAM_DESTROY,
        VIRTIO_VIDEO_CMD_STREAM_DRAIN,
        VIRTIO_VIDEO_CMD_RESOURCE_CREATE,
        VIRTIO_VIDEO_CMD_RESOURCE_QUEUE,
        VIRTIO_VIDEO_CMD_RESOURCE_DESTROY_ALL,
        VIRTIO_VIDEO_CMD_GET_PARAMS,
        VIRTIO_VIDEO_CMD_SET_PARAMS,
    ];
    for cmd in cmds {
        let hdr = VirtioVideoCmdHdr::new(cmd, 0x1122_3344);
        assert!(hdr.is_known_cmd());
        assert!(!hdr.is_known_resp());
        let mut buf = [0u8; VIRTIO_VIDEO_CMD_HDR_SIZE];
        assert_eq!(hdr.encode(&mut buf), Ok(VIRTIO_VIDEO_CMD_HDR_SIZE));
        assert_eq!(VirtioVideoCmdHdr::decode(&buf), Ok(hdr));
    }

    let resps = [
        VIRTIO_VIDEO_RESP_OK_NODATA,
        VIRTIO_VIDEO_RESP_ERR_INVALID_STREAM_ID,
        VIRTIO_VIDEO_RESP_ERR_INVALID_PARAMETER,
    ];
    for resp in resps {
        let hdr = VirtioVideoCmdHdr::new(resp, 7);
        assert!(hdr.is_known_resp());
        assert!(!hdr.is_known_cmd());
        assert_eq!(VirtioVideoCmdHdr::decode(&hdr.to_le_bytes()), Ok(hdr));
    }

    assert_eq!(
        VirtioVideoCmdHdr::decode(&[0u8; VIRTIO_VIDEO_CMD_HDR_SIZE - 1]),
        Err(Errno::Einval)
    );
    let mut short = [0u8; 7];
    assert_eq!(
        VirtioVideoCmdHdr::new(VirtioVideoCmdHdr::STREAM_CREATE, 1).encode(&mut short),
        Err(Errno::Einval)
    );
}

#[test]
fn stream_lifecycle_transitions_and_resources() {
    let mut table: VideoStreamTable<2> = VideoStreamTable::new();
    assert_eq!(table.active_count(), 0);
    assert_eq!(table.get(1), None);

    table.create_stream(1).unwrap();
    assert_eq!(table.active_count(), 1);
    assert_eq!(table.get(1).unwrap().state, StreamState::Created);

    // Queueing before creating a resource fails.
    assert_eq!(table.resource_queue(1), Err(Errno::Einval));

    assert_eq!(table.resource_create(1), Ok(1));
    assert_eq!(table.resource_create(1), Ok(2));
    assert_eq!(table.resource_queue(1), Ok(1));

    table.drain_stream(1).unwrap();
    assert_eq!(table.get(1).unwrap().state, StreamState::Draining);
    // Cannot create or queue resources while draining.
    assert_eq!(table.resource_create(1), Err(Errno::Einval));
    assert_eq!(table.resource_queue(1), Err(Errno::Einval));
    // Double drain rejected.
    assert_eq!(table.drain_stream(1), Err(Errno::Einval));

    table.finish_drain(1).unwrap();
    assert_eq!(table.get(1).unwrap().state, StreamState::Created);
    assert_eq!(table.get(1).unwrap().queued_count, 0);
    assert_eq!(table.get(1).unwrap().resource_count, 2);

    table.resource_destroy_all(1).unwrap();
    assert_eq!(table.get(1).unwrap().resource_count, 0);

    table.destroy_stream(1).unwrap();
    assert_eq!(table.active_count(), 0);
    assert_eq!(table.get(1).unwrap().state, StreamState::Destroyed);
}

#[test]
fn error_paths_and_capacity() {
    let mut table: VideoStreamTable<2> = VideoStreamTable::new();

    // Missing stream errors.
    assert_eq!(table.resource_create(99), Err(Errno::Enoent));
    assert_eq!(table.resource_queue(99), Err(Errno::Enoent));
    assert_eq!(table.resource_destroy_all(99), Err(Errno::Enoent));
    assert_eq!(table.drain_stream(99), Err(Errno::Enoent));
    assert_eq!(table.finish_drain(99), Err(Errno::Enoent));
    assert_eq!(table.destroy_stream(99), Err(Errno::Enoent));

    table.create_stream(10).unwrap();
    assert_eq!(table.create_stream(10), Err(Errno::Eexist));
    table.create_stream(20).unwrap();
    assert_eq!(table.create_stream(30), Err(Errno::Enospc));

    // Destroyed stream rejects further lifecycle ops.
    table.destroy_stream(10).unwrap();
    assert_eq!(table.destroy_stream(10), Err(Errno::Einval));
    assert_eq!(table.drain_stream(10), Err(Errno::Einval));
    assert_eq!(table.resource_create(10), Err(Errno::Einval));

    // Destroyed slot can be reused by a new stream.
    table.create_stream(30).unwrap();
    assert_eq!(table.active_count(), 2);
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let hdr_a = VirtioVideoCmdHdr::new(VirtioVideoCmdHdr::STREAM_CREATE, 1);
    let hdr_b = VirtioVideoCmdHdr::new(VirtioVideoCmdHdr::STREAM_DESTROY, 1);
    assert_eq!(hdr_a.hash_state(), hdr_a.hash_state());
    assert_ne!(hdr_a.hash_state(), hdr_b.hash_state());

    let mut t1: VideoStreamTable<4> = VideoStreamTable::new();
    let mut t2: VideoStreamTable<4> = VideoStreamTable::new();
    assert_eq!(t1.hash_state(), t2.hash_state());

    t1.create_stream(1).unwrap();
    t2.create_stream(1).unwrap();
    assert_eq!(t1.hash_state(), t2.hash_state());

    t2.resource_create(1).unwrap();
    assert_ne!(t1.hash_state(), t2.hash_state());
}
