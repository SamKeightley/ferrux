// SPDX-License-Identifier: GPL-2.0-only

use ferrux_types::Errno;
use ferrux_virtio_gpu::{
    Gpu2dState, MAX_RESOURCES, MAX_SCANOUTS, RESP_ERR_INVALID_PARAMETER,
    RESP_ERR_INVALID_RESOURCE_ID, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, VIRTIO_GPU_CTRL_HDR_LEN,
    VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, VirtioGpuCtrlHdr, VirtioGpuRect,
};

#[test]
fn header_roundtrip_and_truncation() {
    let hdr = VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, 0x1, 0x0102_0304_0506_0708, 7, 2);
    let mut buf = [0u8; VIRTIO_GPU_CTRL_HDR_LEN];
    assert_eq!(hdr.encode(&mut buf), Ok(VIRTIO_GPU_CTRL_HDR_LEN));
    assert_eq!(VirtioGpuCtrlHdr::decode(&buf), Ok(hdr));

    // Verify little-endian encoding of cmd_type at bytes 0..4
    assert_eq!(buf.get(0..4), Some(&VIRTIO_GPU_CMD_RESOURCE_CREATE_2D.to_le_bytes()[..]));

    // Truncated buffers rejected
    assert_eq!(hdr.encode(&mut [0u8; VIRTIO_GPU_CTRL_HDR_LEN - 1]), Err(Errno::Einval));
    assert_eq!(VirtioGpuCtrlHdr::decode(&[0u8; VIRTIO_GPU_CTRL_HDR_LEN - 1]), Err(Errno::Einval));
}

#[test]
fn resource_create_unref_and_rejection() {
    let mut gpu = Gpu2dState::new();

    // Zero resource_id or zero dimensions rejected
    assert_eq!(
        gpu.resource_create_2d(0, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 640, 480),
        Err(RESP_ERR_INVALID_PARAMETER)
    );
    assert_eq!(
        gpu.resource_create_2d(1, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 0, 480),
        Err(RESP_ERR_INVALID_PARAMETER)
    );

    assert_eq!(
        gpu.resource_create_2d(1, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 1280, 720),
        Ok(())
    );
    // Duplicate resource_id rejected
    assert_eq!(
        gpu.resource_create_2d(1, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 800, 600),
        Err(RESP_ERR_INVALID_PARAMETER)
    );

    // Fill to capacity then reject overflow
    for id in 2..=u32::try_from(MAX_RESOURCES).unwrap_or(0) {
        assert_eq!(
            gpu.resource_create_2d(id, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 64, 64),
            Ok(())
        );
    }
    assert_eq!(gpu.resource_count(), MAX_RESOURCES);
    assert_eq!(
        gpu.resource_create_2d(99, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 64, 64),
        Err(RESP_ERR_INVALID_PARAMETER)
    );

    // Missing resource unref rejected
    assert_eq!(gpu.resource_unref(999), Err(RESP_ERR_INVALID_RESOURCE_ID));
    assert_eq!(gpu.resource_unref(1), Ok(()));
    assert_eq!(gpu.resource_unref(1), Err(RESP_ERR_INVALID_RESOURCE_ID));
    assert!(gpu.verify_invariants());
}

#[test]
fn scanout_rect_validation_and_flush() {
    let mut gpu = Gpu2dState::new();
    assert_eq!(
        gpu.resource_create_2d(10, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 1920, 1080),
        Ok(())
    );

    let full_rect = VirtioGpuRect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    };
    let oob_rect = VirtioGpuRect {
        x: 100,
        y: 0,
        width: 1900,
        height: 1080,
    };
    let empty_rect = VirtioGpuRect {
        x: 0,
        y: 0,
        width: 0,
        height: 1080,
    };
    let overflow_rect = VirtioGpuRect {
        x: u32::MAX,
        y: 0,
        width: 2,
        height: 1,
    };

    // Out-of-range scanout_id rejected
    assert_eq!(
        gpu.set_scanout(u32::try_from(MAX_SCANOUTS).unwrap_or(0), 10, full_rect),
        Err(RESP_ERR_INVALID_PARAMETER)
    );
    // Missing resource rejected
    assert_eq!(gpu.set_scanout(0, 77, full_rect), Err(RESP_ERR_INVALID_RESOURCE_ID));
    // Invalid rects rejected
    assert_eq!(gpu.set_scanout(0, 10, oob_rect), Err(RESP_ERR_INVALID_PARAMETER));
    assert_eq!(gpu.set_scanout(0, 10, empty_rect), Err(RESP_ERR_INVALID_PARAMETER));
    assert_eq!(gpu.set_scanout(0, 10, overflow_rect), Err(RESP_ERR_INVALID_PARAMETER));

    // Valid scanout, transfer, and flush
    assert_eq!(gpu.set_scanout(0, 10, full_rect), Ok(()));
    assert_eq!(gpu.active_scanout_count(), 1);
    assert_eq!(gpu.transfer_to_host_2d(10, full_rect), Ok(()));
    assert_eq!(gpu.resource_flush(10, full_rect), Ok(()));
    assert_eq!(gpu.transfer_count(), 1);
    assert_eq!(gpu.flush_count(), 1);

    // Unreferencing bound resource clears the scanout cleanly
    assert_eq!(gpu.resource_unref(10), Ok(()));
    assert_eq!(gpu.active_scanout_count(), 0);
    assert!(gpu.verify_invariants());
}

#[test]
fn hash_state_is_deterministic() {
    let run = || {
        let mut gpu = Gpu2dState::new();
        let h0 = gpu.hash_state();
        let _ = gpu.resource_create_2d(1, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 800, 600);
        let h1 = gpu.hash_state();
        let rect = VirtioGpuRect {
            x: 0,
            y: 0,
            width: 800,
            height: 600,
        };
        let _ = gpu.set_scanout(0, 1, rect);
        let h2 = gpu.hash_state();
        (h0, h1, h2)
    };

    let (a0, a1, a2) = run();
    let (b0, b1, b2) = run();
    assert_eq!((a0, a1, a2), (b0, b1, b2));
    assert_ne!(a0, a1);
    assert_ne!(a1, a2);
}
