use ferrux_types::Errno;
use ferrux_virtio_sound::{
    VIRTIO_SND_HDR_SIZE, VIRTIO_SND_PCM_SET_PARAMS_SIZE, VIRTIO_SND_PCM_STATUS_SIZE,
    VIRTIO_SND_PCM_XFER_SIZE, VIRTIO_SND_R_PCM_INFO, VIRTIO_SND_R_PCM_PREPARE,
    VIRTIO_SND_R_PCM_RELEASE, VIRTIO_SND_R_PCM_SET_PARAMS, VIRTIO_SND_R_PCM_START,
    VIRTIO_SND_R_PCM_STOP, VIRTIO_SND_S_BAD_MSG, VIRTIO_SND_S_IO_ERR, VIRTIO_SND_S_NOT_SUPP,
    VIRTIO_SND_S_OK, VirtioSndHdr, VirtioSndPcmSetParams, VirtioSndPcmStatus, VirtioSndPcmXfer,
    hash_state,
};

#[test]
fn header_xfer_status_roundtrip_and_constants() {
    let req_codes = [
        VIRTIO_SND_R_PCM_INFO,
        VIRTIO_SND_R_PCM_SET_PARAMS,
        VIRTIO_SND_R_PCM_PREPARE,
        VIRTIO_SND_R_PCM_RELEASE,
        VIRTIO_SND_R_PCM_START,
        VIRTIO_SND_R_PCM_STOP,
    ];
    for code in req_codes {
        let hdr = VirtioSndHdr::new(code);
        assert!(hdr.is_known_pcm_request());
        assert!(!hdr.is_known_status());
        let mut buf = [0u8; VIRTIO_SND_HDR_SIZE];
        assert_eq!(hdr.encode(&mut buf), Ok(VIRTIO_SND_HDR_SIZE));
        assert_eq!(VirtioSndHdr::decode(&buf), Ok(hdr));
    }

    let status_codes = [
        VIRTIO_SND_S_OK,
        VIRTIO_SND_S_BAD_MSG,
        VIRTIO_SND_S_NOT_SUPP,
        VIRTIO_SND_S_IO_ERR,
    ];
    for code in status_codes {
        let hdr = VirtioSndHdr::new(code);
        assert!(hdr.is_known_status());
        assert!(!hdr.is_known_pcm_request());
        assert_eq!(VirtioSndHdr::decode(&hdr.to_le_bytes()), Ok(hdr));
    }

    let xfer = VirtioSndPcmXfer::new(0x0102_0304);
    let mut xbuf = [0xAAu8; VIRTIO_SND_PCM_XFER_SIZE];
    assert_eq!(xfer.encode(&mut xbuf), Ok(VIRTIO_SND_PCM_XFER_SIZE));
    assert_eq!(&xbuf[..4], &[0x04, 0x03, 0x02, 0x01]);
    assert_eq!(&xbuf[4..8], &[0, 0, 0, 0]);
    assert_eq!(VirtioSndPcmXfer::decode(&xbuf), Ok(xfer));

    let status = VirtioSndPcmStatus::new(VirtioSndHdr::S_OK, 4096);
    let mut sbuf = [0u8; VIRTIO_SND_PCM_STATUS_SIZE];
    assert_eq!(status.encode(&mut sbuf), Ok(VIRTIO_SND_PCM_STATUS_SIZE));
    assert_eq!(VirtioSndPcmStatus::decode(&sbuf), Ok(status));
}

#[test]
fn set_params_validation_and_roundtrip() {
    let valid = VirtioSndPcmSetParams::new(1, 16_384, 4_096, 0x01, 2, 5, 7).unwrap();
    let mut buf = [0u8; VIRTIO_SND_PCM_SET_PARAMS_SIZE];
    assert_eq!(valid.encode(&mut buf), Ok(VIRTIO_SND_PCM_SET_PARAMS_SIZE));
    assert_eq!(VirtioSndPcmSetParams::decode(&buf), Ok(valid));

    // Boundary channel counts 1 and 16 are accepted.
    assert!(VirtioSndPcmSetParams::new(0, 4_096, 4_096, 0, 1, 5, 7).is_ok());
    assert!(VirtioSndPcmSetParams::new(0, 4_096, 4_096, 0, 16, 5, 7).is_ok());

    // Zero buffer or period rejected.
    assert_eq!(
        VirtioSndPcmSetParams::new(0, 0, 4_096, 0, 2, 5, 7),
        Err(Errno::Einval)
    );
    assert_eq!(
        VirtioSndPcmSetParams::new(0, 4_096, 0, 0, 2, 5, 7),
        Err(Errno::Einval)
    );

    // buffer_bytes < period_bytes rejected.
    assert_eq!(
        VirtioSndPcmSetParams::new(0, 2_048, 4_096, 0, 2, 5, 7),
        Err(Errno::Einval)
    );

    // Channel count outside 1..=16 rejected.
    assert_eq!(
        VirtioSndPcmSetParams::new(0, 4_096, 1_024, 0, 0, 5, 7),
        Err(Errno::Einval)
    );
    assert_eq!(
        VirtioSndPcmSetParams::new(0, 4_096, 1_024, 0, 17, 5, 7),
        Err(Errno::Einval)
    );

    // Encoding/decoding an invalid struct also returns Einval.
    let mut bad = valid;
    bad.channels = 0;
    assert_eq!(bad.encode(&mut buf), Err(Errno::Einval));
    buf[20] = 32;
    assert_eq!(VirtioSndPcmSetParams::decode(&buf), Err(Errno::Einval));
}

#[test]
fn truncation_rejection() {
    assert_eq!(
        VirtioSndHdr::decode(&[0u8; VIRTIO_SND_HDR_SIZE - 1]),
        Err(Errno::Einval)
    );
    assert_eq!(
        VirtioSndPcmXfer::decode(&[0u8; VIRTIO_SND_PCM_XFER_SIZE - 1]),
        Err(Errno::Einval)
    );
    assert_eq!(
        VirtioSndPcmStatus::decode(&[0u8; VIRTIO_SND_PCM_STATUS_SIZE - 1]),
        Err(Errno::Einval)
    );
    assert_eq!(
        VirtioSndPcmSetParams::decode(&[0u8; VIRTIO_SND_PCM_SET_PARAMS_SIZE - 1]),
        Err(Errno::Einval)
    );

    let mut short = [0u8; 3];
    assert_eq!(VirtioSndHdr::new(VirtioSndHdr::S_OK).encode(&mut short), Err(Errno::Einval));
    let mut short7 = [0u8; 7];
    assert_eq!(VirtioSndPcmXfer::new(1).encode(&mut short7), Err(Errno::Einval));
    assert_eq!(
        VirtioSndPcmStatus::new(VirtioSndHdr::S_OK, 0).encode(&mut short7),
        Err(Errno::Einval)
    );
    let params = VirtioSndPcmSetParams::new(0, 4_096, 1_024, 0, 2, 5, 7).unwrap();
    let mut short23 = [0u8; 23];
    assert_eq!(params.encode(&mut short23), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let hdr = VirtioSndHdr::new(VirtioSndHdr::PCM_START);
    let xfer = VirtioSndPcmXfer::new(2);
    let status = VirtioSndPcmStatus::new(VirtioSndHdr::S_OK, 2048);
    let params = VirtioSndPcmSetParams::new(2, 8_192, 2_048, 0, 2, 5, 7).unwrap();

    let h1 = hash_state(&hdr, &xfer, &status, &params);
    let h2 = hash_state(&hdr, &xfer, &status, &params);
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);

    let status_diff = VirtioSndPcmStatus::new(VirtioSndHdr::S_OK, 2049);
    assert_ne!(h1, hash_state(&hdr, &xfer, &status_diff, &params));
    assert_ne!(hdr.hash_state(), VirtioSndHdr::new(VirtioSndHdr::PCM_STOP).hash_state());
    assert_ne!(xfer.hash_state(), VirtioSndPcmXfer::new(3).hash_state());
    assert_ne!(status.hash_state(), status_diff.hash_state());
    let params_diff = VirtioSndPcmSetParams::new(2, 8_192, 2_048, 0, 4, 5, 7).unwrap();
    assert_ne!(params.hash_state(), params_diff.hash_state());
}
