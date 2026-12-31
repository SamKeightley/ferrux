use ferrux_types::Errno;
use ferrux_virtio_gpio::{
    ACTIVATE, DEACTIVATE, GET_DIRECTION, GET_VALUE, IN, OUT, SET_DIRECTION, SET_VALUE,
    VIRTIO_GPIO_REQ_LEN, VIRTIO_GPIO_RESP_LEN, VirtioGpioDevice, VirtioGpioRequest,
    VirtioGpioResponse,
};

#[test]
fn req_and_resp_wire_roundtrips() {
    let req = VirtioGpioRequest {
        req_type: SET_VALUE,
        gpio: 3,
        value: 1,
    };
    let mut rbuf = [0u8; VIRTIO_GPIO_REQ_LEN];
    assert_eq!(req.encode(&mut rbuf), Ok(VIRTIO_GPIO_REQ_LEN));
    assert_eq!(VirtioGpioRequest::decode(&rbuf), Ok(req));

    // Short buffer and invalid type rejected.
    assert_eq!(VirtioGpioRequest::decode(&[0u8; 4]), Err(Errno::Einval));
    let bad = VirtioGpioRequest {
        req_type: 0x00FF,
        gpio: 0,
        value: 0,
    };
    assert_eq!(bad.encode(&mut rbuf), Err(Errno::Einval));

    let resp = VirtioGpioResponse::ok(1);
    let mut sbuf = [0u8; VIRTIO_GPIO_RESP_LEN];
    assert_eq!(resp.encode(&mut sbuf), Ok(VIRTIO_GPIO_RESP_LEN));
    assert_eq!(VirtioGpioResponse::decode(&sbuf), Ok(resp));
    assert_eq!(VirtioGpioResponse::decode(&[0u8; 1]), Err(Errno::Einval));
    assert_eq!(VirtioGpioResponse::decode(&[9u8, 0]), Err(Errno::Einval));
}

#[test]
fn line_state_transitions_and_error_rejection() {
    let mut dev: VirtioGpioDevice<4> = VirtioGpioDevice::new();

    // Out-of-bounds line returns ERR.
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: ACTIVATE,
            gpio: 4,
            value: 0,
        }),
        VirtioGpioResponse::err()
    );

    // Inactive line rejects GET_DIRECTION / GET_VALUE / SET_VALUE.
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: GET_DIRECTION,
            gpio: 1,
            value: 0,
        }),
        VirtioGpioResponse::err()
    );

    // Activate line 1, configure as OUT, write 1, read back 1.
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: ACTIVATE,
            gpio: 1,
            value: 0,
        }),
        VirtioGpioResponse::ok(0)
    );
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: SET_DIRECTION,
            gpio: 1,
            value: u32::from(OUT),
        }),
        VirtioGpioResponse::ok(0)
    );
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: GET_DIRECTION,
            gpio: 1,
            value: 0,
        }),
        VirtioGpioResponse::ok(OUT)
    );
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: SET_VALUE,
            gpio: 1,
            value: 1,
        }),
        VirtioGpioResponse::ok(0)
    );
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: GET_VALUE,
            gpio: 1,
            value: 0,
        }),
        VirtioGpioResponse::ok(1)
    );

    // Switching to IN rejects SET_VALUE with ERR.
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: SET_DIRECTION,
            gpio: 1,
            value: u32::from(IN),
        }),
        VirtioGpioResponse::ok(0)
    );
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: SET_VALUE,
            gpio: 1,
            value: 0,
        }),
        VirtioGpioResponse::err()
    );

    // Deactivate resets line to inactive/NONE/0.
    assert_eq!(
        dev.handle_request(&VirtioGpioRequest {
            req_type: DEACTIVATE,
            gpio: 1,
            value: 0,
        }),
        VirtioGpioResponse::ok(0)
    );
    assert_eq!(dev.line(1).map(|l| l.active), Some(false));
}

#[test]
fn hash_state_is_deterministic() {
    let mut d1: VirtioGpioDevice<4> = VirtioGpioDevice::new();
    let mut d2: VirtioGpioDevice<4> = VirtioGpioDevice::new();

    for d in [&mut d1, &mut d2] {
        let _ = d.handle_request(&VirtioGpioRequest {
            req_type: ACTIVATE,
            gpio: 0,
            value: 0,
        });
        let _ = d.handle_request(&VirtioGpioRequest {
            req_type: SET_DIRECTION,
            gpio: 0,
            value: u32::from(OUT),
        });
        let _ = d.handle_request(&VirtioGpioRequest {
            req_type: SET_VALUE,
            gpio: 0,
            value: 1,
        });
    }

    assert_eq!(d1.state_hash(), d2.state_hash());
}
