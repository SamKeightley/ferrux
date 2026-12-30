use ferrux_hv::{
    HYPERCALL_REQ_SIZE, HYPERCALL_RESP_SIZE, HvState, HvVendor, HypercallRequest,
    HypercallResponse, HypercallStatus, PV_FEATURE_CLOCK, PV_FEATURE_STEAL_TIME, PvClock,
    PvFeatures, SIG_HYPERV, SIG_KVM, SIG_QEMU, SIG_XEN,
};
use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

#[test]
fn vendor_detection_and_feature_validation() {
    assert_eq!(HvVendor::from_signature(&[0u8; 12]), HvVendor::None);
    assert_eq!(HvVendor::from_signature(&SIG_KVM), HvVendor::Kvm);
    assert_eq!(HvVendor::from_signature(&SIG_XEN), HvVendor::Xen);
    assert_eq!(HvVendor::from_signature(&SIG_HYPERV), HvVendor::HyperV);
    assert_eq!(HvVendor::from_signature(&SIG_QEMU), HvVendor::Qemu);
    assert_eq!(HvVendor::from_signature(b"UnknownVMM!!"), HvVendor::Unknown);

    assert_eq!(PvFeatures::from_raw(1u64 << 63), Err(Errno::Einval));
    let features = PvFeatures::from_raw(PV_FEATURE_CLOCK | PV_FEATURE_STEAL_TIME);
    assert!(features.is_ok());
    if let Ok(f) = features {
        assert!(f.contains(PV_FEATURE_CLOCK));
        assert!(f.contains(PV_FEATURE_STEAL_TIME));
    }
}

#[test]
fn hypercall_request_and_response_roundtrip_and_validation() {
    let req = HypercallRequest::new(0x0042, [1, 2, 3, 0xdead_beef_cafe_babe]);
    let req_bytes = req.to_le_bytes();
    assert_eq!(req_bytes.len(), HYPERCALL_REQ_SIZE);
    assert_eq!(HypercallRequest::decode_le(&req_bytes), Ok(req));
    assert_eq!(
        HypercallRequest::decode_le(&[0u8; HYPERCALL_REQ_SIZE - 1]),
        Err(Errno::Einval)
    );

    let resp = HypercallResponse::ok(0x1234_5678_9abc_def0);
    let resp_bytes = resp.to_le_bytes();
    assert_eq!(resp_bytes.len(), HYPERCALL_RESP_SIZE);
    assert_eq!(HypercallResponse::decode_le(&resp_bytes), Ok(resp));

    let err_resp = HypercallResponse::err(HypercallStatus::Nosys);
    assert_eq!(
        HypercallResponse::decode_le(&err_resp.to_le_bytes()),
        Ok(err_resp)
    );

    // Invalid status code (-999) is rejected.
    let mut bad = [0u8; HYPERCALL_RESP_SIZE];
    if let Some(head) = bad.get_mut(0..8) {
        head.copy_from_slice(&(-999i64).to_le_bytes());
    }
    assert_eq!(HypercallResponse::decode_le(&bad), Err(Errno::Einval));
    assert_eq!(
        HypercallResponse::decode_le(&[0u8; HYPERCALL_RESP_SIZE - 1]),
        Err(Errno::Einval)
    );
}

#[test]
fn pv_clock_scaling_and_overflow_guards() {
    assert_eq!(PvClock::new(0, 0, 1, 32), Err(Errno::Einval));
    assert_eq!(PvClock::new(0, 0, 1, -32), Err(Errno::Einval));

    // mul_frac = 1 << 31 with shift = 1 => scale factor of 1.0x (1 ns per TSC tick).
    let Ok(clk) = PvClock::new(100, 1_000, 1u32 << 31, 1) else {
        return;
    };
    assert_eq!(clk.scale_delta_ns(150), Ok(50));
    assert_eq!(clk.now_ns(150), Ok(LogicalTick(1_050)));

    // Backward TSC delta rejected.
    assert_eq!(clk.scale_delta_ns(99), Err(Errno::Einval));

    // Narrowing / base_system_ns addition overflow rejected.
    let Ok(huge_clk) = PvClock::new(0, u64::MAX - 10, u32::MAX, 31) else {
        return;
    };
    assert_eq!(huge_clk.now_ns(u64::MAX), Err(Errno::Eoverflow));

    let Ok(add_ovf) = PvClock::new(0, u64::MAX, 1u32 << 31, 1) else {
        return;
    };
    assert_eq!(add_ovf.now_ns(10), Err(Errno::Eoverflow));
}

#[test]
fn hash_state_is_deterministic_and_tracks_changes() {
    let Ok(features) = PvFeatures::from_raw(PV_FEATURE_CLOCK) else {
        return;
    };
    let Ok(clock) = PvClock::new(10, 500, 1u32 << 31, 1) else {
        return;
    };
    let s1 = HvState::detect(&SIG_KVM, features, clock);
    let mut s2 = HvState::detect(&SIG_KVM, features, clock);

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    s1.hash_state(&mut h1);
    s2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    assert_eq!(s1.state_hash(), s2.state_hash());

    s2.record_hypercall();
    assert_ne!(s1.state_hash(), s2.state_hash());
}
