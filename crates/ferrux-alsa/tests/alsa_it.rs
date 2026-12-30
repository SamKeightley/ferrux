use ferrux_alsa::{PcmFormat, PcmParams, PcmState, PcmStream};
use ferrux_types::{DeterministicHasher, Errno};

fn default_params() -> PcmParams {
    PcmParams {
        sample_rate: 48_000,
        channels: 2,
        format: PcmFormat::S16Le,
        period_frames: 256,
        buffer_frames: 1024,
    }
}

#[test]
fn params_validation_and_checked_byte_sizes() {
    let p = default_params();
    assert_eq!(p.validate(), Ok(()));
    assert_eq!(p.frame_bytes(), Ok(4));
    assert_eq!(p.period_bytes(), Ok(1024));
    assert_eq!(p.buffer_bytes(), Ok(4096));

    assert_eq!(PcmFormat::S32Le.bytes_per_sample(), 4);
    assert_eq!(PcmFormat::F32Le.bytes_per_sample(), 4);

    // Zero fields rejected
    assert_eq!(
        PcmParams {
            sample_rate: 0,
            ..p
        }
        .validate(),
        Err(Errno::Einval)
    );
    assert_eq!(
        PcmParams { channels: 0, ..p }.validate(),
        Err(Errno::Einval)
    );
    assert_eq!(
        PcmParams {
            period_frames: 0,
            ..p
        }
        .validate(),
        Err(Errno::Einval)
    );
    // buffer_frames < period_frames rejected
    assert_eq!(
        PcmParams {
            buffer_frames: 128,
            ..p
        }
        .validate(),
        Err(Errno::Einval)
    );
}

#[test]
fn state_transitions_and_pause_resume_lifecycle() {
    let mut s = PcmStream::new();
    assert_eq!(s.state(), PcmState::Open);

    // Invalid early transitions
    assert_eq!(s.prepare(), Err(Errno::Einval));
    assert_eq!(s.start(), Err(Errno::Einval));
    assert_eq!(s.stop(), Err(Errno::Einval));
    assert_eq!(s.pause(), Err(Errno::Einval));
    assert_eq!(s.resume(), Err(Errno::Einval));

    // Open -> Setup -> Prepared -> Running -> Paused -> Running -> Stopped
    assert_eq!(s.hw_params(default_params()), Ok(()));
    assert_eq!(s.state(), PcmState::Setup);
    assert_eq!(s.start(), Err(Errno::Einval));

    assert_eq!(s.prepare(), Ok(()));
    assert_eq!(s.state(), PcmState::Prepared);

    assert_eq!(s.write_frames(512), Ok(512));
    assert_eq!(s.start(), Ok(()));
    assert_eq!(s.state(), PcmState::Running);
    // Cannot reconfigure hw_params while running
    assert_eq!(s.hw_params(default_params()), Err(Errno::Ebusy));

    assert_eq!(s.pause(), Ok(()));
    assert_eq!(s.state(), PcmState::Paused);
    assert_eq!(s.consume_frames(128), Err(Errno::Einval));
    assert_eq!(s.hw_params(default_params()), Err(Errno::Ebusy));

    assert_eq!(s.resume(), Ok(()));
    assert_eq!(s.state(), PcmState::Running);
    assert_eq!(s.consume_frames(256), Ok(256));
    assert_eq!(s.queued_frames(), 256);
    assert_eq!(s.hw_ptr(), 256);
    assert_eq!(s.appl_ptr(), 512);

    assert_eq!(s.stop(), Ok(()));
    assert_eq!(s.state(), PcmState::Stopped);
    assert_eq!(s.queued_frames(), 0);
}

#[test]
fn xrun_overrun_underrun_and_prepare_recovery() {
    let mut s = PcmStream::new();
    assert_eq!(s.hw_params(default_params()), Ok(()));
    assert_eq!(s.prepare(), Ok(()));
    assert_eq!(s.start(), Ok(()));

    // Overrun: buffer holds 1024 frames, writing 1025 triggers XRUN / EPIPE
    assert_eq!(s.write_frames(1024), Ok(1024));
    assert_eq!(s.write_frames(1), Err(Errno::Epipe));
    assert_eq!(s.state(), PcmState::Xrun);
    assert_eq!(s.xrun_count(), 1);
    assert_eq!(s.start(), Err(Errno::Epipe));
    assert_eq!(s.write_frames(1), Err(Errno::Epipe));
    assert_eq!(s.consume_frames(1), Err(Errno::Epipe));

    // Recover via prepare() -> Prepared -> Running
    assert_eq!(s.prepare(), Ok(()));
    assert_eq!(s.state(), PcmState::Prepared);
    assert_eq!(s.queued_frames(), 0);
    assert_eq!(s.hw_ptr(), 0);
    assert_eq!(s.appl_ptr(), 0);

    assert_eq!(s.start(), Ok(()));
    assert_eq!(s.write_frames(128), Ok(128));
    // Underrun: consuming 256 frames when only 128 are queued triggers XRUN / EPIPE
    assert_eq!(s.consume_frames(256), Err(Errno::Epipe));
    assert_eq!(s.state(), PcmState::Xrun);
    assert_eq!(s.queued_frames(), 0);
    assert_eq!(s.xrun_count(), 2);
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_changes() {
    let mut a = PcmStream::new();
    let mut b = PcmStream::new();
    for s in [&mut a, &mut b] {
        assert_eq!(s.hw_params(default_params()), Ok(()));
        assert_eq!(s.prepare(), Ok(()));
        assert_eq!(s.write_frames(256), Ok(256));
        assert_eq!(s.start(), Ok(()));
    }

    let mut h1 = DeterministicHasher::new();
    a.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    b.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    assert_eq!(b.consume_frames(128), Ok(128));
    let mut h3 = DeterministicHasher::new();
    b.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
