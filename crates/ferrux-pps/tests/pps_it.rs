#![forbid(unsafe_code)]

use ferrux_pps::{
    NOMINAL_PERIOD_NS, PPS_CAPTUREASSERT, PPS_CAPTUREBOTH, PPS_CAPTURECLEAR, PPS_OFFSETASSERT,
    PPS_OFFSETCLEAR, PpsMode, PpsParams, PpsSource,
};
use ferrux_types::Errno;

#[test]
fn assert_clear_capture_and_offset_application() -> Result<(), Errno> {
    let mode = PpsMode::from_raw(PPS_CAPTUREBOTH | PPS_OFFSETASSERT | PPS_OFFSETCLEAR)?;
    let mut src = PpsSource::new(
        PpsParams {
            mode,
            assert_off_ns: -250,
            clear_off_ns: 500,
        },
        NOMINAL_PERIOD_NS,
    )?;

    let e1 = src.capture_assert(1_000_000_000)?;
    assert_eq!(e1.assert_seq, 1);
    assert_eq!(e1.assert_ts_ns, 999_999_750);
    assert_eq!(e1.clear_seq, 0);
    assert_eq!(src.phase_error_ns()?, None);

    let e2 = src.capture_clear(1_100_000_000)?;
    assert_eq!(e2.clear_seq, 1);
    assert_eq!(e2.clear_ts_ns, 1_100_000_500);
    assert_eq!(src.last_event(), e2);

    // Second assert pulse arrives 120 ns late relative to 1 s nominal period.
    let e3 = src.capture_assert(2_000_000_120)?;
    assert_eq!(e3.assert_seq, 2);
    assert_eq!(e3.assert_ts_ns, 1_999_999_870);
    assert_eq!(src.phase_error_ns()?, Some(120));

    // Third assert pulse arrives 40 ns early.
    let _ = src.capture_assert(3_000_000_080)?;
    assert_eq!(src.phase_error_ns()?, Some(-40));
    Ok(())
}

#[test]
fn invalid_mode_disabled_edge_and_overflow_rejection() -> Result<(), Errno> {
    assert_eq!(PpsMode::from_raw(0x0080), Err(Errno::Einval));
    assert_eq!(
        PpsSource::new(PpsParams::default(), 0),
        Err(Errno::Einval)
    );
    assert_eq!(
        PpsSource::new(PpsParams::default(), -10),
        Err(Errno::Einval)
    );

    let assert_only = PpsMode::from_raw(PPS_CAPTUREASSERT | PPS_OFFSETASSERT)?;
    let mut src = PpsSource::new(
        PpsParams {
            mode: assert_only,
            assert_off_ns: 100,
            clear_off_ns: 0,
        },
        NOMINAL_PERIOD_NS,
    )?;

    // Clear capture rejected when PPS_CAPTURECLEAR is not enabled.
    assert_eq!(src.capture_clear(1_000), Err(Errno::Einval));
    // Assert offset overflow rejected.
    assert_eq!(src.capture_assert(i64::MAX), Err(Errno::Eoverflow));

    // Capture without PPS_CAPTUREASSERT rejected.
    let clear_only = PpsMode::from_raw(PPS_CAPTURECLEAR)?;
    src.set_params(PpsParams {
        mode: clear_only,
        assert_off_ns: 0,
        clear_off_ns: 0,
    });
    assert_eq!(src.capture_assert(1_000), Err(Errno::Einval));
    assert_eq!(src.capture_clear(2_000)?.clear_ts_ns, 2_000);
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let run = |ts_ns: i64| -> Result<u64, Errno> {
        let mut src = PpsSource::new(
            PpsParams {
                mode: PpsMode::from_raw(PPS_CAPTUREASSERT)?,
                assert_off_ns: 0,
                clear_off_ns: 0,
            },
            NOMINAL_PERIOD_NS,
        )?;
        let _ = src.capture_assert(ts_ns)?;
        Ok(src.hash_state())
    };

    assert_eq!(run(1_000_000_000)?, run(1_000_000_000)?);
    assert_ne!(run(1_000_000_000)?, run(1_000_000_001)?);
    Ok(())
}
