use ferrux_soc::gpio::{EdgeTrigger, GpioChip, GpioEvent, LineConfig, LineDirection, LineEdge};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn ownership_and_direction_errors() {
    let mut chip: GpioChip<8, 8> = GpioChip::new();

    // Out-of-range line -> EINVAL
    assert_eq!(
        chip.request_line(8, 1, LineConfig::default()),
        Err(Errno::Einval)
    );
    assert_eq!(chip.get_value(8), Err(Errno::Einval));
    assert_eq!(chip.set_value(8, 1, true, 1), Err(Errno::Einval));

    // Request line 0 as Input; double-request -> EBUSY
    assert_eq!(
        chip.request_line(
            0,
            100,
            LineConfig {
                direction: LineDirection::Input,
                active_low: false,
                edge_trigger: EdgeTrigger::None,
            }
        ),
        Ok(())
    );
    assert_eq!(
        chip.request_line(0, 200, LineConfig::default()),
        Err(Errno::Ebusy)
    );

    // Writing an input line -> EPERM
    assert_eq!(chip.set_value(0, 100, true, 10), Err(Errno::Eperm));

    // Wrong owner cannot release; right owner releases cleanly
    assert_eq!(chip.release_line(0, 200), Err(Errno::Eperm));
    assert_eq!(chip.release_line(0, 100), Ok(()));
    assert_eq!(chip.release_line(0, 100), Err(Errno::Einval));
}

#[test]
fn active_low_polarity_inversion_for_output_and_input() {
    let mut chip: GpioChip<4, 4> = GpioChip::new();

    // Output line with active-low polarity
    assert_eq!(
        chip.request_line(
            1,
            7,
            LineConfig {
                direction: LineDirection::Output,
                active_low: true,
                edge_trigger: EdgeTrigger::None,
            }
        ),
        Ok(())
    );
    // Physical level starts low (false), so logical active-low reads true (asserted)
    assert_eq!(chip.get_physical_value(1), Ok(false));
    assert_eq!(chip.get_value(1), Ok(true));

    // Wrong owner rejected on set_value
    assert_eq!(chip.set_value(1, 99, true, 10), Err(Errno::Eperm));

    // Setting logical true drives physical low (false)
    assert_eq!(chip.set_value(1, 7, true, 10), Ok(()));
    assert_eq!(chip.get_physical_value(1), Ok(false));
    assert_eq!(chip.get_value(1), Ok(true));

    // Setting logical false drives physical high (true)
    assert_eq!(chip.set_value(1, 7, false, 20), Ok(()));
    assert_eq!(chip.get_physical_value(1), Ok(true));
    assert_eq!(chip.get_value(1), Ok(false));
}

#[test]
fn edge_trigger_detection_and_bounded_ring_overflow() {
    let mut chip: GpioChip<4, 2> = GpioChip::new();

    // Line 0: rising only (active-high)
    assert_eq!(
        chip.request_line(
            0,
            1,
            LineConfig {
                direction: LineDirection::Input,
                active_low: false,
                edge_trigger: EdgeTrigger::Rising,
            }
        ),
        Ok(())
    );
    // Line 1: both edges (active-low -> physical high-to-low is logical rising!)
    assert_eq!(
        chip.request_line(
            1,
            1,
            LineConfig {
                direction: LineDirection::Input,
                active_low: true,
                edge_trigger: EdgeTrigger::Both,
            }
        ),
        Ok(())
    );

    // Line 0 rises (emits event 1), then falls (ignored)
    assert_eq!(chip.drive_physical_input(0, true, 100), Ok(()));
    assert_eq!(chip.drive_physical_input(0, false, 200), Ok(()));
    // Line 0 same level again (no edge)
    assert_eq!(chip.drive_physical_input(0, false, 250), Ok(()));

    // Line 1 starts physical=false (logical=true). Driving physical=true => logical falling (event 2)
    assert_eq!(chip.drive_physical_input(1, true, 300), Ok(()));
    // Driving physical=false => logical rising (overflows capacity 2!)
    assert_eq!(chip.drive_physical_input(1, false, 400), Ok(()));

    assert_eq!(chip.event_len(), 2);
    assert_eq!(chip.overflow_count(), 1);
    assert_eq!(
        chip.pop_event(),
        Some(GpioEvent {
            line: 0,
            edge: LineEdge::Rising,
            timestamp_ns: 100,
        })
    );
    assert_eq!(
        chip.pop_event(),
        Some(GpioEvent {
            line: 1,
            edge: LineEdge::Falling,
            timestamp_ns: 300,
        })
    );
    assert_eq!(chip.pop_event(), None);
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_changes() {
    let mut c1: GpioChip<4, 4> = GpioChip::new();
    let mut c2: GpioChip<4, 4> = GpioChip::new();

    let cfg = LineConfig {
        direction: LineDirection::Output,
        active_low: false,
        edge_trigger: EdgeTrigger::Both,
    };
    for c in [&mut c1, &mut c2] {
        assert_eq!(c.request_line(2, 9, cfg), Ok(()));
        assert_eq!(c.set_value(2, 9, true, 50), Ok(()));
    }

    let mut h1 = DeterministicHasher::new();
    c1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    c2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    // Popping an event changes the state hash
    assert!(c2.pop_event().is_some());
    let mut h3 = DeterministicHasher::new();
    c2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}

#[test]
fn release_resets_direction_and_non_power_of_two_ring_wraps_cleanly() -> Result<(), Errno> {
    let mut chip: GpioChip<4, 3> = GpioChip::new();
    chip.request_line(
        0,
        42,
        LineConfig {
            direction: LineDirection::Output,
            active_low: true,
            edge_trigger: EdgeTrigger::Both,
        },
    )?;
    // Owner can write; non-owner rejected.
    assert_eq!(chip.set_value(0, 99, false, 1), Err(Errno::Eperm));
    chip.set_value(0, 42, false, 1)?;
    assert_eq!(
        chip.pop_event().map(|e| (e.line, e.timestamp_ns)),
        Some((0, 1))
    );
    assert_eq!(chip.event_len(), 0);
    // Release resets direction to Input and active_low to false; further set_value rejected.
    chip.release_line(0, 42)?;
    assert_eq!(chip.set_value(0, 42, true, 2), Err(Errno::Eperm));
    assert_eq!(chip.get_physical_value(0)?, chip.get_value(0)?);

    // Non-power-of-two ring capacity (3) wraps cleanly across many push/pop cycles.
    chip.request_line(
        1,
        7,
        LineConfig {
            direction: LineDirection::Input,
            active_low: false,
            edge_trigger: EdgeTrigger::Both,
        },
    )?;
    let mut level = false;
    for ts in 1u64..=20 {
        level = !level;
        chip.drive_physical_input(1, level, ts)?;
        let ev = chip.pop_event();
        assert_eq!(ev.map(|e| e.timestamp_ns), Some(ts));
        assert_eq!(chip.event_len(), 0);
    }
    Ok(())
}
