use ferrux_fsm::{Fsm, Transition, TransitionRecord};
use ferrux_types::Errno;

const IDLE: u16 = 0;
const RUNNING: u16 = 1;
const PAUSED: u16 = 2;
const STOPPED: u16 = 3;

const EV_START: u16 = 10;
const EV_PAUSE: u16 = 11;
const EV_RESUME: u16 = 12;
const EV_STOP: u16 = 13;

const ACT_BOOT: u16 = 100;
const ACT_HOLD: u16 = 101;
const ACT_CONT: u16 = 102;
const ACT_HALT: u16 = 103;
const ACT_ALT: u16 = 199;

const TABLE: &[Transition] = &[
    Transition {
        from: IDLE,
        event: EV_START,
        to: RUNNING,
        action: ACT_BOOT,
    },
    // Duplicate (IDLE, EV_START) rule verifies first-match precedence.
    Transition {
        from: IDLE,
        event: EV_START,
        to: STOPPED,
        action: ACT_ALT,
    },
    Transition {
        from: RUNNING,
        event: EV_PAUSE,
        to: PAUSED,
        action: ACT_HOLD,
    },
    Transition {
        from: PAUSED,
        event: EV_RESUME,
        to: RUNNING,
        action: ACT_CONT,
    },
    Transition {
        from: RUNNING,
        event: EV_STOP,
        to: STOPPED,
        action: ACT_HALT,
    },
    Transition {
        from: PAUSED,
        event: EV_STOP,
        to: STOPPED,
        action: ACT_HALT,
    },
];

#[test]
fn valid_chain_can_accept_and_invalid_event() {
    let mut fsm: Fsm<'_, 4> = Fsm::new(IDLE, TABLE);
    assert_eq!(fsm.state(), IDLE);
    assert_eq!(fsm.steps(), 0);
    assert_eq!(fsm.history_len(), 0);
    assert!(fsm.can_accept(EV_START));
    assert!(!fsm.can_accept(EV_PAUSE));

    assert_eq!(fsm.dispatch(EV_PAUSE), Err(Errno::Einval));
    assert_eq!(fsm.state(), IDLE);
    assert_eq!(fsm.steps(), 0);
    assert_eq!(fsm.history_len(), 0);

    assert_eq!(fsm.dispatch(EV_START), Ok(ACT_BOOT));
    assert_eq!(fsm.state(), RUNNING);
    assert_eq!(fsm.dispatch(EV_PAUSE), Ok(ACT_HOLD));
    assert_eq!(fsm.dispatch(EV_RESUME), Ok(ACT_CONT));
    assert_eq!(fsm.dispatch(EV_STOP), Ok(ACT_HALT));
    assert_eq!(fsm.state(), STOPPED);
    assert_eq!(fsm.steps(), 4);
    assert!(!fsm.can_accept(EV_START));
    assert_eq!(fsm.dispatch(EV_STOP), Err(Errno::Einval));
    assert_eq!(fsm.state(), STOPPED);
}

#[test]
fn history_ring_wraparound_ordering_and_reset() {
    let mut fsm: Fsm<'_, 3> = Fsm::new(IDLE, TABLE);
    assert_eq!(fsm.dispatch(EV_START), Ok(ACT_BOOT)); // step 1
    assert_eq!(fsm.dispatch(EV_PAUSE), Ok(ACT_HOLD)); // step 2
    assert_eq!(fsm.dispatch(EV_RESUME), Ok(ACT_CONT)); // step 3
    assert_eq!(fsm.dispatch(EV_PAUSE), Ok(ACT_HOLD)); // step 4 (evicts step 1)
    assert_eq!(fsm.dispatch(EV_STOP), Ok(ACT_HALT)); // step 5 (evicts step 2)

    assert_eq!(fsm.steps(), 5);
    assert_eq!(fsm.history_len(), 3);
    assert_eq!(
        fsm.history_get(0),
        Some(TransitionRecord {
            from: PAUSED,
            event: EV_RESUME,
            to: RUNNING,
            action: ACT_CONT,
            step: 3,
        })
    );
    assert_eq!(
        fsm.history_get(1),
        Some(TransitionRecord {
            from: RUNNING,
            event: EV_PAUSE,
            to: PAUSED,
            action: ACT_HOLD,
            step: 4,
        })
    );
    assert_eq!(
        fsm.history_get(2),
        Some(TransitionRecord {
            from: PAUSED,
            event: EV_STOP,
            to: STOPPED,
            action: ACT_HALT,
            step: 5,
        })
    );
    assert_eq!(fsm.history_get(3), None);

    fsm.reset(IDLE);
    assert_eq!(fsm.state(), IDLE);
    assert_eq!(fsm.steps(), 0);
    assert_eq!(fsm.history_len(), 0);
    assert_eq!(fsm.history_get(0), None);
}

#[test]
fn zero_history_and_determinism() {
    let mut a: Fsm<'_, 0> = Fsm::new(IDLE, TABLE);
    let mut b: Fsm<'_, 4> = Fsm::new(IDLE, TABLE);
    let seq = [EV_START, EV_PAUSE, EV_RESUME, EV_STOP];
    for ev in seq {
        assert_eq!(a.dispatch(ev), b.dispatch(ev));
        assert_eq!(a.state(), b.state());
        assert_eq!(a.steps(), b.steps());
    }
    assert_eq!(a.history_len(), 0);
    assert_eq!(a.history_get(0), None);
}
