//! Deterministic, zero-allocation table-driven finite state machine with bounded transition history.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single transition rule matching `(from, event)` and yielding `(to, action)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    /// Source state ID.
    pub from: u16,
    /// Triggering event ID.
    pub event: u16,
    /// Destination state ID.
    pub to: u16,
    /// Action ID returned to the caller on dispatch.
    pub action: u16,
}

/// Recorded execution of a single state transition stored in the history ring buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitionRecord {
    /// State ID prior to the transition.
    pub from: u16,
    /// Event ID dispatched.
    pub event: u16,
    /// State ID after the transition.
    pub to: u16,
    /// Action ID returned.
    pub action: u16,
    /// 1-based monotonic step counter at which this transition occurred.
    pub step: u64,
}

impl TransitionRecord {
    const EMPTY: Self = Self {
        from: 0,
        event: 0,
        to: 0,
        action: 0,
        step: 0,
    };
}

/// Table-driven finite state machine retaining the last `H` transitions in a fixed ring buffer.
#[derive(Clone, Debug)]
pub struct Fsm<'a, const H: usize> {
    state: u16,
    table: &'a [Transition],
    steps: u64,
    history: [TransitionRecord; H],
    history_head: usize,
    history_len: usize,
}

impl<'a, const H: usize> Fsm<'a, H> {
    /// Create a new FSM starting in `initial_state` governed by `table`.
    pub const fn new(initial_state: u16, table: &'a [Transition]) -> Self {
        Self {
            state: initial_state,
            table,
            steps: 0,
            history: [TransitionRecord::EMPTY; H],
            history_head: 0,
            history_len: 0,
        }
    }

    /// Return the current state ID.
    pub const fn state(&self) -> u16 {
        self.state
    }

    /// Return the total number of successful transitions dispatched since creation or reset.
    pub const fn steps(&self) -> u64 {
        self.steps
    }

    /// Return the number of transition records currently retained (at most `H`).
    pub const fn history_len(&self) -> usize {
        self.history_len
    }

    /// Retrieve a retained transition record ordered from oldest (`0`) to newest (`history_len() - 1`).
    pub fn history_get(&self, idx: usize) -> Option<TransitionRecord> {
        if H == 0 || idx >= self.history_len {
            return None;
        }
        let start = if self.history_len < H {
            0
        } else {
            self.history_head
        };
        let pos = start.wrapping_add(idx).checked_rem(H)?;
        self.history.get(pos).copied()
    }

    /// Reset the FSM to `initial_state`, zeroing step counter and clearing retained history.
    pub fn reset(&mut self, initial_state: u16) {
        self.state = initial_state;
        self.steps = 0;
        self.history = [TransitionRecord::EMPTY; H];
        self.history_head = 0;
        self.history_len = 0;
    }

    /// Return `true` if `table` contains at least one transition for `(self.state, event)`.
    pub fn can_accept(&self, event: u16) -> bool {
        self.table
            .iter()
            .any(|t| t.from == self.state && t.event == event)
    }

    /// Dispatch `event` against `table`.
    ///
    /// Matches the first rule where `rule.from == self.state && rule.event == event`,
    /// updates the current state, appends a [`TransitionRecord`] to the history ring buffer,
    /// and returns `Ok(rule.action)`. Returns `Err(Errno::Einval)` without mutating state
    /// if no rule matches.
    pub fn dispatch(&mut self, event: u16) -> Result<u16, Errno> {
        let Some(rule) = self
            .table
            .iter()
            .find(|t| t.from == self.state && t.event == event)
        else {
            return Err(Errno::Einval);
        };

        let from = self.state;
        let to = rule.to;
        let action = rule.action;
        self.state = to;
        self.steps = self.steps.saturating_add(1);

        if H > 0 {
            if let Some(slot) = self.history.get_mut(self.history_head) {
                *slot = TransitionRecord {
                    from,
                    event,
                    to,
                    action,
                    step: self.steps,
                };
            }
            if let Some(next_head) = self.history_head.wrapping_add(1).checked_rem(H) {
                self.history_head = next_head;
            }
            self.history_len = self.history_len.saturating_add(1).min(H);
        }

        Ok(action)
    }
}
