#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default number of GPIO lines exposed by a `GpioChip`.
pub const DEFAULT_NUM_LINES: usize = 32;
/// Default bounded edge-event ring capacity.
pub const DEFAULT_EVENT_CAP: usize = 32;

/// Configured direction for a GPIO line.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum LineDirection {
    Input,
    Output,
}

/// Edge-trigger mode configured on a GPIO line.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum EdgeTrigger {
    None,
    Rising,
    Falling,
    Both,
}

impl EdgeTrigger {
    /// Returns `true` if this trigger matches the observed logical `edge`.
    #[must_use]
    pub const fn matches(self, edge: LineEdge) -> bool {
        matches!(
            (self, edge),
            (Self::Rising, LineEdge::Rising) | (Self::Falling, LineEdge::Falling) | (Self::Both, _)
        )
    }

    const fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Rising => 1,
            Self::Falling => 2,
            Self::Both => 3,
        }
    }
}

/// Edge transition emitted in a `GpioEvent` (in logical, polarity-adjusted space).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum LineEdge {
    Rising,
    Falling,
}

impl LineEdge {
    const fn as_u32(self) -> u32 {
        match self {
            Self::Rising => 1,
            Self::Falling => 2,
        }
    }
}

/// Edge-trigger notification recorded in the chip's bounded event ring.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct GpioEvent {
    pub line: usize,
    pub edge: LineEdge,
    pub timestamp_ns: u64,
}

/// Line configuration passed to `GpioChip::request_line`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct LineConfig {
    pub direction: LineDirection,
    pub active_low: bool,
    pub edge_trigger: EdgeTrigger,
}

impl Default for LineConfig {
    fn default() -> Self {
        Self {
            direction: LineDirection::Input,
            active_low: false,
            edge_trigger: EdgeTrigger::None,
        }
    }
}

#[derive(Debug, Copy, Clone)]
struct LineState {
    requested: bool,
    owner: u32,
    direction: LineDirection,
    active_low: bool,
    edge_trigger: EdgeTrigger,
    physical_level: bool,
}

impl LineState {
    const fn new() -> Self {
        Self {
            requested: false,
            owner: 0,
            direction: LineDirection::Input,
            active_low: false,
            edge_trigger: EdgeTrigger::None,
            physical_level: false,
        }
    }

    const fn logical_level(&self) -> bool {
        self.physical_level ^ self.active_low
    }

    const fn direction_u32(&self) -> u32 {
        match self.direction {
            LineDirection::Input => 0,
            LineDirection::Output => 1,
        }
    }
}

/// Deterministic, fixed-capacity GPIO chip and line controller.
///
/// Tracks per-line ownership (`EBUSY` on double-request), direction (`EPERM` on
/// writing an input line), active-low polarity inversion, and a bounded FIFO
/// ring buffer for rising/falling/both edge events.
#[derive(Debug)]
pub struct GpioChip<
    const NUM_LINES: usize = DEFAULT_NUM_LINES,
    const EVENT_CAP: usize = DEFAULT_EVENT_CAP,
> {
    lines: [LineState; NUM_LINES],
    events: [Option<GpioEvent>; EVENT_CAP],
    event_head: usize,
    event_tail: usize,
    event_len: usize,
    overflow_count: u64,
}

impl<const NUM_LINES: usize, const EVENT_CAP: usize> Default for GpioChip<NUM_LINES, EVENT_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const NUM_LINES: usize, const EVENT_CAP: usize> GpioChip<NUM_LINES, EVENT_CAP> {
    /// Creates a new GPIO chip with all lines unrequested, input, active-high, and low.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lines: [const { LineState::new() }; NUM_LINES],
            events: [const { None }; EVENT_CAP],
            event_head: 0,
            event_tail: 0,
            event_len: 0,
            overflow_count: 0,
        }
    }

    /// Returns the number of queued edge events.
    #[must_use]
    pub const fn event_len(&self) -> usize {
        self.event_len
    }

    /// Returns the number of edge events dropped due to a full ring buffer.
    #[must_use]
    pub const fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    /// Requests exclusive ownership of `line` with `config`.
    ///
    /// Returns `Errno::Einval` for out-of-range lines and `Errno::Ebusy` if already requested.
    pub fn request_line(
        &mut self,
        line: usize,
        owner: u32,
        config: LineConfig,
    ) -> Result<(), Errno> {
        let state = self.lines.get_mut(line).ok_or(Errno::Einval)?;
        if state.requested {
            return Err(Errno::Ebusy);
        }
        state.requested = true;
        state.owner = owner;
        state.direction = config.direction;
        state.active_low = config.active_low;
        state.edge_trigger = config.edge_trigger;
        Ok(())
    }

    /// Releases ownership of `line` previously requested by `owner`.
    pub fn release_line(&mut self, line: usize, owner: u32) -> Result<(), Errno> {
        let state = self.lines.get_mut(line).ok_or(Errno::Einval)?;
        if !state.requested {
            return Err(Errno::Einval);
        }
        if state.owner != owner {
            return Err(Errno::Eperm);
        }
        state.requested = false;
        state.owner = 0;
        state.direction = LineDirection::Input;
        state.active_low = false;
        state.edge_trigger = EdgeTrigger::None;
        Ok(())
    }

    /// Reads the logical (polarity-adjusted) value of `line`.
    pub fn get_value(&self, line: usize) -> Result<bool, Errno> {
        let state = self.lines.get(line).ok_or(Errno::Einval)?;
        Ok(state.logical_level())
    }

    /// Reads the raw physical pin level of `line` (ignoring active-low inversion).
    pub fn get_physical_value(&self, line: usize) -> Result<bool, Errno> {
        let state = self.lines.get(line).ok_or(Errno::Einval)?;
        Ok(state.physical_level)
    }

    /// Writes the logical (polarity-adjusted) value of an output `line` owned by `owner`.
    ///
    /// Returns `Errno::Eperm` when `line` is unrequested, owned by a different caller,
    /// or configured as `LineDirection::Input`.
    pub fn set_value(
        &mut self,
        line: usize,
        owner: u32,
        logical_value: bool,
        timestamp_ns: u64,
    ) -> Result<(), Errno> {
        let (old_logical, active_low, trigger) = {
            let state = self.lines.get(line).ok_or(Errno::Einval)?;
            if !state.requested || state.owner != owner || state.direction != LineDirection::Output
            {
                return Err(Errno::Eperm);
            }
            (state.logical_level(), state.active_low, state.edge_trigger)
        };
        let new_physical = logical_value ^ active_low;
        if let Some(state) = self.lines.get_mut(line) {
            state.physical_level = new_physical;
        }
        self.record_edge_if_triggered(line, old_logical, logical_value, trigger, timestamp_ns);
        Ok(())
    }

    /// Drives the external physical signal on `line` (e.g., from a simulator or sensor),
    /// emitting a polarity-adjusted edge event if configured.
    pub fn drive_physical_input(
        &mut self,
        line: usize,
        physical_high: bool,
        timestamp_ns: u64,
    ) -> Result<(), Errno> {
        let (old_logical, new_logical, trigger) = {
            let state = self.lines.get_mut(line).ok_or(Errno::Einval)?;
            let old = state.logical_level();
            state.physical_level = physical_high;
            let new = state.logical_level();
            (old, new, state.edge_trigger)
        };
        self.record_edge_if_triggered(line, old_logical, new_logical, trigger, timestamp_ns);
        Ok(())
    }

    fn record_edge_if_triggered(
        &mut self,
        line: usize,
        old_logical: bool,
        new_logical: bool,
        trigger: EdgeTrigger,
        timestamp_ns: u64,
    ) {
        let edge = match (old_logical, new_logical) {
            (false, true) => LineEdge::Rising,
            (true, false) => LineEdge::Falling,
            _ => return,
        };
        if !trigger.matches(edge) {
            return;
        }
        self.push_event(GpioEvent {
            line,
            edge,
            timestamp_ns,
        });
    }

    fn push_event(&mut self, event: GpioEvent) {
        if EVENT_CAP == 0 || self.event_len >= EVENT_CAP {
            self.overflow_count = self.overflow_count.saturating_add(1);
            return;
        }
        let idx = self.event_tail;
        if let Some(slot) = self.events.get_mut(idx) {
            *slot = Some(event);
            self.event_tail = self
                .event_tail
                .saturating_add(1)
                .checked_rem(EVENT_CAP)
                .unwrap_or(0);
            self.event_len = self.event_len.saturating_add(1);
        } else {
            self.overflow_count = self.overflow_count.saturating_add(1);
        }
    }

    /// Pops the oldest edge event in FIFO order.
    pub fn pop_event(&mut self) -> Option<GpioEvent> {
        if self.event_len == 0 || EVENT_CAP == 0 {
            return None;
        }
        let slot = self.events.get_mut(self.event_head)?;
        let event = slot.take();
        self.event_head = self
            .event_head
            .saturating_add(1)
            .checked_rem(EVENT_CAP)
            .unwrap_or(0);
        self.event_len = self.event_len.saturating_sub(1);
        event
    }

    /// Deterministically hashes all line states, queued edge events, and overflow count.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.lines.len() as u64);
        for (idx, line) in self.lines.iter().enumerate() {
            hasher.write_u32(idx as u32);
            hasher.write_u32(u32::from(line.requested));
            hasher.write_u32(line.owner);
            hasher.write_u32(line.direction_u32());
            hasher.write_u32(u32::from(line.active_low));
            hasher.write_u32(line.edge_trigger.as_u32());
            hasher.write_u32(u32::from(line.physical_level));
        }

        hasher.write_u64(u64::try_from(self.event_head).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.event_tail).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.event_len).unwrap_or(0));
        hasher.write_u64(self.overflow_count);
        let mut cursor = self.event_head;
        let mut seen: usize = 0;
        while seen < self.event_len {
            if let Some(Some(ev)) = self.events.get(cursor) {
                hasher.write_u64(ev.line as u64);
                hasher.write_u32(ev.edge.as_u32());
                hasher.write_u64(ev.timestamp_ns);
            }
            cursor = cursor.saturating_add(1).checked_rem(EVENT_CAP).unwrap_or(0);
            seen = seen.saturating_add(1);
        }
    }
}
