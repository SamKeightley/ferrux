// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity `extcon` (External Connector) cable-state and
//! property registry for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`ExtconCable`]: standard connector kinds (`Usb`, `UsbHost`, `ChgUsbSdp`,
//!   `ChgUsbDcp`, `Hdmi`, `Dp`, `Headphone`, `Microphone`).
//! - [`ExtconRegistry`]: per-cable attach/detach state, bounded typed property
//!   key/value pairs (`ENOSPC` on overflow), and a bounded FIFO notification
//!   event ring recording only real state transitions (suppressing no-op duplicates).
//! - [`ExtconRegistry::hash_state`]: deterministic 64-bit FNV-1a state digest.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Number of standard [`ExtconCable`] kinds.
pub const EXTCON_NUM_CABLES: usize = 8;
/// Default maximum number of properties per cable.
pub const EXTCON_MAX_PROPS_PER_CABLE: usize = 8;
/// Maximum byte length of a property key.
pub const EXTCON_MAX_KEY_LEN: usize = 24;
/// Default capacity of the notification event ring.
pub const EXTCON_MAX_EVENTS: usize = 32;

/// Standard Linux `extcon` external connector cable kinds.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExtconCable {
    /// USB device cable (`EXTCON_USB`).
    Usb = 0,
    /// USB host cable (`EXTCON_USB_HOST`).
    UsbHost = 1,
    /// USB Standard Downstream Port charger (`EXTCON_CHG_USB_SDP`).
    ChgUsbSdp = 2,
    /// USB Dedicated Charging Port (`EXTCON_CHG_USB_DCP`).
    ChgUsbDcp = 3,
    /// HDMI display cable (`EXTCON_DISP_HDMI`).
    Hdmi = 4,
    /// DisplayPort cable (`EXTCON_DISP_DP`).
    Dp = 5,
    /// Analog headphone jack (`EXTCON_JACK_HEADPHONE`).
    Headphone = 6,
    /// Analog microphone jack (`EXTCON_JACK_MICROPHONE`).
    Microphone = 7,
}

impl ExtconCable {
    /// Canonical array of all cable kinds in index order.
    pub const ALL: [Self; EXTCON_NUM_CABLES] = [
        Self::Usb,
        Self::UsbHost,
        Self::ChgUsbSdp,
        Self::ChgUsbDcp,
        Self::Hdmi,
        Self::Dp,
        Self::Headphone,
        Self::Microphone,
    ];

    /// Canonical table index (`0..EXTCON_NUM_CABLES`).
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    const fn tag(self) -> u8 {
        self as u8
    }
}

/// Typed property value attached to an [`ExtconCable`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ExtconPropValue {
    /// Boolean flag property.
    Bool(bool),
    /// Signed 64-bit integer property.
    Int(i64),
    /// Unsigned 64-bit integer property.
    Uint(u64),
}

impl ExtconPropValue {
    fn hash_into(self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Bool(b) => hasher.write_bytes(&[1, u8::from(b)]),
            Self::Int(v) => {
                hasher.write_bytes(&[2]);
                hasher.write_u64(v.cast_unsigned());
            }
            Self::Uint(v) => {
                hasher.write_bytes(&[3]);
                hasher.write_u64(v);
            }
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct ExtconProp {
    key: [u8; EXTCON_MAX_KEY_LEN],
    key_len: usize,
    value: ExtconPropValue,
}

impl ExtconProp {
    fn key_bytes(&self) -> &[u8] {
        self.key.get(..self.key_len).unwrap_or(&[])
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.key_len as u64);
        hasher.write_bytes(self.key_bytes());
        self.value.hash_into(hasher);
    }
}

/// State-transition notification emitted to the bounded event ring.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ExtconEvent {
    /// Cable whose state transitioned.
    pub cable: ExtconCable,
    /// New connection state (`true` = attached, `false` = detached).
    pub connected: bool,
    /// Monotonic timestamp in nanoseconds.
    pub timestamp_ns: u64,
}

impl ExtconEvent {
    fn hash_into(self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.cable.tag(), u8::from(self.connected)]);
        hasher.write_u64(self.timestamp_ns);
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct CableState<const MAX_PROPS: usize> {
    connected: bool,
    props: [Option<ExtconProp>; MAX_PROPS],
    prop_len: usize,
}

impl<const MAX_PROPS: usize> CableState<MAX_PROPS> {
    const fn new() -> Self {
        Self {
            connected: false,
            props: [const { None }; MAX_PROPS],
            prop_len: 0,
        }
    }

    fn find_prop(&self, key: &[u8]) -> Option<usize> {
        for idx in 0..self.prop_len {
            if let Some(prop) = self.props.get(idx).and_then(Option::as_ref)
                && prop.key_bytes() == key
            {
                return Some(idx);
            }
        }
        None
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[u8::from(self.connected)]);
        hasher.write_u64(self.prop_len as u64);
        for idx in 0..self.prop_len {
            if let Some(prop) = self.props.get(idx).and_then(Option::as_ref) {
                prop.hash_into(hasher);
            }
        }
    }
}

/// Deterministic, fixed-capacity `extcon` registry and notification ring.
#[derive(Debug)]
pub struct ExtconRegistry<
    const MAX_PROPS: usize = EXTCON_MAX_PROPS_PER_CABLE,
    const MAX_EVENTS: usize = EXTCON_MAX_EVENTS,
> {
    states: [CableState<MAX_PROPS>; EXTCON_NUM_CABLES],
    events: [Option<ExtconEvent>; MAX_EVENTS],
    ev_head: usize,
    ev_tail: usize,
    ev_count: usize,
    ev_dropped: u64,
}

impl<const MAX_PROPS: usize, const MAX_EVENTS: usize> Default
    for ExtconRegistry<MAX_PROPS, MAX_EVENTS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROPS: usize, const MAX_EVENTS: usize> ExtconRegistry<MAX_PROPS, MAX_EVENTS> {
    /// Creates a new registry with all cables detached and no pending events.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            states: [const { CableState::new() }; EXTCON_NUM_CABLES],
            events: [const { None }; MAX_EVENTS],
            ev_head: 0,
            ev_tail: 0,
            ev_count: 0,
            ev_dropped: 0,
        }
    }

    /// Returns whether `cable` is currently attached.
    #[must_use]
    pub fn is_connected(&self, cable: ExtconCable) -> bool {
        self.states.get(cable.index()).is_some_and(|s| s.connected)
    }

    /// Number of queued transition events currently retained in the ring.
    #[must_use]
    pub const fn event_count(&self) -> usize {
        self.ev_count
    }

    /// Number of oldest events overwritten due to ring overflow.
    #[must_use]
    pub const fn dropped_events(&self) -> u64 {
        self.ev_dropped
    }

    /// Updates `cable` attach/detach state.
    ///
    /// Returns `true` and records an [`ExtconEvent`] if the state changed, or
    /// `false` when the requested state matches the current state (no-op duplicate
    /// suppressed).
    pub fn set_state(&mut self, cable: ExtconCable, connected: bool, ts: LogicalTick) -> bool {
        let Some(state) = self.states.get_mut(cable.index()) else {
            return false;
        };
        if state.connected == connected {
            return false;
        }
        state.connected = connected;
        self.push_event(ExtconEvent {
            cable,
            connected,
            timestamp_ns: ts.0,
        });
        true
    }

    fn push_event(&mut self, event: ExtconEvent) {
        if MAX_EVENTS == 0 {
            self.ev_dropped = self.ev_dropped.saturating_add(1);
            return;
        }
        if self.ev_count == MAX_EVENTS {
            // Overwrite oldest event and advance tail.
            self.ev_tail = self
                .ev_tail
                .wrapping_add(1)
                .checked_rem(MAX_EVENTS)
                .unwrap_or(0);
            self.ev_dropped = self.ev_dropped.saturating_add(1);
        } else {
            self.ev_count = self.ev_count.saturating_add(1);
        }
        if let Some(slot) = self.events.get_mut(self.ev_head) {
            *slot = Some(event);
        }
        self.ev_head = self
            .ev_head
            .wrapping_add(1)
            .checked_rem(MAX_EVENTS)
            .unwrap_or(0);
    }

    /// Pops the oldest retained [`ExtconEvent`] in FIFO order.
    pub fn pop_event(&mut self) -> Option<ExtconEvent> {
        if self.ev_count == 0 || MAX_EVENTS == 0 {
            return None;
        }
        let ev = self.events.get_mut(self.ev_tail).and_then(Option::take)?;
        self.ev_tail = self
            .ev_tail
            .wrapping_add(1)
            .checked_rem(MAX_EVENTS)
            .unwrap_or(0);
        self.ev_count = self.ev_count.saturating_sub(1);
        Some(ev)
    }

    /// Sets or updates a typed property on `cable`.
    ///
    /// Returns `Err(Errno::Einval)` if `key` is empty or exceeds [`EXTCON_MAX_KEY_LEN`],
    /// and `Err(Errno::Enospc)` if the cable's property table is full.
    pub fn set_property(
        &mut self,
        cable: ExtconCable,
        key: &[u8],
        value: ExtconPropValue,
    ) -> Result<(), Errno> {
        if key.is_empty() || key.len() > EXTCON_MAX_KEY_LEN {
            return Err(Errno::Einval);
        }
        let state = self.states.get_mut(cable.index()).ok_or(Errno::Einval)?;
        if let Some(idx) = state.find_prop(key) {
            if let Some(prop) = state.props.get_mut(idx).and_then(Option::as_mut) {
                prop.value = value;
            }
            return Ok(());
        }
        if state.prop_len >= MAX_PROPS {
            return Err(Errno::Enospc);
        }
        let mut key_buf = [0u8; EXTCON_MAX_KEY_LEN];
        if let Some(dst) = key_buf.get_mut(..key.len()) {
            dst.copy_from_slice(key);
        }
        let prop = ExtconProp {
            key: key_buf,
            key_len: key.len(),
            value,
        };
        if let Some(slot) = state.props.get_mut(state.prop_len) {
            *slot = Some(prop);
        }
        state.prop_len = state.prop_len.saturating_add(1);
        Ok(())
    }

    /// Looks up a property value on `cable`.
    #[must_use]
    pub fn get_property(&self, cable: ExtconCable, key: &[u8]) -> Option<ExtconPropValue> {
        let state = self.states.get(cable.index())?;
        let idx = state.find_prop(key)?;
        state
            .props
            .get(idx)
            .and_then(Option::as_ref)
            .map(|p| p.value)
    }

    /// Computes a deterministic 64-bit FNV-1a digest over all cable states,
    /// properties, and queued transition events.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        for state in &self.states {
            state.hash_into(&mut hasher);
        }
        hasher.write_u64(self.ev_count as u64);
        hasher.write_u64(self.ev_dropped);
        if MAX_EVENTS > 0 {
            let mut i = 0usize;
            while i < self.ev_count {
                let idx = self
                    .ev_tail
                    .checked_add(i)
                    .and_then(|v| v.checked_rem(MAX_EVENTS))
                    .unwrap_or(0);
                if let Some(ev) = self.events.get(idx).copied().flatten() {
                    ev.hash_into(&mut hasher);
                }
                i = i.saturating_add(1);
            }
        }
        hasher.finish()
    }

    /// Verifies structural invariants across cable property tables and the event ring.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        if self.ev_count > MAX_EVENTS {
            return Err("event count exceeds ring capacity");
        }
        if MAX_EVENTS > 0 && (self.ev_head >= MAX_EVENTS || self.ev_tail >= MAX_EVENTS) {
            return Err("event ring cursor out of bounds");
        }
        for state in &self.states {
            if state.prop_len > MAX_PROPS {
                return Err("property len exceeds MAX_PROPS");
            }
        }
        Ok(())
    }
}
