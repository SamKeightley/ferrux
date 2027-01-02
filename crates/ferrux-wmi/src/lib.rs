//! Deterministic, fixed-capacity ACPI-WMI `_WDG` directory and event dispatcher.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - [`WdgEntry`]: 20-byte little-endian ACPI `_WDG` GUID directory entry codec
//!   with flag helpers (`EXPENSIVE`, `METHOD`, `STRING`, `EVENT`).
//! - [`WmiRegistry`]: fixed-capacity registration (`EEXIST`/`ENOSPC`), GUID and
//!   `notify_id` lookup, and bounded FIFO event dispatch queue.
//! - Deterministic [`WmiRegistry::hash_state`] helper using [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of one ACPI `_WDG` directory entry.
pub const WDG_ENTRY_LEN: usize = 20;

/// ACPI-WMI flag: data block is expensive to collect.
pub const ACPI_WMI_EXPENSIVE: u8 = 0x01;
/// ACPI-WMI flag: GUID represents a WMI method block.
pub const ACPI_WMI_METHOD: u8 = 0x02;
/// ACPI-WMI flag: data block encodes an ASCII/UTF-16 string.
pub const ACPI_WMI_STRING: u8 = 0x04;
/// ACPI-WMI flag: GUID represents a WMI notification event (`object_id[0]` is `notify_id`).
pub const ACPI_WMI_EVENT: u8 = 0x08;
const ACPI_WMI_VALID_FLAGS: u8 =
    ACPI_WMI_EXPENSIVE | ACPI_WMI_METHOD | ACPI_WMI_STRING | ACPI_WMI_EVENT;

/// Default maximum number of `_WDG` entries in [`WmiRegistry`].
pub const DEFAULT_MAX_ENTRIES: usize = 16;
/// Default bounded event queue capacity in [`WmiRegistry`].
pub const DEFAULT_EVENT_QUEUE_CAP: usize = 16;

/// 20-byte ACPI-WMI `_WDG` GUID directory entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct WdgEntry {
    pub guid: [u8; 16],
    /// Two-byte ACPI method/data object ID suffix, or `[notify_id, reserved]` for event entries.
    pub object_id: [u8; 2],
    pub instance_count: u8,
    pub flags: u8,
}

impl WdgEntry {
    /// Returns the `notify_id` byte for [`ACPI_WMI_EVENT`] entries.
    #[must_use]
    pub const fn notify_id(&self) -> Option<u8> {
        if self.is_event() {
            Some(self.object_id[0])
        } else {
            None
        }
    }

    #[must_use]
    pub const fn is_expensive(&self) -> bool {
        (self.flags & ACPI_WMI_EXPENSIVE) != 0
    }

    #[must_use]
    pub const fn is_method(&self) -> bool {
        (self.flags & ACPI_WMI_METHOD) != 0
    }

    #[must_use]
    pub const fn is_string(&self) -> bool {
        (self.flags & ACPI_WMI_STRING) != 0
    }

    #[must_use]
    pub const fn is_event(&self) -> bool {
        (self.flags & ACPI_WMI_EVENT) != 0
    }

    /// Encodes the entry into the first 20 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if (self.flags & !ACPI_WMI_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if dst.len() < WDG_ENTRY_LEN {
            return Err(Errno::Enospc);
        }
        if let Some(g_dst) = dst.get_mut(..16) {
            g_dst.copy_from_slice(&self.guid);
        }
        if let Some(o_dst) = dst.get_mut(16..18) {
            o_dst.copy_from_slice(&self.object_id);
        }
        if let Some(b) = dst.get_mut(18) {
            *b = self.instance_count;
        }
        if let Some(b) = dst.get_mut(19) {
            *b = self.flags;
        }
        Ok(WDG_ENTRY_LEN)
    }

    /// Decodes a 20-byte `_WDG` directory entry from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < WDG_ENTRY_LEN {
            return Err(Errno::Einval);
        }
        let flags = *src.get(19).ok_or(Errno::Einval)?;
        if (flags & !ACPI_WMI_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let g_slice = src.get(..16).ok_or(Errno::Einval)?;
        let mut guid = [0u8; 16];
        guid.copy_from_slice(g_slice);
        let o_slice = src.get(16..18).ok_or(Errno::Einval)?;
        let mut object_id = [0u8; 2];
        object_id.copy_from_slice(o_slice);
        let instance_count = *src.get(18).ok_or(Errno::Einval)?;
        Ok(Self {
            guid,
            object_id,
            instance_count,
            flags,
        })
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.guid);
        hasher.write_bytes(&self.object_id);
        hasher.write_bytes(&[self.instance_count, self.flags]);
    }
}

/// Dispatched ACPI-WMI event record.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WmiEvent {
    pub notify_id: u8,
    pub guid: [u8; 16],
    pub instance: u8,
}

impl WmiEvent {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.notify_id, self.instance]);
        hasher.write_bytes(&self.guid);
    }
}

/// Fixed-capacity ACPI-WMI GUID registry and bounded event dispatch queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiRegistry<
    const MAX_ENTRIES: usize = DEFAULT_MAX_ENTRIES,
    const EVENT_CAP: usize = DEFAULT_EVENT_QUEUE_CAP,
> {
    entries: [Option<WdgEntry>; MAX_ENTRIES],
    entry_count: usize,
    events: [Option<WmiEvent>; EVENT_CAP],
    ev_head: usize,
    ev_tail: usize,
    ev_count: usize,
}

impl<const MAX_ENTRIES: usize, const EVENT_CAP: usize> Default
    for WmiRegistry<MAX_ENTRIES, EVENT_CAP>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_ENTRIES: usize, const EVENT_CAP: usize> WmiRegistry<MAX_ENTRIES, EVENT_CAP> {
    /// Creates an empty WMI registry and event queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_ENTRIES],
            entry_count: 0,
            events: [None; EVENT_CAP],
            ev_head: 0,
            ev_tail: 0,
            ev_count: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.entry_count
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    #[must_use]
    pub const fn event_len(&self) -> usize {
        self.ev_count
    }

    /// Registers a `_WDG` directory entry.
    ///
    /// Returns [`Errno::Einval`] for unknown flags, [`Errno::Eexist`] for a
    /// duplicate GUID, or [`Errno::Enospc`] when the registry is full.
    pub fn register(&mut self, entry: WdgEntry) -> Result<(), Errno> {
        if (entry.flags & !ACPI_WMI_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if self.find_by_guid(&entry.guid).is_some() {
            return Err(Errno::Eexist);
        }
        if self.entry_count >= MAX_ENTRIES {
            return Err(Errno::Enospc);
        }
        let slot = self
            .entries
            .get_mut(self.entry_count)
            .ok_or(Errno::Enospc)?;
        *slot = Some(entry);
        self.entry_count = self.entry_count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Looks up a registered `_WDG` entry by its 16-byte GUID.
    #[must_use]
    pub fn find_by_guid(&self, guid: &[u8; 16]) -> Option<&WdgEntry> {
        for idx in 0..self.entry_count {
            if let Some(Some(entry)) = self.entries.get(idx)
                && &entry.guid == guid
            {
                return Some(entry);
            }
        }
        None
    }

    /// Looks up a registered [`ACPI_WMI_EVENT`] entry by its `notify_id`.
    #[must_use]
    pub fn find_by_notify_id(&self, notify_id: u8) -> Option<&WdgEntry> {
        for idx in 0..self.entry_count {
            if let Some(Some(entry)) = self.entries.get(idx)
                && entry.notify_id() == Some(notify_id)
            {
                return Some(entry);
            }
        }
        None
    }

    /// Resolves `notify_id` and enqueues a [`WmiEvent`] onto the bounded queue.
    pub fn dispatch_event(&mut self, notify_id: u8, instance: u8) -> Result<WmiEvent, Errno> {
        let entry = *self.find_by_notify_id(notify_id).ok_or(Errno::Enoent)?;
        if entry.instance_count == 0 || instance >= entry.instance_count {
            return Err(Errno::Einval);
        }
        if EVENT_CAP == 0 || self.ev_count >= EVENT_CAP {
            return Err(Errno::Eagain);
        }
        let event = WmiEvent {
            notify_id,
            guid: entry.guid,
            instance,
        };
        let slot = self.events.get_mut(self.ev_tail).ok_or(Errno::Einval)?;
        *slot = Some(event);
        let next_raw = self.ev_tail.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.ev_tail = next_raw.checked_rem(EVENT_CAP).ok_or(Errno::Einval)?;
        self.ev_count = self.ev_count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(event)
    }

    /// Pops the oldest queued [`WmiEvent`], returning [`Errno::Eagain`] if empty.
    pub fn pop_event(&mut self) -> Result<WmiEvent, Errno> {
        if EVENT_CAP == 0 || self.ev_count == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.events.get_mut(self.ev_head).ok_or(Errno::Einval)?;
        let event = slot.take().ok_or(Errno::Einval)?;
        let next_raw = self.ev_head.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.ev_head = next_raw.checked_rem(EVENT_CAP).ok_or(Errno::Einval)?;
        self.ev_count = self.ev_count.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(event)
    }

    /// Computes a deterministic FNV-1a digest of registered entries and queued events.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.entry_count as u64);
        for idx in 0..self.entry_count {
            if let Some(Some(entry)) = self.entries.get(idx) {
                entry.hash_into(&mut hasher);
            }
        }
        hasher.write_u64(self.ev_count as u64);
        for step in 0..self.ev_count {
            if EVENT_CAP > 0
                && let Ok(raw) = self.ev_head.checked_add(step).ok_or(Errno::Eoverflow)
                && let Ok(slot_idx) = raw.checked_rem(EVENT_CAP).ok_or(Errno::Einval)
                && let Some(Some(ev)) = self.events.get(slot_idx)
            {
                ev.hash_into(&mut hasher);
            }
        }
        hasher.finish()
    }
}
