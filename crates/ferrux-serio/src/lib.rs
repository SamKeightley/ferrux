// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation Linux `serio` serial input device and PS/2
//! byte-stream ring buffer model for Ferrux (`no_std`, zero `unsafe`).
//!
//! Provides:
//! - [`SerioType`] (`Xt`, `I8042`, `Rs232`, `HilMlc`, `PsSer`, `I8042Xl`).
//! - [`SerioId`] matching Linux `serio_device_id` with wildcard matching.
//! - [`SerioFlag`] constants (`TIMEOUT`, `PARITY`, `FRAME`, `OOB_DATA`).
//! - [`SerioPort<CAP>`]: fixed-capacity RX byte ring buffer with per-byte
//!   flags, `push_byte` (`ENOSPC`), `pop_byte` (`EAGAIN`), `pending`,
//!   `dropped`, `clear`, and deterministic `hash_state`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default RX ring buffer capacity in bytes.
pub const SERIO_DEFAULT_RING_CAP: usize = 64;
/// Wildcard byte value in `serio_device_id` matching rules.
pub const SERIO_ANY: u8 = 0xFF;

/// Flag: byte receive timed out.
pub const SERIO_TIMEOUT: u8 = 1;
/// Flag: parity error on received byte.
pub const SERIO_PARITY: u8 = 2;
/// Flag: framing error on received byte.
pub const SERIO_FRAME: u8 = 4;
/// Flag: out-of-band data byte.
pub const SERIO_OOB_DATA: u8 = 8;
/// Bitmask of all valid `serio` byte flags.
pub const SERIO_FLAGS_VALID_MASK: u8 = SERIO_TIMEOUT | SERIO_PARITY | SERIO_FRAME | SERIO_OOB_DATA;

/// Namespace alias for `serio` per-byte flag constants.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SerioFlag;

impl SerioFlag {
    /// Byte receive timed out (`1`).
    pub const TIMEOUT: u8 = SERIO_TIMEOUT;
    /// Parity error on received byte (`2`).
    pub const PARITY: u8 = SERIO_PARITY;
    /// Framing error on received byte (`4`).
    pub const FRAME: u8 = SERIO_FRAME;
    /// Out-of-band data byte (`8`).
    pub const OOB_DATA: u8 = SERIO_OOB_DATA;
}

/// Linux `serio` bus interface types.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum SerioType {
    /// PC/XT keyboard interface.
    Xt = 0x00,
    /// Intel 8042 PS/2 controller (raw).
    #[default]
    I8042 = 0x01,
    /// RS-232 serial port.
    Rs232 = 0x02,
    /// HP HIL MLC interface.
    HilMlc = 0x03,
    /// Parallel-serial interface.
    PsSer = 0x05,
    /// Intel 8042 PS/2 controller (translated set 1).
    I8042Xl = 0x06,
}

impl SerioType {
    /// Returns the raw numeric `SERIO_*` type value.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        self as u8
    }
}

/// Device identifier matching Linux `struct serio_device_id`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SerioId {
    /// Interface type.
    pub serio_type: SerioType,
    /// Protocol identifier (`0xFF` acts as wildcard when matching).
    pub proto: u8,
    /// Device ID (`0xFF` acts as wildcard when matching).
    pub id: u8,
    /// Extra matching byte (`0xFF` acts as wildcard when matching).
    pub extra: u8,
}

impl SerioId {
    /// Creates a new [`SerioId`].
    #[must_use]
    pub const fn new(serio_type: SerioType, proto: u8, id: u8, extra: u8) -> Self {
        Self {
            serio_type,
            proto,
            id,
            extra,
        }
    }

    /// Returns `true` if `self` (as a driver match pattern) matches `dev`.
    #[must_use]
    pub const fn matches(&self, dev: &Self) -> bool {
        if self.serio_type.to_raw() != dev.serio_type.to_raw() {
            return false;
        }
        let proto_ok = self.proto == SERIO_ANY || self.proto == dev.proto;
        let id_ok = self.id == SERIO_ANY || self.id == dev.id;
        let extra_ok = self.extra == SERIO_ANY || self.extra == dev.extra;
        proto_ok && id_ok && extra_ok
    }
}

/// Single buffered byte and its associated `serio` status flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct SerioEntry {
    /// Received byte value.
    pub data: u8,
    /// Bitmask of `SERIO_*` flags for this byte.
    pub flags: u8,
}

/// Deterministic, fixed-capacity `serio` RX ring buffer port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerioPort<const CAP: usize = SERIO_DEFAULT_RING_CAP> {
    id: SerioId,
    ring: [SerioEntry; CAP],
    head: usize,
    tail: usize,
    count: usize,
    dropped: u64,
}

impl<const CAP: usize> SerioPort<CAP> {
    /// Creates a new empty `serio` port with device identifier `id`.
    #[must_use]
    pub const fn new(id: SerioId) -> Self {
        Self {
            id,
            ring: [SerioEntry { data: 0, flags: 0 }; CAP],
            head: 0,
            tail: 0,
            count: 0,
            dropped: 0,
        }
    }

    /// Returns the port's [`SerioId`].
    #[must_use]
    pub const fn id(&self) -> SerioId {
        self.id
    }

    /// Returns the number of unread bytes currently queued.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.count
    }

    /// Returns the total number of bytes dropped due to ring overflow.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Clears all buffered bytes (preserving cumulative `dropped` count).
    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }

    /// Enqueues a received byte with associated `SerioFlag` bits.
    ///
    /// Returns [`Errno::Einval`] for unknown flag bits, or increments
    /// `dropped` and returns [`Errno::Enospc`] when the ring is full.
    pub fn push_byte(&mut self, data: u8, flags: u8) -> Result<(), Errno> {
        if (flags & !SERIO_FLAGS_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if CAP == 0 || self.count >= CAP {
            self.dropped = self.dropped.saturating_add(1);
            return Err(Errno::Enospc);
        }
        let slot = self.ring.get_mut(self.tail).ok_or(Errno::Enospc)?;
        *slot = SerioEntry { data, flags };
        self.tail = self
            .tail
            .checked_add(1)
            .and_then(|n| n.checked_rem(CAP))
            .unwrap_or(0);
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    /// Dequeues the oldest buffered byte and its flags.
    ///
    /// Returns [`Errno::Eagain`] when the ring is empty.
    pub fn pop_byte(&mut self) -> Result<SerioEntry, Errno> {
        if self.count == 0 || CAP == 0 {
            return Err(Errno::Eagain);
        }
        let entry = *self.ring.get(self.head).ok_or(Errno::Eagain)?;
        self.head = self
            .head
            .checked_add(1)
            .and_then(|n| n.checked_rem(CAP))
            .unwrap_or(0);
        self.count = self.count.saturating_sub(1);
        Ok(entry)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the port state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(u32::from(self.id.serio_type.to_raw()));
        h.write_u32(u32::from(self.id.proto));
        h.write_u32(u32::from(self.id.id));
        h.write_u32(u32::from(self.id.extra));
        h.write_u64(u64::try_from(self.count).unwrap_or(0));
        h.write_u64(self.dropped);
        let mut i = 0usize;
        while i < self.count {
            let idx = self
                .head
                .checked_add(i)
                .and_then(|n| n.checked_rem(CAP))
                .unwrap_or(0);
            if let Some(entry) = self.ring.get(idx) {
                h.write_u32(u32::from(entry.data));
                h.write_u32(u32::from(entry.flags));
            }
            i = i.saturating_add(1);
        }
        h.finish()
    }
}
