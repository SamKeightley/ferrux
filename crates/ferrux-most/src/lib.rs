// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation Linux MOST (Media Oriented Systems
//! Transport) channel configuration and lifecycle table for Ferrux (`no_std`,
//! zero `unsafe`).
//!
//! Provides:
//! - [`MostDataType`]: `Control`, `Async`, `Sync`, and `Isoc`.
//! - [`MostChannelCfg`]: validated channel buffer queue configuration enforcing
//!   non-zero buffers/sizes, `subbuffer_size <= buffer_size` when non-zero,
//!   and `Control` packet size limits.
//! - [`MostChannelTable<MAX_CHANNELS>`]: fixed-capacity table supporting
//!   `register`, `enable`, `disable`, `unregister`, `get`, and `hash_state`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum allowed buffer size in bytes for a MOST `Control` channel.
pub const MOST_MAX_CTRL_BUFFER_SIZE: u16 = 64;
/// Default maximum number of registered MOST channels.
pub const MOST_DEFAULT_MAX_CHANNELS: usize = 16;

/// Supported MOST transport channel data types.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub enum MostDataType {
    /// Low-rate control message channel.
    #[default]
    Control,
    /// Asynchronous packet data channel.
    Async,
    /// Synchronous streaming channel (e.g., PCM audio).
    Sync,
    /// Isochronous streaming channel.
    Isoc,
}

impl MostDataType {
    const fn code(self) -> u32 {
        match self {
            Self::Control => 0,
            Self::Async => 1,
            Self::Sync => 2,
            Self::Isoc => 3,
        }
    }
}

/// Configuration parameters for a Linux MOST channel buffer queue.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MostChannelCfg {
    /// Transport data type.
    pub data_type: MostDataType,
    /// `true` for transmit (TX), `false` for receive (RX).
    pub direction_tx: bool,
    /// Number of queued buffers (must be non-zero).
    pub num_buffers: u16,
    /// Size of each buffer in bytes (must be non-zero).
    pub buffer_size: u16,
    /// Subbuffer size in bytes (`0` if unused; otherwise `<= buffer_size`).
    pub subbuffer_size: u16,
    /// Packets aggregated per bus transaction.
    pub packets_per_xact: u16,
}

impl MostChannelCfg {
    /// Validates buffer counts, sizes, subbuffer bounds, and control-channel limits.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.num_buffers == 0 || self.buffer_size == 0 {
            return Err(Errno::Einval);
        }
        if self.subbuffer_size != 0 && self.subbuffer_size > self.buffer_size {
            return Err(Errno::Einval);
        }
        if matches!(self.data_type, MostDataType::Control)
            && self.buffer_size > MOST_MAX_CTRL_BUFFER_SIZE
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes total allocated queue size in bytes using checked arithmetic.
    pub fn total_queue_bytes(&self) -> Result<u64, Errno> {
        self.validate()?;
        u64::from(self.num_buffers)
            .checked_mul(u64::from(self.buffer_size))
            .ok_or(Errno::Eoverflow)
    }
}

/// Registered MOST channel entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MostChannel {
    /// Numeric channel identifier.
    pub id: u32,
    /// Validated channel configuration.
    pub cfg: MostChannelCfg,
    /// Whether the channel is currently enabled.
    pub enabled: bool,
}

/// Deterministic, fixed-capacity MOST channel lifecycle table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MostChannelTable<const MAX_CHANNELS: usize = MOST_DEFAULT_MAX_CHANNELS> {
    channels: [Option<MostChannel>; MAX_CHANNELS],
}

impl<const MAX_CHANNELS: usize> Default for MostChannelTable<MAX_CHANNELS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_CHANNELS: usize> MostChannelTable<MAX_CHANNELS> {
    /// Creates an empty MOST channel table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            channels: [None; MAX_CHANNELS],
        }
    }

    /// Registers a new disabled channel after validating `cfg`.
    ///
    /// Returns [`Errno::Einval`] for invalid configuration,
    /// [`Errno::Eexist`] if `id` is already registered, and
    /// [`Errno::Enospc`] if the table is full.
    pub fn register(&mut self, id: u32, cfg: MostChannelCfg) -> Result<(), Errno> {
        cfg.validate()?;
        if self
            .channels
            .iter()
            .any(|c| matches!(c, Some(ch) if ch.id == id))
        {
            return Err(Errno::Eexist);
        }
        let slot = self
            .channels
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(MostChannel {
            id,
            cfg,
            enabled: false,
        });
        Ok(())
    }

    /// Enables a registered channel.
    pub fn enable(&mut self, id: u32) -> Result<(), Errno> {
        let ch = self
            .channels
            .iter_mut()
            .flatten()
            .find(|c| c.id == id)
            .ok_or(Errno::Enoent)?;
        ch.enabled = true;
        Ok(())
    }

    /// Disables a registered channel.
    pub fn disable(&mut self, id: u32) -> Result<(), Errno> {
        let ch = self
            .channels
            .iter_mut()
            .flatten()
            .find(|c| c.id == id)
            .ok_or(Errno::Enoent)?;
        ch.enabled = false;
        Ok(())
    }

    /// Unregisters a channel by `id`.
    pub fn unregister(&mut self, id: u32) -> Result<(), Errno> {
        let slot = self
            .channels
            .iter_mut()
            .find(|c| matches!(c, Some(ch) if ch.id == id))
            .ok_or(Errno::Enoent)?;
        *slot = None;
        Ok(())
    }

    /// Returns a reference to a registered channel by `id`.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<&MostChannel> {
        self.channels.iter().flatten().find(|c| c.id == id)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        for ch in self.channels.iter().flatten() {
            h.write_u32(ch.id);
            h.write_u32(ch.cfg.data_type.code());
            h.write_u32(u32::from(ch.cfg.direction_tx));
            h.write_u32(u32::from(ch.cfg.num_buffers));
            h.write_u32(u32::from(ch.cfg.buffer_size));
            h.write_u32(u32::from(ch.cfg.subbuffer_size));
            h.write_u32(u32::from(ch.cfg.packets_per_xact));
            h.write_u32(u32::from(ch.enabled));
        }
        h.finish()
    }
}
