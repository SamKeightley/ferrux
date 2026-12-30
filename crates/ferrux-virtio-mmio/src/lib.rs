// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation VirtIO MMIO v2 transport register bank &
//! device initialization state machine (`no_std`, zero `unsafe`, zero heap
//! allocation).
//!
//! Provides:
//! - Standard VirtIO MMIO v2 register offsets and status/interrupt bit
//!   constants.
//! - [`VirtioMmio`] enforcing feature negotiation (`DRIVER_FEATURES &
//!   !DEVICE_FEATURES` rejected with `STATUS_FEATURES_OK` cleared), device
//!   lifecycle transitions, queue selection/size/ready checks, and W1C
//!   interrupt acknowledgement.
//! - Deterministic [`VirtioMmio::hash_state`] and
//!   [`VirtioMmio::verify_invariants`] helpers for deterministic simulation
//!   testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// VirtIO MMIO magic value (`"virt"` in little-endian).
pub const MAGIC_VALUE: u32 = 0x7472_6976;
/// VirtIO MMIO modern transport version (v2).
pub const VERSION: u32 = 2;

/// Maximum number of queues supported by [`VirtioMmio`].
pub const MAX_QUEUES: usize = 8;

// VirtIO MMIO v2 register offsets.
pub const REG_MAGIC_VALUE: u32 = 0x000;
pub const REG_VERSION: u32 = 0x004;
pub const REG_DEVICE_ID: u32 = 0x008;
pub const REG_VENDOR_ID: u32 = 0x00c;
pub const REG_DEVICE_FEATURES: u32 = 0x010;
pub const REG_DEVICE_FEATURES_SEL: u32 = 0x014;
pub const REG_DRIVER_FEATURES: u32 = 0x020;
pub const REG_DRIVER_FEATURES_SEL: u32 = 0x024;
pub const REG_QUEUE_SEL: u32 = 0x030;
pub const REG_QUEUE_NUM_MAX: u32 = 0x034;
pub const REG_QUEUE_NUM: u32 = 0x038;
pub const REG_QUEUE_READY: u32 = 0x044;
pub const REG_QUEUE_NOTIFY: u32 = 0x050;
pub const REG_INTERRUPT_STATUS: u32 = 0x060;
pub const REG_INTERRUPT_ACK: u32 = 0x064;
pub const REG_STATUS: u32 = 0x070;
pub const REG_CONFIG_GENERATION: u32 = 0x0fc;

// VirtIO device status bits.
pub const STATUS_ACKNOWLEDGE: u32 = 0x01;
pub const STATUS_DRIVER: u32 = 0x02;
pub const STATUS_DRIVER_OK: u32 = 0x04;
pub const STATUS_FEATURES_OK: u32 = 0x08;
pub const STATUS_DEVICE_NEEDS_RESET: u32 = 0x40;
pub const STATUS_FAILED: u32 = 0x80;

// Alias shorthand status constants.
pub const ACKNOWLEDGE: u32 = STATUS_ACKNOWLEDGE;
pub const DRIVER: u32 = STATUS_DRIVER;
pub const DRIVER_OK: u32 = STATUS_DRIVER_OK;
pub const FEATURES_OK: u32 = STATUS_FEATURES_OK;
pub const DEVICE_NEEDS_RESET: u32 = STATUS_DEVICE_NEEDS_RESET;
pub const FAILED: u32 = STATUS_FAILED;

// VirtIO MMIO interrupt status bits.
pub const INT_USED_RING: u32 = 0x01;
pub const INT_CONFIG_CHANGE: u32 = 0x02;

/// Per-queue configuration tracked by [`VirtioMmio`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct QueueConfig {
    pub num_max: u32,
    pub num: u32,
    pub ready: bool,
}

impl QueueConfig {
    const fn empty(num_max: u32) -> Self {
        Self {
            num_max,
            num: 0,
            ready: false,
        }
    }
}

/// Deterministic, zero-allocation VirtIO MMIO v2 register bank.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct VirtioMmio {
    device_id: u32,
    vendor_id: u32,
    device_features: u64,
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: usize,
    num_queues: usize,
    queues: [QueueConfig; MAX_QUEUES],
    interrupt_status: u32,
    status: u32,
    config_generation: u32,
    last_notified_queue: Option<u32>,
    notify_count: u64,
}

impl VirtioMmio {
    /// Creates a new VirtIO MMIO v2 transport with `num_queues` (`1..=MAX_QUEUES`)
    /// each advertising `queue_num_max` (`> 0`).
    pub fn new(
        device_id: u32,
        vendor_id: u32,
        device_features: u64,
        num_queues: usize,
        queue_num_max: u32,
    ) -> Result<Self, Errno> {
        if num_queues == 0 || num_queues > MAX_QUEUES || queue_num_max == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            device_id,
            vendor_id,
            device_features,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            num_queues,
            queues: [QueueConfig::empty(queue_num_max); MAX_QUEUES],
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            last_notified_queue: None,
            notify_count: 0,
        })
    }

    /// Reads a 32-bit MMIO v2 register at `offset`.
    pub fn read_reg(&self, offset: u32) -> Result<u32, Errno> {
        match offset {
            REG_MAGIC_VALUE => Ok(MAGIC_VALUE),
            REG_VERSION => Ok(VERSION),
            REG_DEVICE_ID => Ok(self.device_id),
            REG_VENDOR_ID => Ok(self.vendor_id),
            REG_DEVICE_FEATURES => Ok(select_word(self.device_features, self.device_features_sel)),
            REG_QUEUE_NUM_MAX => Ok(self
                .queues
                .get(self.queue_sel)
                .map_or(0, |q| q.num_max)),
            REG_QUEUE_READY => Ok(u32::from(
                self.queues.get(self.queue_sel).is_some_and(|q| q.ready),
            )),
            REG_INTERRUPT_STATUS => Ok(self.interrupt_status),
            REG_STATUS => Ok(self.status),
            REG_CONFIG_GENERATION => Ok(self.config_generation),
            _ => Err(Errno::Einval),
        }
    }

    /// Writes a 32-bit MMIO v2 register at `offset`.
    pub fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), Errno> {
        match offset {
            REG_DEVICE_FEATURES_SEL => {
                self.device_features_sel = value;
                Ok(())
            }
            REG_DRIVER_FEATURES_SEL => {
                self.driver_features_sel = value;
                Ok(())
            }
            REG_DRIVER_FEATURES => self.write_driver_features(value),
            REG_QUEUE_SEL => {
                let idx = usize::try_from(value).map_err(|_| Errno::Einval)?;
                if idx >= self.num_queues {
                    return Err(Errno::Einval);
                }
                self.queue_sel = idx;
                Ok(())
            }
            REG_QUEUE_NUM => {
                let q = self
                    .queues
                    .get_mut(self.queue_sel)
                    .ok_or(Errno::Einval)?;
                if q.ready {
                    return Err(Errno::Eperm);
                }
                if value == 0 || value > q.num_max {
                    return Err(Errno::Einval);
                }
                q.num = value;
                Ok(())
            }
            REG_QUEUE_READY => {
                let q = self
                    .queues
                    .get_mut(self.queue_sel)
                    .ok_or(Errno::Einval)?;
                match value {
                    0 => {
                        q.ready = false;
                        Ok(())
                    }
                    1 => {
                        if q.num == 0 || q.num > q.num_max {
                            return Err(Errno::Einval);
                        }
                        q.ready = true;
                        Ok(())
                    }
                    _ => Err(Errno::Einval),
                }
            }
            REG_QUEUE_NOTIFY => {
                if (self.status & STATUS_DRIVER_OK) == 0 {
                    return Err(Errno::Eperm);
                }
                let idx = usize::try_from(value).map_err(|_| Errno::Einval)?;
                if idx >= self.num_queues {
                    return Err(Errno::Einval);
                }
                let q = self.queues.get(idx).ok_or(Errno::Einval)?;
                if !q.ready {
                    return Err(Errno::Einval);
                }
                self.last_notified_queue = Some(value);
                self.notify_count = self.notify_count.saturating_add(1);
                Ok(())
            }
            REG_INTERRUPT_ACK => {
                self.interrupt_status &= !value;
                Ok(())
            }
            REG_STATUS => self.write_status(value),
            _ => Err(Errno::Einval),
        }
    }

    fn write_driver_features(&mut self, value: u32) -> Result<(), Errno> {
        if (self.status & (STATUS_FEATURES_OK | STATUS_DRIVER_OK)) != 0 {
            return Err(Errno::Eperm);
        }
        match self.driver_features_sel {
            0 => {
                self.driver_features =
                    (self.driver_features & 0xffff_ffff_0000_0000) | u64::from(value);
                Ok(())
            }
            1 => {
                self.driver_features =
                    (self.driver_features & 0x0000_0000_ffff_ffff) | (u64::from(value) << 32);
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    fn write_status(&mut self, value: u32) -> Result<(), Errno> {
        if value == 0 {
            self.reset();
            return Ok(());
        }

        // If DRIVER_OK is requested, FEATURES_OK must be established.
        if (value & STATUS_DRIVER_OK) != 0 && (value & STATUS_FEATURES_OK) == 0 {
            return Err(Errno::Eperm);
        }

        // Validate negotiated features when FEATURES_OK is asserted.
        if (value & STATUS_FEATURES_OK) != 0
            && (self.driver_features & !self.device_features) != 0
        {
            self.status = value & !STATUS_FEATURES_OK;
            return Err(Errno::Einval);
        }

        self.status = value;
        Ok(())
    }

    /// Resets the transport back to initial post-reset state.
    pub fn reset(&mut self) {
        self.device_features_sel = 0;
        self.driver_features = 0;
        self.driver_features_sel = 0;
        self.queue_sel = 0;
        for q in &mut self.queues {
            q.num = 0;
            q.ready = false;
        }
        self.interrupt_status = 0;
        self.status = 0;
        self.last_notified_queue = None;
    }

    /// Sets interrupt status bits (device -> driver).
    pub fn raise_interrupt(&mut self, bits: u32) {
        self.interrupt_status |= bits;
    }

    /// Increments the device configuration generation counter.
    pub fn bump_config_generation(&mut self) {
        self.config_generation = self.config_generation.wrapping_add(1);
    }

    /// Returns the most recently notified queue index, if any.
    #[must_use]
    pub const fn last_notified_queue(&self) -> Option<u32> {
        self.last_notified_queue
    }

    /// Returns the total count of accepted queue notifications.
    #[must_use]
    pub const fn notify_count(&self) -> u64 {
        self.notify_count
    }

    /// Returns the currently accumulated 64-bit driver feature mask.
    #[must_use]
    pub const fn driver_features(&self) -> u64 {
        self.driver_features
    }

    /// Returns the current device status register value.
    #[must_use]
    pub const fn status(&self) -> u32 {
        self.status
    }

    /// Returns the configuration of queue `idx` if within `num_queues`.
    #[must_use]
    pub fn queue_state(&self, idx: usize) -> Option<QueueConfig> {
        if idx >= self.num_queues {
            return None;
        }
        self.queues.get(idx).copied()
    }

    /// Verifies transport state invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.num_queues == 0 || self.num_queues > MAX_QUEUES || self.queue_sel >= self.num_queues
        {
            return false;
        }
        if (self.status & STATUS_FEATURES_OK) != 0
            && (self.driver_features & !self.device_features) != 0
        {
            return false;
        }
        for q in self.queues.iter().take(self.num_queues) {
            if q.ready && (q.num == 0 || q.num > q.num_max) {
                return false;
            }
        }
        true
    }

    /// Computes a deterministic 64-bit FNV-1a state digest.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.device_id);
        hasher.write_u32(self.vendor_id);
        hasher.write_u64(self.device_features);
        hasher.write_u32(self.device_features_sel);
        hasher.write_u64(self.driver_features);
        hasher.write_u32(self.driver_features_sel);
        hasher.write_u64(self.queue_sel as u64);
        hasher.write_u64(self.num_queues as u64);
        for q in self.queues.iter().take(self.num_queues) {
            hasher.write_u32(q.num_max);
            hasher.write_u32(q.num);
            hasher.write_u32(u32::from(q.ready));
        }
        hasher.write_u32(self.interrupt_status);
        hasher.write_u32(self.status);
        hasher.write_u32(self.config_generation);
        hasher.write_u64(self.notify_count);
        hasher.finish()
    }
}

const fn select_word(val: u64, sel: u32) -> u32 {
    match sel {
        0 => val as u32,
        1 => (val >> 32) as u32,
        _ => 0,
    }
}
