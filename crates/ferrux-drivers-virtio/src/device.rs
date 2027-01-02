// SPDX-License-Identifier: GPL-2.0-only
//! Common VirtIO 1.2 device identifiers, DMA apertures, feature negotiation, and lifecycle state.

use ferrux_types::{DeterministicHasher, Errno};

/// Common VirtIO 1.2 feature bit: event index suppression.
pub const VIRTIO_RING_F_EVENT_IDX: u64 = 1u64 << 29;
/// Common VirtIO 1.2 feature bit: modern spec compliance.
pub const VIRTIO_F_VERSION_1: u64 = 1u64 << 32;
/// Common VirtIO 1.2 feature bit: packed virtqueue layout.
pub const VIRTIO_F_RING_PACKED: u64 = 1u64 << 34;

/// VirtIO device status bit: guest OS has found the device and recognized it.
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
/// VirtIO device status bit: guest OS knows how to drive the device.
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
/// VirtIO device status bit: driver is set up and ready to drive the device.
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
/// VirtIO device status bit: driver has acknowledged all understood features.
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
/// VirtIO device status bit: device has experienced an unrecoverable error.
pub const VIRTIO_STATUS_DEVICE_NEEDS_RESET: u8 = 64;
/// VirtIO device status bit: guest has given up on the device.
pub const VIRTIO_STATUS_FAILED: u8 = 128;

/// Canonical VirtIO device type identifiers per VirtIO 1.2 section 5.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum VirtioDeviceKind {
    Net = 1,
    Blk = 2,
    Console = 3,
    Rng = 4,
}

impl VirtioDeviceKind {
    /// Returns the numeric VirtIO device ID.
    #[must_use]
    pub const fn device_id(self) -> u32 {
        match self {
            Self::Net => 1,
            Self::Blk => 2,
            Self::Console => 3,
            Self::Rng => 4,
        }
    }
}

/// Validated guest physical or IOMMU-translated DMA address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DmaAddr(pub u64);

impl DmaAddr {
    /// Returns `true` when the address is aligned to `align` (must be power of two).
    #[must_use]
    pub const fn is_aligned(self, align: u64) -> bool {
        if align == 0 || !align.is_power_of_two() {
            return false;
        }
        (self.0 & align.wrapping_sub(1)) == 0
    }

    /// Checked addition returning `None` on overflow.
    #[must_use]
    pub const fn checked_add(self, offset: u64) -> Option<Self> {
        match self.0.checked_add(offset) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// Contiguous IOMMU DMA memory aperture allowed for a device's virtqueue buffers.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DmaWindow {
    pub base: DmaAddr,
    pub len: u64,
}

impl DmaWindow {
    /// Validates that `[addr, addr + size)` fits strictly within this DMA window without overflow.
    pub const fn validate_range(self, addr: DmaAddr, size: u64) -> Result<(), Errno> {
        if size == 0 {
            return Err(Errno::Einval);
        }
        let end = match addr.checked_add(size) {
            Some(e) => e.0,
            None => return Err(Errno::Eoverflow),
        };
        let win_end = match self.base.checked_add(self.len) {
            Some(e) => e.0,
            None => return Err(Errno::Eoverflow),
        };
        if addr.0 < self.base.0 || end > win_end {
            return Err(Errno::Efault);
        }
        Ok(())
    }
}

/// Bitmask wrapper for VirtIO 64-bit device/driver feature negotiation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct FeatureSet(pub u64);

impl FeatureSet {
    #[must_use]
    pub const fn new(bits: u64) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn contains(self, flag: u64) -> bool {
        (self.0 & flag) == flag
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

/// Tracks deterministic VirtIO feature negotiation state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct FeatureNegotiation {
    offered: FeatureSet,
    driver_requested: FeatureSet,
    negotiated: FeatureSet,
    finalized: bool,
}

impl FeatureNegotiation {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            offered: FeatureSet(0),
            driver_requested: FeatureSet(0),
            negotiated: FeatureSet(0),
            finalized: false,
        }
    }

    #[must_use]
    pub const fn offered(&self) -> FeatureSet {
        self.offered
    }

    #[must_use]
    pub const fn driver_requested(&self) -> FeatureSet {
        self.driver_requested
    }

    #[must_use]
    pub const fn negotiated(&self) -> FeatureSet {
        self.negotiated
    }

    #[must_use]
    pub const fn is_finalized(&self) -> bool {
        self.finalized
    }

    /// Negotiates `driver_want` against `offered`. Rejects any unoffered feature bit.
    pub fn negotiate(
        &mut self,
        offered: FeatureSet,
        driver_want: FeatureSet,
    ) -> Result<FeatureSet, Errno> {
        if self.finalized {
            return Err(Errno::Ebusy);
        }
        if (driver_want.0 & !offered.0) != 0 {
            return Err(Errno::Einval);
        }
        self.offered = offered;
        self.driver_requested = driver_want;
        self.negotiated = offered.intersection(driver_want);
        Ok(self.negotiated)
    }

    /// Locks the negotiated feature set (`FEATURES_OK`).
    pub fn finalize(&mut self) -> Result<FeatureSet, Errno> {
        if self.offered.contains(VIRTIO_F_VERSION_1)
            && !self.negotiated.contains(VIRTIO_F_VERSION_1)
        {
            return Err(Errno::Einval);
        }
        self.finalized = true;
        Ok(self.negotiated)
    }

    /// Resets negotiation back to the initial unconfigured state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Verifies that negotiated features are strictly a subset of offered and requested bits.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if (self.negotiated.0 & !self.offered.0) != 0 {
            return Err(Errno::Einval);
        }
        if (self.negotiated.0 & !self.driver_requested.0) != 0 {
            return Err(Errno::Einval);
        }
        if self.finalized
            && self.offered.contains(VIRTIO_F_VERSION_1)
            && !self.negotiated.contains(VIRTIO_F_VERSION_1)
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    fn write_digest(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.offered.0);
        hasher.write_u64(self.driver_requested.0);
        hasher.write_u64(self.negotiated.0);
        hasher.write_bytes(&[u8::from(self.finalized)]);
    }
}

/// Initialization phase of a VirtIO 1.2 device.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum VirtioPhase {
    Reset,
    Acknowledge,
    Driver,
    FeaturesNegotiated,
    FeaturesOk,
    DriverOk,
    NeedsReset,
    Failed,
}

/// Strict VirtIO 1.2 device lifecycle and status register state machine.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct VirtioLifecycle {
    phase: VirtioPhase,
    status_bits: u8,
    features: FeatureNegotiation,
}

impl Default for VirtioLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioLifecycle {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: VirtioPhase::Reset,
            status_bits: 0,
            features: FeatureNegotiation::new(),
        }
    }

    #[must_use]
    pub const fn phase(&self) -> VirtioPhase {
        self.phase
    }

    #[must_use]
    pub const fn status_bits(&self) -> u8 {
        self.status_bits
    }

    #[must_use]
    pub const fn features(&self) -> &FeatureNegotiation {
        &self.features
    }

    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self.phase, VirtioPhase::DriverOk)
    }

    pub fn acknowledge(&mut self) -> Result<(), Errno> {
        if self.phase != VirtioPhase::Reset {
            return Err(Errno::Einval);
        }
        self.status_bits |= VIRTIO_STATUS_ACKNOWLEDGE;
        self.phase = VirtioPhase::Acknowledge;
        Ok(())
    }

    pub fn set_driver(&mut self) -> Result<(), Errno> {
        if self.phase != VirtioPhase::Acknowledge {
            return Err(Errno::Einval);
        }
        self.status_bits |= VIRTIO_STATUS_DRIVER;
        self.phase = VirtioPhase::Driver;
        Ok(())
    }

    pub fn negotiate_features(
        &mut self,
        offered: FeatureSet,
        driver_want: FeatureSet,
    ) -> Result<FeatureSet, Errno> {
        if self.phase != VirtioPhase::Driver {
            return Err(Errno::Einval);
        }
        let negotiated = self.features.negotiate(offered, driver_want)?;
        self.phase = VirtioPhase::FeaturesNegotiated;
        Ok(negotiated)
    }

    pub fn set_features_ok(&mut self) -> Result<(), Errno> {
        if self.phase != VirtioPhase::FeaturesNegotiated {
            return Err(Errno::Einval);
        }
        self.features.finalize()?;
        self.status_bits |= VIRTIO_STATUS_FEATURES_OK;
        self.phase = VirtioPhase::FeaturesOk;
        Ok(())
    }

    pub fn set_driver_ok(&mut self) -> Result<(), Errno> {
        if self.phase != VirtioPhase::FeaturesOk {
            return Err(Errno::Einval);
        }
        self.status_bits |= VIRTIO_STATUS_DRIVER_OK;
        self.phase = VirtioPhase::DriverOk;
        Ok(())
    }

    /// Runs the full standard VirtIO 1.2 initialization handshake in a single call.
    pub fn init_full(
        &mut self,
        offered: FeatureSet,
        driver_want: FeatureSet,
    ) -> Result<FeatureSet, Errno> {
        self.acknowledge()?;
        self.set_driver()?;
        let negotiated = self.negotiate_features(offered, driver_want)?;
        self.set_features_ok()?;
        self.set_driver_ok()?;
        Ok(negotiated)
    }

    pub fn mark_needs_reset(&mut self) {
        self.status_bits |= VIRTIO_STATUS_DEVICE_NEEDS_RESET;
        self.phase = VirtioPhase::NeedsReset;
    }

    pub fn mark_failed(&mut self) {
        self.status_bits |= VIRTIO_STATUS_FAILED;
        self.phase = VirtioPhase::Failed;
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.features.verify_invariants()?;
        let expected_bits = match self.phase {
            VirtioPhase::Reset => self.status_bits == 0,
            VirtioPhase::Acknowledge => self.status_bits == VIRTIO_STATUS_ACKNOWLEDGE,
            VirtioPhase::Driver | VirtioPhase::FeaturesNegotiated => {
                self.status_bits == (VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER)
            }
            VirtioPhase::FeaturesOk => {
                self.status_bits
                    == (VIRTIO_STATUS_ACKNOWLEDGE
                        | VIRTIO_STATUS_DRIVER
                        | VIRTIO_STATUS_FEATURES_OK)
                    && self.features.is_finalized()
            }
            VirtioPhase::DriverOk => {
                self.status_bits
                    == (VIRTIO_STATUS_ACKNOWLEDGE
                        | VIRTIO_STATUS_DRIVER
                        | VIRTIO_STATUS_FEATURES_OK
                        | VIRTIO_STATUS_DRIVER_OK)
                    && self.features.is_finalized()
            }
            VirtioPhase::NeedsReset => (self.status_bits & VIRTIO_STATUS_DEVICE_NEEDS_RESET) != 0,
            VirtioPhase::Failed => (self.status_bits & VIRTIO_STATUS_FAILED) != 0,
        };
        if !expected_bits {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    pub(crate) fn write_digest(&self, hasher: &mut DeterministicHasher) {
        let phase_byte = match self.phase {
            VirtioPhase::Reset => 0u8,
            VirtioPhase::Acknowledge => 1u8,
            VirtioPhase::Driver => 2u8,
            VirtioPhase::FeaturesNegotiated => 3u8,
            VirtioPhase::FeaturesOk => 4u8,
            VirtioPhase::DriverOk => 5u8,
            VirtioPhase::NeedsReset => 6u8,
            VirtioPhase::Failed => 7u8,
        };
        hasher.write_bytes(&[phase_byte, self.status_bits]);
        self.features.write_digest(hasher);
    }
}

/// Common contract implemented by every deterministic VirtIO device state machine.
pub trait VirtioDevice {
    fn kind(&self) -> VirtioDeviceKind;
    fn lifecycle(&self) -> &VirtioLifecycle;
    fn state_digest(&self) -> u64;
    fn verify_invariants(&self) -> Result<(), Errno>;
}
