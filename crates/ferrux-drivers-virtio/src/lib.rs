#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` VirtIO 1.2 device contracts and
//! Sans-IO state machines for `virtio-blk`, `virtio-net`, `virtio-rng`, and `virtio-console`.
//!
//! All queues, rings, and backing buffers are statically bounded via const generics with zero
//! heap allocation and zero external crates.io dependencies.

use ferrux_types::{DeterministicHasher, Errno};

/// Standard VirtIO block sector size in bytes.
pub const BLOCK_SECTOR_SIZE: usize = 512;

/// VirtIO descriptor flag: buffer continues via the `next` field.
pub const VIRTIO_DESC_F_NEXT: u16 = 1;
/// VirtIO descriptor flag: buffer is device-write-only (otherwise device-read-only).
pub const VIRTIO_DESC_F_WRITE: u16 = 2;
/// VirtIO descriptor flag: buffer holds a table of indirect descriptors.
pub const VIRTIO_DESC_F_INDIRECT: u16 = 4;
/// Bitmask of all recognized VirtIO descriptor flags.
pub const VIRTIO_DESC_F_MASK: u16 =
    VIRTIO_DESC_F_NEXT | VIRTIO_DESC_F_WRITE | VIRTIO_DESC_F_INDIRECT;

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

/// VirtIO block feature bit: device is read-only.
pub const VIRTIO_BLK_F_RO: u64 = 1u64 << 5;
/// VirtIO block feature bit: block size of disk is in `config.blk_size`.
pub const VIRTIO_BLK_F_BLK_SIZE: u64 = 1u64 << 6;
/// VirtIO block feature bit: cache flush command supported.
pub const VIRTIO_BLK_F_FLUSH: u64 = 1u64 << 9;
/// VirtIO block feature bit: discard command supported.
pub const VIRTIO_BLK_F_DISCARD: u64 = 1u64 << 13;

/// VirtIO block request status: success.
pub const VIRTIO_BLK_S_OK: u8 = 0;
/// VirtIO block request status: device or driver error.
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
/// VirtIO block request status: request unsupported.
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// VirtIO net feature bit: device handles packets with partial checksum.
pub const VIRTIO_NET_F_CSUM: u64 = 1u64 << 0;
/// VirtIO net feature bit: maximum transmission unit is available.
pub const VIRTIO_NET_F_MTU: u64 = 1u64 << 3;
/// VirtIO net feature bit: device has given MAC address.
pub const VIRTIO_NET_F_MAC: u64 = 1u64 << 5;
/// VirtIO net feature bit: link status is available.
pub const VIRTIO_NET_F_STATUS: u64 = 1u64 << 16;

/// VirtIO console feature bit: configuration `cols` and `rows` are valid.
pub const VIRTIO_CONSOLE_F_SIZE: u64 = 1u64 << 0;
/// VirtIO console feature bit: multiple ports supported.
pub const VIRTIO_CONSOLE_F_MULTIPORT: u64 = 1u64 << 1;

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

    fn write_digest(&self, hasher: &mut DeterministicHasher) {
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

/// Safe descriptor mirroring a VirtIO split-virtqueue entry (`struct vring_desc`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VringDesc {
    pub addr: DmaAddr,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl VringDesc {
    /// Validates descriptor invariants against `queue_size` and optional `dma_window`.
    pub const fn validate(
        &self,
        queue_size: u16,
        dma_window: Option<DmaWindow>,
    ) -> Result<(), Errno> {
        if self.len == 0 {
            return Err(Errno::Einval);
        }
        if self.addr.checked_add(self.len as u64).is_none() {
            return Err(Errno::Eoverflow);
        }
        if let Some(window) = dma_window
            && let Err(e) = window.validate_range(self.addr, self.len as u64)
        {
            return Err(e);
        }
        if (self.flags & !VIRTIO_DESC_F_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let has_next = (self.flags & VIRTIO_DESC_F_NEXT) != 0;
        let has_indirect = (self.flags & VIRTIO_DESC_F_INDIRECT) != 0;
        if has_next && has_indirect {
            return Err(Errno::Einval);
        }
        if has_indirect && (self.len & 0xF) != 0 {
            return Err(Errno::Einval);
        }
        if has_next && self.next >= queue_size {
            return Err(Errno::Erange);
        }
        Ok(())
    }

    #[must_use]
    pub const fn is_write(&self) -> bool {
        (self.flags & VIRTIO_DESC_F_WRITE) != 0
    }

    #[must_use]
    pub const fn has_next(&self) -> bool {
        (self.flags & VIRTIO_DESC_F_NEXT) != 0
    }
}

/// Element placed by the device into the split-virtqueue used ring (`struct vring_used_elem`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VringUsedElem {
    pub id: u32,
    pub len: u32,
}

/// Summary produced when validating a VirtIO descriptor chain.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct ChainSummary {
    pub segments: usize,
    pub readable_bytes: u64,
    pub writable_bytes: u64,
}

/// Deterministic, bounded split-virtqueue (`desc`, `avail`, `used` rings).
#[derive(Debug, Clone)]
pub struct Virtqueue<const Q: usize> {
    descs: [VringDesc; Q],
    desc_allocated: [bool; Q],
    desc_in_flight: [bool; Q],
    avail_flags: u16,
    avail_idx: u16,
    last_avail_idx: u16,
    avail_ring: [u16; Q],
    used_flags: u16,
    used_idx: u16,
    last_used_idx: u16,
    used_ring: [VringUsedElem; Q],
    in_flight_count: usize,
}

impl<const Q: usize> Virtqueue<Q> {
    /// Creates an empty split virtqueue. `Q` must be a non-zero power of two fitting in `u16`.
    pub fn new() -> Result<Self, Errno> {
        if Q == 0 || !Q.is_power_of_two() || u16::try_from(Q).is_err() {
            return Err(Errno::Einval);
        }
        Ok(Self {
            descs: [const {
                VringDesc {
                    addr: DmaAddr(0),
                    len: 0,
                    flags: 0,
                    next: 0,
                }
            }; Q],
            desc_allocated: [false; Q],
            desc_in_flight: [false; Q],
            avail_flags: 0,
            avail_idx: 0,
            last_avail_idx: 0,
            avail_ring: [0u16; Q],
            used_flags: 0,
            used_idx: 0,
            last_used_idx: 0,
            used_ring: [const { VringUsedElem { id: 0, len: 0 } }; Q],
            in_flight_count: 0,
        })
    }

    #[must_use]
    pub const fn queue_size(&self) -> usize {
        Q
    }

    #[must_use]
    pub const fn avail_idx(&self) -> u16 {
        self.avail_idx
    }

    #[must_use]
    pub const fn used_idx(&self) -> u16 {
        self.used_idx
    }

    #[must_use]
    pub const fn in_flight_count(&self) -> usize {
        self.in_flight_count
    }

    #[must_use]
    pub const fn available_pending(&self) -> u16 {
        self.avail_idx.wrapping_sub(self.last_avail_idx)
    }

    #[must_use]
    pub const fn used_pending(&self) -> u16 {
        self.used_idx.wrapping_sub(self.last_used_idx)
    }

    #[must_use]
    pub fn ring_slot(idx: u16) -> usize {
        let mask = Q.wrapping_sub(1);
        usize::from(idx) & mask
    }

    fn queue_size_u16() -> Result<u16, Errno> {
        u16::try_from(Q).map_err(|_| Errno::Einval)
    }

    /// Programs descriptor slot `idx` after validating bounds and DMA window.
    pub fn set_desc(
        &mut self,
        idx: u16,
        desc: VringDesc,
        dma_window: Option<DmaWindow>,
    ) -> Result<(), Errno> {
        let qsize = Self::queue_size_u16()?;
        if idx >= qsize {
            return Err(Errno::Erange);
        }
        desc.validate(qsize, dma_window)?;
        let slot_idx = usize::from(idx);
        let in_flight = self
            .desc_in_flight
            .get(slot_idx)
            .copied()
            .ok_or(Errno::Erange)?;
        if in_flight {
            return Err(Errno::Ebusy);
        }
        let slot = self.descs.get_mut(slot_idx).ok_or(Errno::Erange)?;
        *slot = desc;
        let alloc = self.desc_allocated.get_mut(slot_idx).ok_or(Errno::Erange)?;
        *alloc = true;
        Ok(())
    }

    /// Reads descriptor at `idx` if allocated.
    #[must_use]
    pub fn get_desc(&self, idx: u16) -> Option<VringDesc> {
        let slot_idx = usize::from(idx);
        let alloc = self.desc_allocated.get(slot_idx).copied()?;
        if !alloc {
            return None;
        }
        self.descs.get(slot_idx).copied()
    }

    /// Walks and validates a descriptor chain starting at `head`.
    ///
    /// Enforces:
    /// - `head < Q` and every descriptor is allocated and valid
    /// - acyclic chain (`segments <= Q`)
    /// - device-read-only descriptors strictly precede device-write-only descriptors
    pub fn validate_chain(
        &self,
        head: u16,
        dma_window: Option<DmaWindow>,
    ) -> Result<ChainSummary, Errno> {
        let qsize = Self::queue_size_u16()?;
        let mut visited = [false; Q];
        let mut cur = head;
        let mut seen_write = false;
        let mut summary = ChainSummary::default();

        for _ in 0..Q {
            if cur >= qsize {
                return Err(Errno::Erange);
            }
            let slot_idx = usize::from(cur);
            let already_visited = visited.get(slot_idx).copied().ok_or(Errno::Erange)?;
            if already_visited {
                return Err(Errno::Einval);
            }
            let allocated = self
                .desc_allocated
                .get(slot_idx)
                .copied()
                .ok_or(Errno::Erange)?;
            if !allocated {
                return Err(Errno::Enoent);
            }
            let desc = self.descs.get(slot_idx).copied().ok_or(Errno::Erange)?;
            desc.validate(qsize, dma_window)?;

            if desc.is_write() {
                seen_write = true;
                summary.writable_bytes = summary
                    .writable_bytes
                    .checked_add(u64::from(desc.len))
                    .ok_or(Errno::Eoverflow)?;
            } else {
                if seen_write {
                    return Err(Errno::Einval);
                }
                summary.readable_bytes = summary
                    .readable_bytes
                    .checked_add(u64::from(desc.len))
                    .ok_or(Errno::Eoverflow)?;
            }

            if let Some(v) = visited.get_mut(slot_idx) {
                *v = true;
            }
            summary.segments = summary.segments.saturating_add(1);

            if desc.has_next() {
                cur = desc.next;
            } else {
                return Ok(summary);
            }
        }
        Err(Errno::Einval)
    }

    fn set_chain_in_flight(&mut self, head: u16, value: bool) -> Result<(), Errno> {
        // Pass 1: verify every descriptor in the chain can transition cleanly without partial mutation.
        let mut cur = head;
        let mut terminated = false;
        for _ in 0..Q {
            let slot_idx = usize::from(cur);
            let flag = self
                .desc_in_flight
                .get(slot_idx)
                .copied()
                .ok_or(Errno::Erange)?;
            if flag == value {
                return Err(Errno::Ebusy);
            }
            let desc = self.descs.get(slot_idx).copied().ok_or(Errno::Erange)?;
            if desc.has_next() {
                cur = desc.next;
            } else {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err(Errno::Einval);
        }
        // Pass 2: commit all transitions atomically.
        cur = head;
        for _ in 0..Q {
            let slot_idx = usize::from(cur);
            let flag = self.desc_in_flight.get_mut(slot_idx).ok_or(Errno::Erange)?;
            *flag = value;
            if value {
                self.in_flight_count = self.in_flight_count.saturating_add(1);
            } else {
                self.in_flight_count = self.in_flight_count.saturating_sub(1);
            }
            let desc = self.descs.get(slot_idx).copied().ok_or(Errno::Erange)?;
            if desc.has_next() {
                cur = desc.next;
            } else {
                return Ok(());
            }
        }
        Err(Errno::Einval)
    }

    /// Driver-side: validates `head` chain and publishes it onto the available ring.
    pub fn push_avail(&mut self, head: u16, dma_window: Option<DmaWindow>) -> Result<u16, Errno> {
        let qsize = Self::queue_size_u16()?;
        if self.available_pending() >= qsize {
            return Err(Errno::Eagain);
        }
        let _summary = self.validate_chain(head, dma_window)?;
        self.set_chain_in_flight(head, true)?;

        let ring_idx = Self::ring_slot(self.avail_idx);
        let slot = self.avail_ring.get_mut(ring_idx).ok_or(Errno::Erange)?;
        *slot = head;
        let published = self.avail_idx;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        Ok(published)
    }

    /// Device-side: consumes the next available descriptor chain head index.
    pub fn pop_avail(&mut self) -> Option<u16> {
        if self.available_pending() == 0 {
            return None;
        }
        let ring_idx = Self::ring_slot(self.last_avail_idx);
        let head = self.avail_ring.get(ring_idx).copied()?;
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        Some(head)
    }

    /// Device-side: completes an in-flight chain and publishes `VringUsedElem` to the used ring.
    pub fn push_used(&mut self, head: u16, bytes_written: u32) -> Result<u16, Errno> {
        let qsize = Self::queue_size_u16()?;
        if head >= qsize {
            return Err(Errno::Erange);
        }
        if self.used_pending() >= qsize {
            return Err(Errno::Eagain);
        }
        let summary = self.validate_chain(head, None)?;
        if u64::from(bytes_written) > summary.writable_bytes {
            return Err(Errno::Eoverflow);
        }
        let head_in_flight = self
            .desc_in_flight
            .get(usize::from(head))
            .copied()
            .ok_or(Errno::Erange)?;
        if !head_in_flight {
            return Err(Errno::Enoent);
        }

        self.set_chain_in_flight(head, false)?;
        let ring_idx = Self::ring_slot(self.used_idx);
        let slot = self.used_ring.get_mut(ring_idx).ok_or(Errno::Erange)?;
        *slot = VringUsedElem {
            id: u32::from(head),
            len: bytes_written,
        };
        let published = self.used_idx;
        self.used_idx = self.used_idx.wrapping_add(1);
        Ok(published)
    }

    /// Driver-side: consumes the next completed element from the used ring.
    pub fn pop_used(&mut self) -> Option<VringUsedElem> {
        if self.used_pending() == 0 {
            return None;
        }
        let ring_idx = Self::ring_slot(self.last_used_idx);
        let elem = self.used_ring.get(ring_idx).copied()?;
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        Some(elem)
    }

    /// Resets all descriptors, rings, and indices to the initial empty state.
    pub fn reset(&mut self) {
        self.descs = [const {
            VringDesc {
                addr: DmaAddr(0),
                len: 0,
                flags: 0,
                next: 0,
            }
        }; Q];
        self.desc_allocated = [false; Q];
        self.desc_in_flight = [false; Q];
        self.avail_flags = 0;
        self.avail_idx = 0;
        self.last_avail_idx = 0;
        self.avail_ring = [0u16; Q];
        self.used_flags = 0;
        self.used_idx = 0;
        self.last_used_idx = 0;
        self.used_ring = [const { VringUsedElem { id: 0, len: 0 } }; Q];
        self.in_flight_count = 0;
    }

    /// Verifies all structural invariants of the split virtqueue.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let qsize = Self::queue_size_u16()?;
        if Q == 0 || !Q.is_power_of_two() {
            return Err(Errno::Einval);
        }
        if self.available_pending() > qsize || self.used_pending() > qsize {
            return Err(Errno::Eoverflow);
        }
        let mut counted_in_flight = 0usize;
        for idx in 0..Q {
            let in_flight = self.desc_in_flight.get(idx).copied().ok_or(Errno::Erange)?;
            let alloc = self.desc_allocated.get(idx).copied().ok_or(Errno::Erange)?;
            if in_flight {
                if !alloc {
                    return Err(Errno::Einval);
                }
                counted_in_flight = counted_in_flight.saturating_add(1);
            }
            if alloc {
                let desc = self.descs.get(idx).copied().ok_or(Errno::Erange)?;
                desc.validate(qsize, None)?;
            }
        }
        if counted_in_flight != self.in_flight_count {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes a deterministic FNV-1a 64-bit digest of the virtqueue state.
    #[must_use]
    pub fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        self.write_digest(&mut h);
        h.finish()
    }

    fn write_digest(&self, h: &mut DeterministicHasher) {
        h.write_u32(u32::from(self.avail_flags));
        h.write_u32(u32::from(self.avail_idx));
        h.write_u32(u32::from(self.last_avail_idx));
        h.write_u32(u32::from(self.used_flags));
        h.write_u32(u32::from(self.used_idx));
        h.write_u32(u32::from(self.last_used_idx));
        h.write_u64(u64::try_from(self.in_flight_count).unwrap_or(0));
        for &slot in &self.avail_ring {
            h.write_u32(u32::from(slot));
        }
        for elem in &self.used_ring {
            h.write_u32(elem.id);
            h.write_u32(elem.len);
        }
        for idx in 0..Q {
            if let (Some(&alloc), Some(&in_flight), Some(desc)) = (
                self.desc_allocated.get(idx),
                self.desc_in_flight.get(idx),
                self.descs.get(idx),
            ) {
                h.write_bytes(&[u8::from(alloc), u8::from(in_flight)]);
                if alloc {
                    h.write_u64(desc.addr.0);
                    h.write_u32(desc.len);
                    h.write_u32(u32::from(desc.flags));
                    h.write_u32(u32::from(desc.next));
                }
            }
        }
    }
}

/// Common contract implemented by every deterministic VirtIO device state machine.
pub trait VirtioDevice {
    fn kind(&self) -> VirtioDeviceKind;
    fn lifecycle(&self) -> &VirtioLifecycle;
    fn state_digest(&self) -> u64;
    fn verify_invariants(&self) -> Result<(), Errno>;
}

// ============================================================================
// virtio-blk
// ============================================================================

/// VirtIO block request type (`struct virtio_blk_req.type`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum BlkReqType {
    In = 0,
    Out = 1,
    Flush = 4,
}

/// Deterministic `virtio-blk` state machine backed by fixed-size sector storage.
#[derive(Debug, Clone)]
pub struct VirtioBlk<const Q: usize, const SECTORS: usize> {
    lifecycle: VirtioLifecycle,
    queue: Virtqueue<Q>,
    sectors: [[u8; BLOCK_SECTOR_SIZE]; SECTORS],
    read_only: bool,
    flushed: bool,
    reads_completed: u64,
    writes_completed: u64,
    flushes_completed: u64,
}

impl<const Q: usize, const SECTORS: usize> VirtioBlk<Q, SECTORS> {
    /// Creates a new `virtio-blk` device in the `Reset` phase.
    pub fn new(read_only: bool) -> Result<Self, Errno> {
        Ok(Self {
            lifecycle: VirtioLifecycle::new(),
            queue: Virtqueue::new()?,
            sectors: [[0u8; BLOCK_SECTOR_SIZE]; SECTORS],
            read_only,
            flushed: true,
            reads_completed: 0,
            writes_completed: 0,
            flushes_completed: 0,
        })
    }

    #[must_use]
    pub const fn capacity_sectors(&self) -> u64 {
        SECTORS as u64
    }

    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[must_use]
    pub const fn is_flushed(&self) -> bool {
        self.flushed
    }

    #[must_use]
    pub const fn queue(&self) -> &Virtqueue<Q> {
        &self.queue
    }

    pub fn queue_mut(&mut self) -> &mut Virtqueue<Q> {
        &mut self.queue
    }

    #[must_use]
    pub fn offered_features(&self) -> FeatureSet {
        let mut bits = VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH;
        if self.read_only {
            bits |= VIRTIO_BLK_F_RO;
        }
        FeatureSet(bits)
    }

    /// Initializes lifecycle and negotiates features against this device's offered set.
    pub fn init(&mut self, driver_want: FeatureSet) -> Result<FeatureSet, Errno> {
        let offered = self.offered_features();
        self.lifecycle.init_full(offered, driver_want)
    }

    fn ensure_ready(&self) -> Result<(), Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        Ok(())
    }

    fn validate_range(&self, start_sector: u64, byte_len: usize) -> Result<(usize, usize), Errno> {
        if byte_len == 0 || byte_len.checked_rem(BLOCK_SECTOR_SIZE) != Some(0) {
            return Err(Errno::Einval);
        }
        let count = byte_len
            .checked_div(BLOCK_SECTOR_SIZE)
            .ok_or(Errno::Einval)?;
        let start = usize::try_from(start_sector).map_err(|_| Errno::Erange)?;
        let end = start.checked_add(count).ok_or(Errno::Eoverflow)?;
        if end > SECTORS {
            return Err(Errno::Erange);
        }
        Ok((start, count))
    }

    /// Executes a deterministic sector read into `dst`.
    pub fn read_sectors(&mut self, start_sector: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        self.ensure_ready()?;
        let (start, count) = self.validate_range(start_sector, dst.len())?;
        for i in 0..count {
            let src_sector = self
                .sectors
                .get(start.checked_add(i).ok_or(Errno::Eoverflow)?)
                .ok_or(Errno::Erange)?;
            let offset = i.checked_mul(BLOCK_SECTOR_SIZE).ok_or(Errno::Eoverflow)?;
            let end_off = offset
                .checked_add(BLOCK_SECTOR_SIZE)
                .ok_or(Errno::Eoverflow)?;
            let out_slice = dst.get_mut(offset..end_off).ok_or(Errno::Erange)?;
            out_slice.copy_from_slice(src_sector);
        }
        self.reads_completed = self.reads_completed.saturating_add(1);
        Ok(dst.len())
    }

    /// Executes a deterministic sector write from `src`.
    pub fn write_sectors(&mut self, start_sector: u64, src: &[u8]) -> Result<usize, Errno> {
        self.ensure_ready()?;
        if self.read_only
            || self
                .lifecycle
                .features()
                .negotiated()
                .contains(VIRTIO_BLK_F_RO)
        {
            return Err(Errno::Erofs);
        }
        let (start, count) = self.validate_range(start_sector, src.len())?;
        for i in 0..count {
            let offset = i.checked_mul(BLOCK_SECTOR_SIZE).ok_or(Errno::Eoverflow)?;
            let end_off = offset
                .checked_add(BLOCK_SECTOR_SIZE)
                .ok_or(Errno::Eoverflow)?;
            let in_slice = src.get(offset..end_off).ok_or(Errno::Erange)?;
            let dst_sector = self
                .sectors
                .get_mut(start.checked_add(i).ok_or(Errno::Eoverflow)?)
                .ok_or(Errno::Erange)?;
            dst_sector.copy_from_slice(in_slice);
        }
        self.flushed = false;
        self.writes_completed = self.writes_completed.saturating_add(1);
        Ok(src.len())
    }

    /// Flushes volatile write state if `VIRTIO_BLK_F_FLUSH` was negotiated.
    pub fn flush(&mut self) -> Result<(), Errno> {
        self.ensure_ready()?;
        if !self
            .lifecycle
            .features()
            .negotiated()
            .contains(VIRTIO_BLK_F_FLUSH)
        {
            return Err(Errno::Enosys);
        }
        self.flushed = true;
        self.flushes_completed = self.flushes_completed.saturating_add(1);
        Ok(())
    }

    /// Resets lifecycle, virtqueue, and counters while preserving persistent sector contents.
    pub fn reset(&mut self) {
        self.lifecycle.reset();
        self.queue.reset();
        self.flushed = true;
        self.reads_completed = 0;
        self.writes_completed = 0;
        self.flushes_completed = 0;
    }
}

impl<const Q: usize, const SECTORS: usize> VirtioDevice for VirtioBlk<Q, SECTORS> {
    fn kind(&self) -> VirtioDeviceKind {
        VirtioDeviceKind::Blk
    }

    fn lifecycle(&self) -> &VirtioLifecycle {
        &self.lifecycle
    }

    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(VirtioDeviceKind::Blk.device_id());
        self.lifecycle.write_digest(&mut h);
        self.queue.write_digest(&mut h);
        h.write_bytes(&[u8::from(self.read_only), u8::from(self.flushed)]);
        h.write_u64(self.reads_completed);
        h.write_u64(self.writes_completed);
        h.write_u64(self.flushes_completed);
        for sector in &self.sectors {
            h.write_bytes(sector);
        }
        h.finish()
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        self.lifecycle.verify_invariants()?;
        self.queue.verify_invariants()?;
        if self.read_only && self.writes_completed > 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

// ============================================================================
// virtio-net
// ============================================================================

/// VirtIO net packet header (`struct virtio_net_hdr_v1`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

/// Cumulative deterministic packet counters for `virtio-net`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct NetStats {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub drops: u64,
}

#[derive(Debug, Clone)]
struct PacketSlot<const MTU: usize> {
    len: usize,
    data: [u8; MTU],
}

impl<const MTU: usize> Default for PacketSlot<MTU> {
    fn default() -> Self {
        Self {
            len: 0,
            data: [0u8; MTU],
        }
    }
}

/// Deterministic `virtio-net` state machine with bounded RX/TX frame rings.
#[derive(Debug, Clone)]
pub struct VirtioNet<const Q: usize, const MTU: usize> {
    lifecycle: VirtioLifecycle,
    rx_queue: Virtqueue<Q>,
    tx_queue: Virtqueue<Q>,
    mac: [u8; 6],
    link_up: bool,
    rx_ring: [PacketSlot<MTU>; Q],
    rx_head: usize,
    rx_tail: usize,
    rx_count: usize,
    tx_ring: [PacketSlot<MTU>; Q],
    tx_head: usize,
    tx_tail: usize,
    tx_count: usize,
    stats: NetStats,
}

impl<const Q: usize, const MTU: usize> VirtioNet<Q, MTU> {
    /// Creates a new `virtio-net` device in the `Reset` phase with the given MAC address.
    pub fn new(mac: [u8; 6]) -> Result<Self, Errno> {
        if MTU == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            lifecycle: VirtioLifecycle::new(),
            rx_queue: Virtqueue::new()?,
            tx_queue: Virtqueue::new()?,
            mac,
            link_up: false,
            rx_ring: [const {
                PacketSlot {
                    len: 0,
                    data: [0u8; MTU],
                }
            }; Q],
            rx_head: 0,
            rx_tail: 0,
            rx_count: 0,
            tx_ring: [const {
                PacketSlot {
                    len: 0,
                    data: [0u8; MTU],
                }
            }; Q],
            tx_head: 0,
            tx_tail: 0,
            tx_count: 0,
            stats: NetStats::default(),
        })
    }

    #[must_use]
    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }

    #[must_use]
    pub const fn link_up(&self) -> bool {
        self.link_up
    }

    #[must_use]
    pub const fn stats(&self) -> NetStats {
        self.stats
    }

    #[must_use]
    pub const fn rx_pending(&self) -> usize {
        self.rx_count
    }

    #[must_use]
    pub const fn tx_pending(&self) -> usize {
        self.tx_count
    }

    #[must_use]
    pub const fn offered_features(&self) -> FeatureSet {
        FeatureSet(
            VIRTIO_F_VERSION_1
                | VIRTIO_NET_F_MAC
                | VIRTIO_NET_F_STATUS
                | VIRTIO_NET_F_MTU
                | VIRTIO_NET_F_CSUM,
        )
    }

    pub fn init(&mut self, driver_want: FeatureSet) -> Result<FeatureSet, Errno> {
        let offered = self.offered_features();
        self.lifecycle.init_full(offered, driver_want)
    }

    pub fn set_link_up(&mut self, up: bool) {
        self.link_up = up;
    }

    fn ensure_ready_and_up(&self) -> Result<(), Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        if !self.link_up {
            return Err(Errno::Eio);
        }
        Ok(())
    }

    /// Driver-side: enqueues an outgoing Ethernet frame into the TX ring.
    pub fn transmit(&mut self, frame: &[u8]) -> Result<usize, Errno> {
        self.ensure_ready_and_up()?;
        if frame.is_empty() {
            return Err(Errno::Einval);
        }
        if frame.len() > MTU {
            self.stats.drops = self.stats.drops.saturating_add(1);
            return Err(Errno::E2big);
        }
        if self.tx_count >= Q {
            self.stats.drops = self.stats.drops.saturating_add(1);
            return Err(Errno::Eagain);
        }
        let slot = self.tx_ring.get_mut(self.tx_tail).ok_or(Errno::Erange)?;
        let dst = slot.data.get_mut(..frame.len()).ok_or(Errno::E2big)?;
        dst.copy_from_slice(frame);
        slot.len = frame.len();
        self.tx_tail = self.tx_tail.wrapping_add(1) & Q.wrapping_sub(1);
        self.tx_count = self.tx_count.saturating_add(1);
        self.stats.tx_packets = self.stats.tx_packets.saturating_add(1);
        self.stats.tx_bytes = self
            .stats
            .tx_bytes
            .saturating_add(u64::try_from(frame.len()).unwrap_or(0));
        Ok(frame.len())
    }

    /// Host/simulation-side: pops the next transmitted frame into `dst`.
    pub fn drain_tx(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if self.tx_count == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.tx_ring.get_mut(self.tx_head).ok_or(Errno::Erange)?;
        let len = slot.len;
        if dst.len() < len {
            return Err(Errno::E2big);
        }
        let src = slot.data.get(..len).ok_or(Errno::Erange)?;
        let out = dst.get_mut(..len).ok_or(Errno::E2big)?;
        out.copy_from_slice(src);
        slot.len = 0;
        self.tx_head = self.tx_head.wrapping_add(1) & Q.wrapping_sub(1);
        self.tx_count = self.tx_count.saturating_sub(1);
        Ok(len)
    }

    /// Host/simulation-side: injects an incoming frame into the RX ring.
    pub fn inject_rx(&mut self, frame: &[u8]) -> Result<usize, Errno> {
        if frame.is_empty() {
            return Err(Errno::Einval);
        }
        if frame.len() > MTU {
            self.stats.drops = self.stats.drops.saturating_add(1);
            return Err(Errno::E2big);
        }
        if self.rx_count >= Q {
            self.stats.drops = self.stats.drops.saturating_add(1);
            return Err(Errno::Eagain);
        }
        let slot = self.rx_ring.get_mut(self.rx_tail).ok_or(Errno::Erange)?;
        let dst = slot.data.get_mut(..frame.len()).ok_or(Errno::E2big)?;
        dst.copy_from_slice(frame);
        slot.len = frame.len();
        self.rx_tail = self.rx_tail.wrapping_add(1) & Q.wrapping_sub(1);
        self.rx_count = self.rx_count.saturating_add(1);
        Ok(frame.len())
    }

    /// Driver-side: receives the next incoming frame into `dst`.
    pub fn receive(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.ensure_ready_and_up()?;
        if self.rx_count == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.rx_ring.get_mut(self.rx_head).ok_or(Errno::Erange)?;
        let len = slot.len;
        if dst.len() < len {
            return Err(Errno::E2big);
        }
        let src = slot.data.get(..len).ok_or(Errno::Erange)?;
        let out = dst.get_mut(..len).ok_or(Errno::E2big)?;
        out.copy_from_slice(src);
        slot.len = 0;
        self.rx_head = self.rx_head.wrapping_add(1) & Q.wrapping_sub(1);
        self.rx_count = self.rx_count.saturating_sub(1);
        self.stats.rx_packets = self.stats.rx_packets.saturating_add(1);
        self.stats.rx_bytes = self
            .stats
            .rx_bytes
            .saturating_add(u64::try_from(len).unwrap_or(0));
        Ok(len)
    }

    pub fn reset(&mut self) {
        self.lifecycle.reset();
        self.rx_queue.reset();
        self.tx_queue.reset();
        self.link_up = false;
        self.rx_head = 0;
        self.rx_tail = 0;
        self.rx_count = 0;
        self.tx_head = 0;
        self.tx_tail = 0;
        self.tx_count = 0;
        self.stats = NetStats::default();
        for slot in &mut self.rx_ring {
            slot.len = 0;
        }
        for slot in &mut self.tx_ring {
            slot.len = 0;
        }
    }
}

impl<const Q: usize, const MTU: usize> VirtioDevice for VirtioNet<Q, MTU> {
    fn kind(&self) -> VirtioDeviceKind {
        VirtioDeviceKind::Net
    }

    fn lifecycle(&self) -> &VirtioLifecycle {
        &self.lifecycle
    }

    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(VirtioDeviceKind::Net.device_id());
        self.lifecycle.write_digest(&mut h);
        self.rx_queue.write_digest(&mut h);
        self.tx_queue.write_digest(&mut h);
        h.write_bytes(&self.mac);
        h.write_bytes(&[u8::from(self.link_up)]);
        h.write_u64(u64::try_from(self.rx_count).unwrap_or(0));
        h.write_u64(u64::try_from(self.tx_count).unwrap_or(0));
        h.write_u64(self.stats.tx_packets);
        h.write_u64(self.stats.tx_bytes);
        h.write_u64(self.stats.rx_packets);
        h.write_u64(self.stats.rx_bytes);
        h.write_u64(self.stats.drops);
        h.finish()
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        self.lifecycle.verify_invariants()?;
        self.rx_queue.verify_invariants()?;
        self.tx_queue.verify_invariants()?;
        if self.rx_count > Q || self.tx_count > Q {
            return Err(Errno::Eoverflow);
        }
        if self.rx_head >= Q || self.rx_tail >= Q || self.tx_head >= Q || self.tx_tail >= Q {
            return Err(Errno::Erange);
        }
        Ok(())
    }
}

// ============================================================================
// virtio-rng
// ============================================================================

/// Deterministic `virtio-rng` entropy device state machine using XorShift64*.
#[derive(Debug, Clone)]
pub struct VirtioRng<const Q: usize> {
    lifecycle: VirtioLifecycle,
    req_queue: Virtqueue<Q>,
    prng_state: u64,
    bytes_generated: u64,
}

impl<const Q: usize> VirtioRng<Q> {
    const NON_ZERO_FALLBACK_SEED: u64 = 0x9e37_79b9_7f4a_7c15;

    pub fn new(seed: u64) -> Result<Self, Errno> {
        Ok(Self {
            lifecycle: VirtioLifecycle::new(),
            req_queue: Virtqueue::new()?,
            prng_state: if seed == 0 {
                Self::NON_ZERO_FALLBACK_SEED
            } else {
                seed
            },
            bytes_generated: 0,
        })
    }

    #[must_use]
    pub const fn bytes_generated(&self) -> u64 {
        self.bytes_generated
    }

    #[must_use]
    pub const fn offered_features(&self) -> FeatureSet {
        FeatureSet(VIRTIO_F_VERSION_1)
    }

    pub fn init(&mut self, driver_want: FeatureSet) -> Result<FeatureSet, Errno> {
        let offered = self.offered_features();
        self.lifecycle.init_full(offered, driver_want)
    }

    pub fn reseed(&mut self, seed: u64) {
        self.prng_state = if seed == 0 {
            Self::NON_ZERO_FALLBACK_SEED
        } else {
            seed
        };
    }

    fn next_u8(&mut self) -> u8 {
        let mut x = self.prng_state;
        x ^= x.wrapping_shl(13);
        x ^= x.wrapping_shr(7);
        x ^= x.wrapping_shl(17);
        self.prng_state = x;
        u8::try_from(x.wrapping_mul(0x2545_f491_4f6c_dd1d) & 0xff).unwrap_or(0)
    }

    /// Fills `dst` deterministically with pseudo-random entropy bytes.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        if dst.is_empty() {
            return Err(Errno::Einval);
        }
        for slot in dst.iter_mut() {
            *slot = self.next_u8();
        }
        self.bytes_generated = self
            .bytes_generated
            .saturating_add(u64::try_from(dst.len()).unwrap_or(0));
        Ok(dst.len())
    }

    pub fn reset(&mut self) {
        self.lifecycle.reset();
        self.req_queue.reset();
    }
}

impl<const Q: usize> VirtioDevice for VirtioRng<Q> {
    fn kind(&self) -> VirtioDeviceKind {
        VirtioDeviceKind::Rng
    }

    fn lifecycle(&self) -> &VirtioLifecycle {
        &self.lifecycle
    }

    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(VirtioDeviceKind::Rng.device_id());
        self.lifecycle.write_digest(&mut h);
        self.req_queue.write_digest(&mut h);
        h.write_u64(self.prng_state);
        h.write_u64(self.bytes_generated);
        h.finish()
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        self.lifecycle.verify_invariants()?;
        self.req_queue.verify_invariants()?;
        if self.prng_state == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

// ============================================================================
// virtio-console
// ============================================================================

#[derive(Debug, Clone)]
struct ByteRing<const BUF: usize> {
    buf: [u8; BUF],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const BUF: usize> ByteRing<BUF> {
    const fn new() -> Self {
        Self {
            buf: [0u8; BUF],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push_slice(&mut self, src: &[u8]) -> Result<usize, Errno> {
        let mut written = 0usize;
        for &byte in src {
            if self.len >= BUF {
                break;
            }
            let slot = self.buf.get_mut(self.tail).ok_or(Errno::Erange)?;
            *slot = byte;
            let next = self.tail.saturating_add(1);
            self.tail = if next >= BUF { 0 } else { next };
            self.len = self.len.saturating_add(1);
            written = written.saturating_add(1);
        }
        Ok(written)
    }

    fn pop_slice(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        let mut read = 0usize;
        for out in dst.iter_mut() {
            if self.len == 0 {
                break;
            }
            let byte = self.buf.get(self.head).copied().ok_or(Errno::Erange)?;
            *out = byte;
            let next = self.head.saturating_add(1);
            self.head = if next >= BUF { 0 } else { next };
            self.len = self.len.saturating_sub(1);
            read = read.saturating_add(1);
        }
        Ok(read)
    }

    fn reset(&mut self) {
        self.buf = [0u8; BUF];
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > BUF || self.head >= BUF || self.tail >= BUF {
            return Err(Errno::Erange);
        }
        Ok(())
    }

    fn write_digest(&self, h: &mut DeterministicHasher) {
        h.write_u64(u64::try_from(self.head).unwrap_or(0));
        h.write_u64(u64::try_from(self.tail).unwrap_or(0));
        h.write_u64(u64::try_from(self.len).unwrap_or(0));
        h.write_bytes(&self.buf);
    }
}

/// Deterministic `virtio-console` state machine with bounded byte rings.
#[derive(Debug, Clone)]
pub struct VirtioConsole<const Q: usize, const BUF: usize> {
    lifecycle: VirtioLifecycle,
    rx_queue: Virtqueue<Q>,
    tx_queue: Virtqueue<Q>,
    cols: u16,
    rows: u16,
    rx_buf: ByteRing<BUF>,
    tx_buf: ByteRing<BUF>,
}

impl<const Q: usize, const BUF: usize> VirtioConsole<Q, BUF> {
    pub fn new(cols: u16, rows: u16) -> Result<Self, Errno> {
        if BUF == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            lifecycle: VirtioLifecycle::new(),
            rx_queue: Virtqueue::new()?,
            tx_queue: Virtqueue::new()?,
            cols,
            rows,
            rx_buf: ByteRing::new(),
            tx_buf: ByteRing::new(),
        })
    }

    #[must_use]
    pub const fn cols(&self) -> u16 {
        self.cols
    }

    #[must_use]
    pub const fn rows(&self) -> u16 {
        self.rows
    }

    #[must_use]
    pub const fn rx_pending(&self) -> usize {
        self.rx_buf.len
    }

    #[must_use]
    pub const fn tx_pending(&self) -> usize {
        self.tx_buf.len
    }

    #[must_use]
    pub const fn offered_features(&self) -> FeatureSet {
        FeatureSet(VIRTIO_F_VERSION_1 | VIRTIO_CONSOLE_F_SIZE)
    }

    pub fn init(&mut self, driver_want: FeatureSet) -> Result<FeatureSet, Errno> {
        let offered = self.offered_features();
        self.lifecycle.init_full(offered, driver_want)
    }

    /// Driver-side: writes bytes into the console TX ring.
    pub fn write_tx(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        if src.is_empty() {
            return Ok(0);
        }
        let written = self.tx_buf.push_slice(src)?;
        if written == 0 {
            return Err(Errno::Eagain);
        }
        Ok(written)
    }

    /// Host/simulation-side: drains bytes written by the guest driver.
    pub fn drain_tx(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.tx_buf.pop_slice(dst)
    }

    /// Host/simulation-side: injects input bytes into the console RX ring.
    pub fn inject_rx(&mut self, src: &[u8]) -> Result<usize, Errno> {
        self.rx_buf.push_slice(src)
    }

    /// Driver-side: reads available input bytes from the console RX ring.
    pub fn read_rx(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        self.rx_buf.pop_slice(dst)
    }

    pub fn reset(&mut self) {
        self.lifecycle.reset();
        self.rx_queue.reset();
        self.tx_queue.reset();
        self.rx_buf.reset();
        self.tx_buf.reset();
    }
}

impl<const Q: usize, const BUF: usize> VirtioDevice for VirtioConsole<Q, BUF> {
    fn kind(&self) -> VirtioDeviceKind {
        VirtioDeviceKind::Console
    }

    fn lifecycle(&self) -> &VirtioLifecycle {
        &self.lifecycle
    }

    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(VirtioDeviceKind::Console.device_id());
        self.lifecycle.write_digest(&mut h);
        self.rx_queue.write_digest(&mut h);
        self.tx_queue.write_digest(&mut h);
        h.write_u32(u32::from(self.cols));
        h.write_u32(u32::from(self.rows));
        self.rx_buf.write_digest(&mut h);
        self.tx_buf.write_digest(&mut h);
        h.finish()
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        self.lifecycle.verify_invariants()?;
        self.rx_queue.verify_invariants()?;
        self.tx_queue.verify_invariants()?;
        self.rx_buf.verify_invariants()?;
        self.tx_buf.verify_invariants()?;
        Ok(())
    }
}
