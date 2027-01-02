//! Deterministic, fixed-capacity DRM/KMS mode-setting and dumb framebuffer state model.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - [`DisplayMode`], [`DumbFb`] (checked pitch/size overflow and stride alignment), [`Crtc`],
//!   and [`Connector`].
//! - Atomic modeset validation ([`DrmDevice::commit_modeset`]) that rejects disconnected
//!   connectors, unaligned/undersized framebuffers, or invalid IDs without mutating active state.
//! - Atomic [`DrmDevice::page_flip`], [`DrmDevice::disable_crtc`], and busy-checked
//!   [`DrmDevice::destroy_dumb_fb`].
//! - Monotonic per-CRTC [`DrmDevice::tick_vblank`] counter.
//! - Deterministic [`DrmDevice::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of CRTCs.
pub const DEFAULT_MAX_CRTCS: usize = 4;
/// Default maximum number of display connectors.
pub const DEFAULT_MAX_CONNECTORS: usize = 4;
/// Default maximum number of allocated dumb framebuffers.
pub const DEFAULT_MAX_FBS: usize = 16;

/// Strong identifier for a [`Crtc`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CrtcId(pub u32);

/// Strong identifier for a [`Connector`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectorId(pub u32);

/// Strong identifier for a [`DumbFb`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FbId(pub u32);

/// Display timing mode (`width x height @ refresh_mhz`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
}

impl DisplayMode {
    /// Creates a new display mode.
    #[must_use]
    pub const fn new(width: u32, height: u32, refresh_mhz: u32) -> Self {
        Self {
            width,
            height,
            refresh_mhz,
        }
    }

    /// Validates that width, height, and refresh rate are non-zero.
    pub const fn validate(self) -> Result<(), Errno> {
        if self.width == 0 || self.height == 0 || self.refresh_mhz == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns total pixel count (`width * height`) using checked arithmetic.
    #[must_use]
    pub const fn pixel_count(self) -> Option<u64> {
        (self.width as u64).checked_mul(self.height as u64)
    }
}

/// Dumb linear framebuffer metadata with checked size and pitch calculation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DumbFb {
    pub id: FbId,
    pub width: u32,
    pub height: u32,
    pub bpp: u32,
    pub pitch: u32,
    pub size: u64,
}

impl DumbFb {
    /// Computes validated pitch and total byte size using checked arithmetic.
    ///
    /// Rejects zero dimensions, `bpp == 0`, non-byte-aligned `bpp`, and any `u32`/`u64` overflow.
    pub const fn new_checked(id: FbId, width: u32, height: u32, bpp: u32) -> Result<Self, Errno> {
        if width == 0 || height == 0 || bpp == 0 {
            return Err(Errno::Einval);
        }
        if !matches!(bpp.checked_rem(8), Some(0)) {
            return Err(Errno::Einval);
        }
        let bytes_per_pixel = match bpp.checked_div(8) {
            Some(v) => v,
            None => return Err(Errno::Einval),
        };
        let pitch = match width.checked_mul(bytes_per_pixel) {
            Some(v) => v,
            None => return Err(Errno::Eoverflow),
        };
        let size = match (pitch as u64).checked_mul(height as u64) {
            Some(v) => v,
            None => return Err(Errno::Eoverflow),
        };
        Ok(Self {
            id,
            width,
            height,
            bpp,
            pitch,
            size,
        })
    }

    /// Returns `Ok(())` if `pitch` is aligned to a non-zero power-of-two `align_bytes`.
    pub const fn validate_stride_alignment(&self, align_bytes: u32) -> Result<(), Errno> {
        if align_bytes == 0 || !align_bytes.is_power_of_two() {
            return Err(Errno::Einval);
        }
        let mask = align_bytes.wrapping_sub(1);
        if (self.pitch & mask) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns `true` if pitch is aligned to bytes-per-pixel and `size` covers `height * pitch`.
    #[must_use]
    pub const fn is_valid_for_mode(&self, mode: DisplayMode) -> bool {
        if self.width < mode.width || self.height < mode.height {
            return false;
        }
        let Some(bytes_per_pixel) = self.bpp.checked_div(8) else {
            return false;
        };
        if bytes_per_pixel == 0 {
            return false;
        }
        if !matches!(self.pitch.checked_rem(bytes_per_pixel), Some(0)) {
            return false;
        }
        let Some(min_pitch) = self.width.checked_mul(bytes_per_pixel) else {
            return false;
        };
        if self.pitch < min_pitch {
            return false;
        }
        let Some(min_size) = (self.pitch as u64).checked_mul(self.height as u64) else {
            return false;
        };
        self.size >= min_size
    }
}

/// Active CRTC scanout pipeline state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Crtc {
    pub id: CrtcId,
    pub active_mode: Option<DisplayMode>,
    pub fb_id: Option<FbId>,
    pub connector_id: Option<ConnectorId>,
    pub vblank_seq: u64,
}

/// Physical/virtual display connector state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Connector {
    pub id: ConnectorId,
    pub connected: bool,
    pub mode: Option<DisplayMode>,
    pub crtc_id: Option<CrtcId>,
}

/// Atomic modeset commit parameters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ModesetRequest {
    pub crtc_id: CrtcId,
    pub connector_id: ConnectorId,
    pub fb_id: FbId,
    pub mode: DisplayMode,
}

/// Fixed-capacity, deterministic DRM/KMS device state machine.
#[derive(Debug)]
pub struct DrmDevice<
    const MAX_CRTCS: usize = DEFAULT_MAX_CRTCS,
    const MAX_CONNECTORS: usize = DEFAULT_MAX_CONNECTORS,
    const MAX_FBS: usize = DEFAULT_MAX_FBS,
> {
    crtcs: [Option<Crtc>; MAX_CRTCS],
    connectors: [Option<Connector>; MAX_CONNECTORS],
    fbs: [Option<DumbFb>; MAX_FBS],
    next_crtc_id: u32,
    next_connector_id: u32,
    next_fb_id: u32,
}

impl<const MAX_CRTCS: usize, const MAX_CONNECTORS: usize, const MAX_FBS: usize> Default
    for DrmDevice<MAX_CRTCS, MAX_CONNECTORS, MAX_FBS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_CRTCS: usize, const MAX_CONNECTORS: usize, const MAX_FBS: usize>
    DrmDevice<MAX_CRTCS, MAX_CONNECTORS, MAX_FBS>
{
    /// Creates an empty DRM/KMS device state machine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            crtcs: [None; MAX_CRTCS],
            connectors: [None; MAX_CONNECTORS],
            fbs: [None; MAX_FBS],
            next_crtc_id: 1,
            next_connector_id: 1,
            next_fb_id: 1,
        }
    }

    /// Registers a new inactive CRTC.
    pub fn add_crtc(&mut self) -> Result<CrtcId, Errno> {
        for slot in &mut self.crtcs {
            if slot.is_none() {
                let id = CrtcId(self.next_crtc_id);
                self.next_crtc_id = self.next_crtc_id.saturating_add(1);
                *slot = Some(Crtc {
                    id,
                    active_mode: None,
                    fb_id: None,
                    connector_id: None,
                    vblank_seq: 0,
                });
                return Ok(id);
            }
        }
        Err(Errno::Enospc)
    }

    /// Registers a new display connector.
    pub fn add_connector(&mut self, connected: bool) -> Result<ConnectorId, Errno> {
        for slot in &mut self.connectors {
            if slot.is_none() {
                let id = ConnectorId(self.next_connector_id);
                self.next_connector_id = self.next_connector_id.saturating_add(1);
                *slot = Some(Connector {
                    id,
                    connected,
                    mode: None,
                    crtc_id: None,
                });
                return Ok(id);
            }
        }
        Err(Errno::Enospc)
    }

    /// Updates connector hotplug connection state.
    pub fn set_connector_connected(
        &mut self,
        id: ConnectorId,
        connected: bool,
    ) -> Result<(), Errno> {
        let conn = self
            .connectors
            .iter_mut()
            .flatten()
            .find(|c| c.id == id)
            .ok_or(Errno::Enoent)?;
        conn.connected = connected;
        Ok(())
    }

    /// Allocates a dumb framebuffer with checked pitch and byte-size overflow detection.
    pub fn create_dumb_fb(&mut self, width: u32, height: u32, bpp: u32) -> Result<FbId, Errno> {
        let id = FbId(self.next_fb_id);
        let fb = DumbFb::new_checked(id, width, height, bpp)?;
        for slot in &mut self.fbs {
            if slot.is_none() {
                self.next_fb_id = self.next_fb_id.saturating_add(1);
                *slot = Some(fb);
                return Ok(id);
            }
        }
        Err(Errno::Enospc)
    }

    /// Frees a dumb framebuffer slot if it is not currently bound to any active CRTC.
    ///
    /// Returns [`Errno::Enoent`] if `fb_id` does not exist, or [`Errno::Ebusy`] if it is
    /// actively being scanned out.
    pub fn destroy_dumb_fb(&mut self, fb_id: FbId) -> Result<(), Errno> {
        let in_use = self.crtcs.iter().flatten().any(|c| c.fb_id == Some(fb_id));
        if in_use {
            return Err(Errno::Ebusy);
        }
        for slot in &mut self.fbs {
            if let Some(fb) = slot
                && fb.id == fb_id
            {
                *slot = None;
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    /// Looks up a CRTC by identifier.
    #[must_use]
    pub fn crtc(&self, id: CrtcId) -> Option<&Crtc> {
        self.crtcs.iter().flatten().find(|c| c.id == id)
    }

    /// Looks up a connector by identifier.
    #[must_use]
    pub fn connector(&self, id: ConnectorId) -> Option<&Connector> {
        self.connectors.iter().flatten().find(|c| c.id == id)
    }

    /// Looks up a dumb framebuffer by identifier.
    #[must_use]
    pub fn fb(&self, id: FbId) -> Option<&DumbFb> {
        self.fbs.iter().flatten().find(|f| f.id == id)
    }

    /// Atomically validates and commits a modeset configuration.
    ///
    /// If validation fails (invalid mode, missing CRTC/connector/FB, disconnected connector, or
    /// undersized/unaligned FB), active device state is left completely unchanged.
    pub fn commit_modeset(&mut self, req: &ModesetRequest) -> Result<(), Errno> {
        req.mode.validate()?;

        let _ = self.crtc(req.crtc_id).ok_or(Errno::Enoent)?;
        let conn = self.connector(req.connector_id).ok_or(Errno::Enoent)?;
        if !conn.connected {
            return Err(Errno::Enodev);
        }
        let fb = self.fb(req.fb_id).ok_or(Errno::Enoent)?;
        if !fb.is_valid_for_mode(req.mode) {
            return Err(Errno::Einval);
        }

        // All validation passed; clear any prior binding on this CRTC or connector.
        for c in self.connectors.iter_mut().flatten() {
            if c.crtc_id == Some(req.crtc_id) && c.id != req.connector_id {
                c.crtc_id = None;
                c.mode = None;
            }
        }
        for crtc in self.crtcs.iter_mut().flatten() {
            if crtc.connector_id == Some(req.connector_id) && crtc.id != req.crtc_id {
                crtc.connector_id = None;
                crtc.active_mode = None;
                crtc.fb_id = None;
            }
        }

        if let Some(crtc) = self
            .crtcs
            .iter_mut()
            .flatten()
            .find(|c| c.id == req.crtc_id)
        {
            crtc.active_mode = Some(req.mode);
            crtc.fb_id = Some(req.fb_id);
            crtc.connector_id = Some(req.connector_id);
        }
        if let Some(c) = self
            .connectors
            .iter_mut()
            .flatten()
            .find(|c| c.id == req.connector_id)
        {
            c.mode = Some(req.mode);
            c.crtc_id = Some(req.crtc_id);
        }

        Ok(())
    }

    /// Atomically swaps the scanout framebuffer on an active CRTC without changing mode
    /// or connector bindings. Leaves state unchanged if validation fails.
    pub fn page_flip(&mut self, crtc_id: CrtcId, fb_id: FbId) -> Result<(), Errno> {
        let active_mode = self
            .crtc(crtc_id)
            .ok_or(Errno::Enoent)?
            .active_mode
            .ok_or(Errno::Einval)?;
        let fb = self.fb(fb_id).ok_or(Errno::Enoent)?;
        if !fb.is_valid_for_mode(active_mode) {
            return Err(Errno::Einval);
        }
        if let Some(crtc) = self.crtcs.iter_mut().flatten().find(|c| c.id == crtc_id) {
            crtc.fb_id = Some(fb_id);
        }
        Ok(())
    }

    /// Disables an active CRTC and clears its paired connector binding.
    pub fn disable_crtc(&mut self, crtc_id: CrtcId) -> Result<(), Errno> {
        let connector_id = {
            let crtc = self
                .crtcs
                .iter_mut()
                .flatten()
                .find(|c| c.id == crtc_id)
                .ok_or(Errno::Enoent)?;
            crtc.active_mode = None;
            crtc.fb_id = None;
            crtc.connector_id.take()
        };
        if let Some(cid) = connector_id
            && let Some(conn) = self.connectors.iter_mut().flatten().find(|c| c.id == cid)
        {
            conn.crtc_id = None;
            conn.mode = None;
        }
        Ok(())
    }

    /// Advances the vertical blanking counter for an active CRTC and returns the new sequence.
    ///
    /// Returns [`Errno::Enoent`] if the CRTC does not exist, or [`Errno::Einval`] if inactive.
    pub fn tick_vblank(&mut self, crtc_id: CrtcId) -> Result<u64, Errno> {
        let crtc = self
            .crtcs
            .iter_mut()
            .flatten()
            .find(|c| c.id == crtc_id)
            .ok_or(Errno::Enoent)?;
        if crtc.active_mode.is_none() {
            return Err(Errno::Einval);
        }
        crtc.vblank_seq = crtc.vblank_seq.saturating_add(1);
        Ok(crtc.vblank_seq)
    }

    /// Hashes all CRTCs, connectors, and framebuffers deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.next_crtc_id);
        hasher.write_u32(self.next_connector_id);
        hasher.write_u32(self.next_fb_id);

        for crtc in self.crtcs.iter().flatten() {
            hasher.write_u32(crtc.id.0);
            hash_opt_mode(hasher, crtc.active_mode);
            hash_opt_u32(hasher, crtc.fb_id.map(|f| f.0));
            hash_opt_u32(hasher, crtc.connector_id.map(|c| c.0));
            hasher.write_u64(crtc.vblank_seq);
        }

        for conn in self.connectors.iter().flatten() {
            hasher.write_u32(conn.id.0);
            hasher.write_u32(u32::from(conn.connected));
            hash_opt_mode(hasher, conn.mode);
            hash_opt_u32(hasher, conn.crtc_id.map(|c| c.0));
        }

        for fb in self.fbs.iter().flatten() {
            hasher.write_u32(fb.id.0);
            hasher.write_u32(fb.width);
            hasher.write_u32(fb.height);
            hasher.write_u32(fb.bpp);
            hasher.write_u32(fb.pitch);
            hasher.write_u64(fb.size);
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit deterministic hash of the current state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

fn hash_opt_u32(hasher: &mut DeterministicHasher, val: Option<u32>) {
    if let Some(v) = val {
        hasher.write_u32(1);
        hasher.write_u32(v);
    } else {
        hasher.write_u32(0);
    }
}

fn hash_opt_mode(hasher: &mut DeterministicHasher, mode: Option<DisplayMode>) {
    if let Some(m) = mode {
        hasher.write_u32(1);
        hasher.write_u32(m.width);
        hasher.write_u32(m.height);
        hasher.write_u32(m.refresh_mhz);
    } else {
        hasher.write_u32(0);
    }
}
