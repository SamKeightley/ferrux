// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation VirtIO GPU 2D command header codec &
//! resource/scanout state model (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - 24-byte little-endian [`VirtioGpuCtrlHdr`] codec with standard 2D command
//!   and response constants.
//! - Fixed-capacity [`Gpu2dState`] tracking 2D resources (`resource_id`,
//!   `format`, `width`, `height`) and scanouts (`scanout_id`, `resource_id`,
//!   rect bounds validation).
//! - Deterministic [`Gpu2dState::hash_state`] and
//!   [`Gpu2dState::verify_invariants`] helpers for deterministic simulation
//!   testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed wire size of a VirtIO GPU control header in bytes.
pub const VIRTIO_GPU_CTRL_HDR_LEN: usize = 24;

/// Maximum number of concurrent 2D resources in [`Gpu2dState`].
pub const MAX_RESOURCES: usize = 16;
/// Maximum number of scanouts in [`Gpu2dState`].
pub const MAX_SCANOUTS: usize = 4;

// VirtIO GPU 2D command types.
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;

// Alias constants matching shorthand names.
pub const GET_DISPLAY_INFO: u32 = VIRTIO_GPU_CMD_GET_DISPLAY_INFO;
pub const RESOURCE_CREATE_2D: u32 = VIRTIO_GPU_CMD_RESOURCE_CREATE_2D;
pub const RESOURCE_UNREF: u32 = VIRTIO_GPU_CMD_RESOURCE_UNREF;
pub const SET_SCANOUT: u32 = VIRTIO_GPU_CMD_SET_SCANOUT;
pub const RESOURCE_FLUSH: u32 = VIRTIO_GPU_CMD_RESOURCE_FLUSH;
pub const TRANSFER_TO_HOST_2D: u32 = VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D;

// VirtIO GPU response types.
pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1202;
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1203;

pub const RESP_OK_NODATA: u32 = VIRTIO_GPU_RESP_OK_NODATA;
pub const RESP_ERR_INVALID_RESOURCE_ID: u32 = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
pub const RESP_ERR_INVALID_PARAMETER: u32 = VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER;

// Common VirtIO GPU 2D pixel formats.
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM: u32 = 3;
pub const VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM: u32 = 4;
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;
pub const VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM: u32 = 68;
pub const VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM: u32 = 121;
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 134;

/// 24-byte little-endian VirtIO GPU control command/response header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioGpuCtrlHdr {
    pub cmd_type: u32,
    pub flags: u32,
    pub fence_id: u64,
    pub ctx_id: u32,
    pub ring_idx: u8,
    pub padding: [u8; 3],
}

impl VirtioGpuCtrlHdr {
    /// Constructs a new control header with zeroed padding.
    #[must_use]
    pub const fn new(cmd_type: u32, flags: u32, fence_id: u64, ctx_id: u32, ring_idx: u8) -> Self {
        Self {
            cmd_type,
            flags,
            fence_id,
            ctx_id,
            ring_idx,
            padding: [0; 3],
        }
    }

    /// Encodes the header in little-endian wire format into `out` (`>= 24` bytes).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < VIRTIO_GPU_CTRL_HDR_LEN {
            return Err(Errno::Einval);
        }
        let target = out
            .get_mut(..VIRTIO_GPU_CTRL_HDR_LEN)
            .ok_or(Errno::Einval)?;
        write_le_bytes(target, 0, &self.cmd_type.to_le_bytes())?;
        write_le_bytes(target, 4, &self.flags.to_le_bytes())?;
        write_le_bytes(target, 8, &self.fence_id.to_le_bytes())?;
        write_le_bytes(target, 16, &self.ctx_id.to_le_bytes())?;
        if let Some(b) = target.get_mut(20) {
            *b = self.ring_idx;
        }
        write_le_bytes(target, 21, &self.padding)?;
        Ok(VIRTIO_GPU_CTRL_HDR_LEN)
    }

    /// Decodes a 24-byte little-endian VirtIO GPU control header from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < VIRTIO_GPU_CTRL_HDR_LEN {
            return Err(Errno::Einval);
        }
        let cmd_type = u32::from_le_bytes(read_array::<4>(buf, 0)?);
        let flags = u32::from_le_bytes(read_array::<4>(buf, 4)?);
        let fence_id = u64::from_le_bytes(read_array::<8>(buf, 8)?);
        let ctx_id = u32::from_le_bytes(read_array::<4>(buf, 16)?);
        let ring_idx = buf.get(20).copied().ok_or(Errno::Einval)?;
        let padding = read_array::<3>(buf, 21)?;

        Ok(Self {
            cmd_type,
            flags,
            fence_id,
            ctx_id,
            ring_idx,
            padding,
        })
    }
}

fn write_le_bytes(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    slice.copy_from_slice(src);
    Ok(())
}

fn read_array<const N: usize>(src: &[u8], offset: usize) -> Result<[u8; N], Errno> {
    let end = offset.checked_add(N).ok_or(Errno::Einval)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

/// Rectangular region within a 2D GPU resource.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioGpuRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl VirtioGpuRect {
    /// Checks whether this rectangle is non-empty and fits within `(res_w, res_h)`.
    #[must_use]
    pub const fn fits_within(&self, res_w: u32, res_h: u32) -> bool {
        if self.width == 0 || self.height == 0 {
            return false;
        }
        let Some(end_x) = self.x.checked_add(self.width) else {
            return false;
        };
        let Some(end_y) = self.y.checked_add(self.height) else {
            return false;
        };
        end_x <= res_w && end_y <= res_h
    }
}

/// Metadata for an allocated 2D VirtIO GPU resource.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Gpu2dResource {
    pub resource_id: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
}

/// Scanout binding associating a display head with a resource rectangle.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct GpuScanout {
    pub scanout_id: u32,
    pub resource_id: u32,
    pub rect: VirtioGpuRect,
}

/// Deterministic, fixed-capacity VirtIO GPU 2D resource & scanout state table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Gpu2dState {
    resources: [Option<Gpu2dResource>; MAX_RESOURCES],
    scanouts: [Option<GpuScanout>; MAX_SCANOUTS],
    transfer_count: u64,
    flush_count: u64,
}

impl Default for Gpu2dState {
    fn default() -> Self {
        Self::new()
    }
}

impl Gpu2dState {
    /// Creates an empty [`Gpu2dState`] with no resources or active scanouts.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            resources: [None; MAX_RESOURCES],
            scanouts: [None; MAX_SCANOUTS],
            transfer_count: 0,
            flush_count: 0,
        }
    }

    /// Creates a new 2D resource. Returns `Err(RESP_ERR_INVALID_PARAMETER)` if
    /// `resource_id == 0`, dimensions are zero, `resource_id` already exists,
    /// or the resource table is full.
    pub fn resource_create_2d(
        &mut self,
        resource_id: u32,
        format: u32,
        width: u32,
        height: u32,
    ) -> Result<(), u32> {
        if resource_id == 0 || width == 0 || height == 0 {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        if self.get_resource(resource_id).is_some() {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        let slot = self
            .resources
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(RESP_ERR_INVALID_PARAMETER)?;
        *slot = Some(Gpu2dResource {
            resource_id,
            format,
            width,
            height,
        });
        Ok(())
    }

    /// Unreferences (destroys) an existing 2D resource and clears any scanout
    /// currently bound to it.
    pub fn resource_unref(&mut self, resource_id: u32) -> Result<(), u32> {
        if resource_id == 0 {
            return Err(RESP_ERR_INVALID_RESOURCE_ID);
        }
        let slot = self
            .resources
            .iter_mut()
            .find(|s| s.is_some_and(|r| r.resource_id == resource_id))
            .ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
        *slot = None;

        for scanout in &mut self.scanouts {
            if scanout.is_some_and(|sc| sc.resource_id == resource_id) {
                *scanout = None;
            }
        }
        Ok(())
    }

    /// Binds a scanout head to a resource rectangle, or disables the scanout
    /// when `resource_id == 0`.
    pub fn set_scanout(
        &mut self,
        scanout_id: u32,
        resource_id: u32,
        rect: VirtioGpuRect,
    ) -> Result<(), u32> {
        let idx = usize::try_from(scanout_id).map_err(|_| RESP_ERR_INVALID_PARAMETER)?;
        if idx >= MAX_SCANOUTS {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }

        if resource_id == 0 {
            let slot = self.scanouts.get_mut(idx).ok_or(RESP_ERR_INVALID_PARAMETER)?;
            *slot = None;
            return Ok(());
        }

        let res = self
            .get_resource(resource_id)
            .ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
        if !rect.fits_within(res.width, res.height) {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }

        let slot = self.scanouts.get_mut(idx).ok_or(RESP_ERR_INVALID_PARAMETER)?;
        *slot = Some(GpuScanout {
            scanout_id,
            resource_id,
            rect,
        });
        Ok(())
    }

    /// Validates a host transfer rectangle for an existing 2D resource.
    pub fn transfer_to_host_2d(&mut self, resource_id: u32, rect: VirtioGpuRect) -> Result<(), u32> {
        let res = self
            .get_resource(resource_id)
            .ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
        if !rect.fits_within(res.width, res.height) {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        self.transfer_count = self.transfer_count.saturating_add(1);
        Ok(())
    }

    /// Validates a flush rectangle for an existing 2D resource.
    pub fn resource_flush(&mut self, resource_id: u32, rect: VirtioGpuRect) -> Result<(), u32> {
        let res = self
            .get_resource(resource_id)
            .ok_or(RESP_ERR_INVALID_RESOURCE_ID)?;
        if !rect.fits_within(res.width, res.height) {
            return Err(RESP_ERR_INVALID_PARAMETER);
        }
        self.flush_count = self.flush_count.saturating_add(1);
        Ok(())
    }

    /// Looks up a 2D resource by `resource_id`.
    #[must_use]
    pub fn get_resource(&self, resource_id: u32) -> Option<Gpu2dResource> {
        self.resources
            .iter()
            .flatten()
            .copied()
            .find(|r| r.resource_id == resource_id)
    }

    /// Looks up a scanout binding by `scanout_id`.
    #[must_use]
    pub fn get_scanout(&self, scanout_id: u32) -> Option<GpuScanout> {
        let idx = usize::try_from(scanout_id).ok()?;
        self.scanouts.get(idx).copied().flatten()
    }

    /// Number of currently allocated 2D resources.
    #[must_use]
    pub fn resource_count(&self) -> usize {
        self.resources.iter().filter(|s| s.is_some()).count()
    }

    /// Number of currently enabled scanouts.
    #[must_use]
    pub fn active_scanout_count(&self) -> usize {
        self.scanouts.iter().filter(|s| s.is_some()).count()
    }

    /// Number of successful `transfer_to_host_2d` operations.
    #[must_use]
    pub const fn transfer_count(&self) -> u64 {
        self.transfer_count
    }

    /// Number of successful `resource_flush` operations.
    #[must_use]
    pub const fn flush_count(&self) -> u64 {
        self.flush_count
    }

    /// Verifies that every active scanout references an existing resource and
    /// fits within its bounds.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        for sc in self.scanouts.iter().flatten() {
            let Some(res) = self.get_resource(sc.resource_id) else {
                return false;
            };
            if !sc.rect.fits_within(res.width, res.height) {
                return false;
            }
        }
        for res in self.resources.iter().flatten() {
            if res.resource_id == 0 || res.width == 0 || res.height == 0 {
                return false;
            }
        }
        true
    }

    /// Computes a deterministic 64-bit FNV-1a state digest.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        for res_opt in &self.resources {
            if let Some(r) = res_opt {
                hasher.write_u32(1);
                hasher.write_u32(r.resource_id);
                hasher.write_u32(r.format);
                hasher.write_u32(r.width);
                hasher.write_u32(r.height);
            } else {
                hasher.write_u32(0);
            }
        }
        for sc_opt in &self.scanouts {
            if let Some(sc) = sc_opt {
                hasher.write_u32(1);
                hasher.write_u32(sc.scanout_id);
                hasher.write_u32(sc.resource_id);
                hasher.write_u32(sc.rect.x);
                hasher.write_u32(sc.rect.y);
                hasher.write_u32(sc.rect.width);
                hasher.write_u32(sc.rect.height);
            } else {
                hasher.write_u32(0);
            }
        }
        hasher.write_u64(self.transfer_count);
        hasher.write_u64(self.flush_count);
        hasher.finish()
    }
}
