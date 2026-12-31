//! Deterministic, zero-allocation VirtIO-GPIO request/response codec and line state machine.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - 8-byte little-endian [`VirtioGpioRequest`] (`req_type`, `gpio`, `value`) and 2-byte
//!   [`VirtioGpioResponse`] (`status`, `value`).
//! - Fixed-capacity [`VirtioGpioDevice`] executing requests against per-line active, direction,
//!   and value state (rejecting inactive/out-of-bounds lines and writes to non-output lines).
//! - Deterministic [`VirtioGpioDevice::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Exact wire size of `struct virtio_gpio_request` in bytes.
pub const VIRTIO_GPIO_REQ_LEN: usize = 8;
/// Exact wire size of `struct virtio_gpio_response` in bytes.
pub const VIRTIO_GPIO_RESP_LEN: usize = 2;

/// VirtIO-GPIO request type: activate line.
pub const ACTIVATE: u16 = 0x0001;
/// VirtIO-GPIO request type: deactivate line.
pub const DEACTIVATE: u16 = 0x0002;
/// VirtIO-GPIO request type: get direction.
pub const GET_DIRECTION: u16 = 0x0003;
/// VirtIO-GPIO request type: set direction.
pub const SET_DIRECTION: u16 = 0x0004;
/// VirtIO-GPIO request type: get value.
pub const GET_VALUE: u16 = 0x0005;
/// VirtIO-GPIO request type: set value.
pub const SET_VALUE: u16 = 0x0006;

/// VirtIO-GPIO direction: none/unconfigured.
pub const NONE: u8 = 0x00;
/// VirtIO-GPIO direction: output.
pub const OUT: u8 = 0x01;
/// VirtIO-GPIO direction: input.
pub const IN: u8 = 0x02;

/// VirtIO-GPIO response status: OK.
pub const OK: u8 = 0x00;
/// VirtIO-GPIO response status: error.
pub const ERR: u8 = 0x01;

/// 8-byte little-endian VirtIO-GPIO request packet.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioGpioRequest {
    pub req_type: u16,
    pub gpio: u16,
    pub value: u32,
}

impl VirtioGpioRequest {
    /// Validates that `req_type` is one of the standard VirtIO-GPIO request opcodes.
    pub const fn validate_type(req_type: u16) -> Result<(), Errno> {
        match req_type {
            ACTIVATE | DEACTIVATE | GET_DIRECTION | SET_DIRECTION | GET_VALUE | SET_VALUE => Ok(()),
            _ => Err(Errno::Einval),
        }
    }

    /// Encodes this request in little-endian wire format into the first 8 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        Self::validate_type(self.req_type)?;
        let dst = out.get_mut(..VIRTIO_GPIO_REQ_LEN).ok_or(Errno::Einval)?;
        write_u16_le(dst, 0x00, self.req_type)?;
        write_u16_le(dst, 0x02, self.gpio)?;
        write_u32_le(dst, 0x04, self.value)?;
        Ok(VIRTIO_GPIO_REQ_LEN)
    }

    /// Decodes an 8-byte little-endian VirtIO-GPIO request from `raw`.
    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        let src = raw.get(..VIRTIO_GPIO_REQ_LEN).ok_or(Errno::Einval)?;
        let req_type = read_u16_le(src, 0x00)?;
        Self::validate_type(req_type)?;
        Ok(Self {
            req_type,
            gpio: read_u16_le(src, 0x02)?,
            value: read_u32_le(src, 0x04)?,
        })
    }
}

/// 2-byte little-endian VirtIO-GPIO response packet.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioGpioResponse {
    pub status: u8,
    pub value: u8,
}

impl VirtioGpioResponse {
    /// Creates an `OK` response carrying `value`.
    #[must_use]
    pub const fn ok(value: u8) -> Self {
        Self { status: OK, value }
    }

    /// Creates an `ERR` response.
    #[must_use]
    pub const fn err() -> Self {
        Self {
            status: ERR,
            value: 0,
        }
    }

    /// Encodes this response into the first 2 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if !matches!(self.status, OK | ERR) {
            return Err(Errno::Einval);
        }
        let dst = out.get_mut(..VIRTIO_GPIO_RESP_LEN).ok_or(Errno::Einval)?;
        if let Some(s) = dst.first_mut() {
            *s = self.status;
        }
        if let Some(v) = dst.get_mut(1) {
            *v = self.value;
        }
        Ok(VIRTIO_GPIO_RESP_LEN)
    }

    /// Decodes a 2-byte VirtIO-GPIO response from `raw`.
    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        let src = raw.get(..VIRTIO_GPIO_RESP_LEN).ok_or(Errno::Einval)?;
        let status = *src.first().ok_or(Errno::Einval)?;
        if !matches!(status, OK | ERR) {
            return Err(Errno::Einval);
        }
        let value = *src.get(1).ok_or(Errno::Einval)?;
        Ok(Self { status, value })
    }
}

/// State of a single GPIO line inside [`VirtioGpioDevice`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct GpioLine {
    pub active: bool,
    pub direction: u8,
    pub value: u8,
}

impl GpioLine {
    const fn new() -> Self {
        Self {
            active: false,
            direction: NONE,
            value: 0,
        }
    }
}

/// Fixed-capacity simulated VirtIO-GPIO controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioGpioDevice<const N: usize> {
    lines: [GpioLine; N],
}

impl<const N: usize> Default for VirtioGpioDevice<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> VirtioGpioDevice<N> {
    /// Creates a new GPIO controller with all `N` lines inactive.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lines: [GpioLine::new(); N],
        }
    }

    /// Returns a read-only reference to line `gpio`.
    #[must_use]
    pub fn line(&self, gpio: u16) -> Option<&GpioLine> {
        self.lines.get(usize::from(gpio))
    }

    /// Executes a [`VirtioGpioRequest`] against line state, returning a [`VirtioGpioResponse`].
    pub fn handle_request(&mut self, req: &VirtioGpioRequest) -> VirtioGpioResponse {
        let Some(line) = self.lines.get_mut(usize::from(req.gpio)) else {
            return VirtioGpioResponse::err();
        };

        match req.req_type {
            ACTIVATE => {
                line.active = true;
                VirtioGpioResponse::ok(0)
            }
            DEACTIVATE => {
                *line = GpioLine::new();
                VirtioGpioResponse::ok(0)
            }
            GET_DIRECTION => {
                if !line.active {
                    return VirtioGpioResponse::err();
                }
                VirtioGpioResponse::ok(line.direction)
            }
            SET_DIRECTION => {
                if !line.active {
                    return VirtioGpioResponse::err();
                }
                let dir = match req.value {
                    0 => NONE,
                    1 => OUT,
                    2 => IN,
                    _ => return VirtioGpioResponse::err(),
                };
                line.direction = dir;
                VirtioGpioResponse::ok(0)
            }
            GET_VALUE => {
                if !line.active {
                    return VirtioGpioResponse::err();
                }
                VirtioGpioResponse::ok(line.value)
            }
            SET_VALUE => {
                if !line.active || line.direction != OUT {
                    return VirtioGpioResponse::err();
                }
                line.value = u8::from(req.value != 0);
                VirtioGpioResponse::ok(0)
            }
            _ => VirtioGpioResponse::err(),
        }
    }

    /// Hashes all GPIO line states deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(N as u64);
        for line in &self.lines {
            hasher.write_u32(u32::from(line.active));
            hasher.write_u32(u32::from(line.direction));
            hasher.write_u32(u32::from(line.value));
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of the controller state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, Errno> {
    let end = off.checked_add(2).ok_or(Errno::Einval)?;
    let s = buf.get(off..end).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
    ]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(off..end).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
    ]))
}

fn write_u16_le(buf: &mut [u8], off: usize, val: u16) -> Result<(), Errno> {
    let end = off.checked_add(2).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(off..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) -> Result<(), Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(off..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}
