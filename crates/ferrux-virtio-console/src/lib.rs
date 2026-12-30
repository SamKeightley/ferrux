//! Deterministic, zero-allocation VirtIO console control framing and multiport
//! state machine.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`VirtioConsoleControl`]: 8-byte little-endian control message header codec
//!   with standard VirtIO 1.2 console event constants.
//! - [`ConsolePortTable`]: fixed-capacity multiport lifecycle table supporting
//!   add/remove/ready/open/console-flag transitions and `(rows, cols)` resize.
//! - Deterministic [`ConsolePortTable::hash_state`] using [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of `struct virtio_console_control`.
pub const CONTROL_HDR_LEN: usize = 8;
/// Default maximum number of concurrent ports in [`ConsolePortTable`].
pub const DEFAULT_MAX_PORTS: usize = 16;

/// Device ready control event.
pub const VIRTIO_CONSOLE_DEVICE_READY: u16 = 0;
/// Port add control event (`DEVICE_ADD` / `PORT_ADD`).
pub const VIRTIO_CONSOLE_PORT_ADD: u16 = 1;
/// Port remove control event (`DEVICE_REMOVE` / `PORT_REMOVE`).
pub const VIRTIO_CONSOLE_PORT_REMOVE: u16 = 2;
/// Port ready control event.
pub const VIRTIO_CONSOLE_PORT_READY: u16 = 3;
/// Mark port as a console port.
pub const VIRTIO_CONSOLE_CONSOLE_PORT: u16 = 4;
/// Console resize notification.
pub const VIRTIO_CONSOLE_RESIZE: u16 = 5;
/// Port open/close control event.
pub const VIRTIO_CONSOLE_PORT_OPEN: u16 = 6;
/// Port name announcement control event.
pub const VIRTIO_CONSOLE_PORT_NAME: u16 = 7;

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(slice);
    Ok(u32::from_le_bytes(bytes))
}

fn write_u16_le(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// 8-byte little-endian VirtIO console control message (`struct virtio_console_control`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VirtioConsoleControl {
    pub id: u32,
    pub event: u16,
    pub value: u16,
}

impl VirtioConsoleControl {
    /// Encodes the control header into the first 8 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < CONTROL_HDR_LEN {
            return Err(Errno::Enospc);
        }
        write_u32_le(dst, 0, self.id)?;
        write_u16_le(dst, 4, self.event)?;
        write_u16_le(dst, 6, self.value)?;
        Ok(CONTROL_HDR_LEN)
    }

    /// Decodes an 8-byte little-endian control header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < CONTROL_HDR_LEN {
            return Err(Errno::Einval);
        }
        Ok(Self {
            id: read_u32_le(src, 0)?,
            event: read_u16_le(src, 4)?,
            value: read_u16_le(src, 6)?,
        })
    }
}

/// State of a single VirtIO console port.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ConsolePort {
    pub id: u32,
    pub ready: bool,
    pub open: bool,
    pub is_console: bool,
    pub rows: u16,
    pub cols: u16,
}

impl ConsolePort {
    #[must_use]
    const fn new(id: u32) -> Self {
        Self {
            id,
            ready: false,
            open: false,
            is_console: false,
            rows: 24,
            cols: 80,
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.id);
        hasher.write_bytes(&[
            u8::from(self.ready),
            u8::from(self.open),
            u8::from(self.is_console),
        ]);
        hasher.write_bytes(&self.rows.to_le_bytes());
        hasher.write_bytes(&self.cols.to_le_bytes());
    }
}

/// Fixed-capacity VirtIO console multiport lifecycle table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolePortTable<const MAX_PORTS: usize = DEFAULT_MAX_PORTS> {
    device_ready: bool,
    ports: [Option<ConsolePort>; MAX_PORTS],
    count: usize,
}

impl<const MAX_PORTS: usize> Default for ConsolePortTable<MAX_PORTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PORTS: usize> ConsolePortTable<MAX_PORTS> {
    /// Creates an empty port table with `device_ready == false`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            device_ready: false,
            ports: [None; MAX_PORTS],
            count: 0,
        }
    }

    #[must_use]
    pub const fn device_ready(&self) -> bool {
        self.device_ready
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Sets the device-ready state.
    pub fn set_device_ready(&mut self, ready: bool) {
        self.device_ready = ready;
    }

    /// Adds a new port with identifier `id`.
    ///
    /// Returns [`Errno::Eexist`] if `id` is already present, or [`Errno::Enospc`]
    /// if the table is full.
    pub fn add_port(&mut self, id: u32) -> Result<(), Errno> {
        if self.port(id).is_some() {
            return Err(Errno::Eexist);
        }
        if self.count >= MAX_PORTS {
            return Err(Errno::Enospc);
        }
        let slot = self.ports.get_mut(self.count).ok_or(Errno::Enospc)?;
        *slot = Some(ConsolePort::new(id));
        self.count = self.count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Removes port `id`, compacting trailing entries to preserve deterministic order.
    pub fn remove_port(&mut self, id: u32) -> Result<(), Errno> {
        let mut found: Option<usize> = None;
        for idx in 0..self.count {
            if let Some(Some(p)) = self.ports.get(idx)
                && p.id == id
            {
                found = Some(idx);
                break;
            }
        }
        let pos = found.ok_or(Errno::Enoent)?;
        let last_idx = self.count.checked_sub(1).ok_or(Errno::Enoent)?;
        for idx in pos..last_idx {
            let next_idx = idx.checked_add(1).ok_or(Errno::Eoverflow)?;
            let next_val = self.ports.get(next_idx).copied().flatten();
            let dst = self.ports.get_mut(idx).ok_or(Errno::Einval)?;
            *dst = next_val;
        }
        let tail = self.ports.get_mut(last_idx).ok_or(Errno::Einval)?;
        *tail = None;
        self.count = last_idx;
        Ok(())
    }

    /// Looks up a port by identifier.
    #[must_use]
    pub fn port(&self, id: u32) -> Option<&ConsolePort> {
        for idx in 0..self.count {
            if let Some(Some(p)) = self.ports.get(idx)
                && p.id == id
            {
                return Some(p);
            }
        }
        None
    }

    fn port_mut(&mut self, id: u32) -> Result<&mut ConsolePort, Errno> {
        self.ports
            .iter_mut()
            .take(self.count)
            .flatten()
            .find(|p| p.id == id)
            .ok_or(Errno::Enoent)
    }

    /// Resizes console port `id` to `(rows, cols)`, rejecting zero dimensions with [`Errno::Einval`].
    pub fn resize_port(&mut self, id: u32, rows: u16, cols: u16) -> Result<(), Errno> {
        if rows == 0 || cols == 0 {
            return Err(Errno::Einval);
        }
        let p = self.port_mut(id)?;
        p.rows = rows;
        p.cols = cols;
        Ok(())
    }

    /// Applies a decoded [`VirtioConsoleControl`] message to the port table.
    pub fn apply_control(&mut self, msg: VirtioConsoleControl) -> Result<(), Errno> {
        match msg.event {
            VIRTIO_CONSOLE_DEVICE_READY => {
                self.device_ready = msg.value != 0;
                Ok(())
            }
            VIRTIO_CONSOLE_PORT_ADD => self.add_port(msg.id),
            VIRTIO_CONSOLE_PORT_REMOVE => self.remove_port(msg.id),
            VIRTIO_CONSOLE_PORT_READY => {
                let p = self.port_mut(msg.id)?;
                p.ready = msg.value != 0;
                Ok(())
            }
            VIRTIO_CONSOLE_CONSOLE_PORT => {
                let p = self.port_mut(msg.id)?;
                p.is_console = msg.value != 0;
                Ok(())
            }
            VIRTIO_CONSOLE_PORT_OPEN => {
                let p = self.port_mut(msg.id)?;
                p.open = msg.value != 0;
                Ok(())
            }
            VIRTIO_CONSOLE_PORT_NAME => {
                let _ = self.port(msg.id).ok_or(Errno::Enoent)?;
                Ok(())
            }
            VIRTIO_CONSOLE_RESIZE => {
                let _ = self.port(msg.id).ok_or(Errno::Enoent)?;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Computes a deterministic FNV-1a digest of device readiness and all ports.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[u8::from(self.device_ready)]);
        hasher.write_u64(self.count as u64);
        for idx in 0..self.count {
            if let Some(Some(p)) = self.ports.get(idx) {
                p.hash_into(&mut hasher);
            }
        }
        hasher.finish()
    }
}
