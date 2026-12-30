#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// PCI Vendor-Specific capability ID (`PCI_CAP_ID_VNDR`).
pub const VIRTIO_PCI_CAP_VNDR_ID: u8 = 0x09;
/// Maximum valid PCI BAR index (BAR0..=BAR5).
pub const VIRTIO_PCI_MAX_BAR: u8 = 5;

/// Wire length in bytes of `struct virtio_pci_cap`.
pub const VIRTIO_PCI_CAP_LEN: usize = 16;
/// Wire length in bytes of `struct virtio_pci_notify_cap`.
pub const VIRTIO_PCI_NOTIFY_CAP_LEN: usize = 20;

/// Standard VirtIO PCI modern capability `cfg_type` constants.
pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
pub const VIRTIO_PCI_CAP_PCI_CFG: u8 = 5;

/// Returns `true` if `cfg_type` is one of the standard modern VirtIO PCI capability types (`1..=5`).
#[must_use]
pub const fn is_valid_cfg_type(cfg_type: u8) -> bool {
    cfg_type >= VIRTIO_PCI_CAP_COMMON_CFG && cfg_type <= VIRTIO_PCI_CAP_PCI_CFG
}

fn write_slice(dst: &mut [u8], start: usize, src: &[u8]) {
    let Some(end) = start.checked_add(src.len()) else {
        return;
    };
    if let Some(target) = dst.get_mut(start..end) {
        target.copy_from_slice(src);
    }
}

fn read_u32_le(src: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = src.get(start..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// VirtIO PCI modern capability header (16-byte little-endian framing).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioPciCap {
    pub cap_vndr: u8,
    pub cap_next: u8,
    pub cap_len: u8,
    pub cfg_type: u8,
    pub bar: u8,
    pub id: u8,
    pub padding: [u8; 2],
    pub offset: u32,
    pub length: u32,
}

impl Default for VirtioPciCap {
    fn default() -> Self {
        Self {
            cap_vndr: VIRTIO_PCI_CAP_VNDR_ID,
            cap_next: 0,
            cap_len: VIRTIO_PCI_CAP_LEN as u8,
            cfg_type: VIRTIO_PCI_CAP_COMMON_CFG,
            bar: 0,
            id: 0,
            padding: [0u8; 2],
            offset: 0,
            length: 0,
        }
    }
}

impl VirtioPciCap {
    /// Validates vendor ID (`0x09`), BAR range (`<= 5`), `cap_len >= 16`,
    /// known `cfg_type` (`1..=5`), and checked `offset + length`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.cap_vndr != VIRTIO_PCI_CAP_VNDR_ID {
            return Err(Errno::Einval);
        }
        if (self.cap_len as usize) < VIRTIO_PCI_CAP_LEN {
            return Err(Errno::Einval);
        }
        if !is_valid_cfg_type(self.cfg_type) {
            return Err(Errno::Einval);
        }
        if self.bar > VIRTIO_PCI_MAX_BAR {
            return Err(Errno::Einval);
        }
        if self.offset.checked_add(self.length).is_none() {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the capability into its 16-byte little-endian wire layout.
    pub fn encode_le(&self) -> Result<[u8; VIRTIO_PCI_CAP_LEN], Errno> {
        self.validate()?;
        let mut out = [0u8; VIRTIO_PCI_CAP_LEN];
        write_slice(
            &mut out,
            0,
            &[
                self.cap_vndr,
                self.cap_next,
                self.cap_len,
                self.cfg_type,
                self.bar,
                self.id,
            ],
        );
        write_slice(&mut out, 6, &self.padding);
        write_slice(&mut out, 8, &self.offset.to_le_bytes());
        write_slice(&mut out, 12, &self.length.to_le_bytes());
        Ok(out)
    }

    /// Decodes a 16-byte little-endian capability, rejecting invalid length or field values.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != VIRTIO_PCI_CAP_LEN {
            return Err(Errno::Einval);
        }
        let cap_vndr = bytes.first().copied().ok_or(Errno::Einval)?;
        let cap_next = bytes.get(1).copied().ok_or(Errno::Einval)?;
        let cap_len = bytes.get(2).copied().ok_or(Errno::Einval)?;
        let cfg_type = bytes.get(3).copied().ok_or(Errno::Einval)?;
        let bar = bytes.get(4).copied().ok_or(Errno::Einval)?;
        let id = bytes.get(5).copied().ok_or(Errno::Einval)?;
        let mut padding = [0u8; 2];
        padding.copy_from_slice(bytes.get(6..8).ok_or(Errno::Einval)?);
        let offset = read_u32_le(bytes, 8).ok_or(Errno::Einval)?;
        let length = read_u32_le(bytes, 12).ok_or(Errno::Einval)?;

        let cap = Self {
            cap_vndr,
            cap_next,
            cap_len,
            cfg_type,
            bar,
            id,
            padding,
            offset,
            length,
        };
        cap.validate()?;
        Ok(cap)
    }

    /// Deterministically hashes canonical fields.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[
            self.cap_vndr,
            self.cap_next,
            self.cap_len,
            self.cfg_type,
            self.bar,
            self.id,
        ]);
        hasher.write_bytes(&self.padding);
        hasher.write_u32(self.offset);
        hasher.write_u32(self.length);
    }
}

/// VirtIO PCI notification capability (20-byte little-endian framing).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioPciNotifyCap {
    pub cap: VirtioPciCap,
    pub notify_off_multiplier: u32,
}

impl Default for VirtioPciNotifyCap {
    fn default() -> Self {
        Self {
            cap: VirtioPciCap {
                cap_len: VIRTIO_PCI_NOTIFY_CAP_LEN as u8,
                cfg_type: VIRTIO_PCI_CAP_NOTIFY_CFG,
                ..VirtioPciCap::default()
            },
            notify_off_multiplier: 0,
        }
    }
}

impl VirtioPciNotifyCap {
    /// Validates the base capability plus `cfg_type == NOTIFY_CFG` and `cap_len >= 20`.
    pub fn validate(&self) -> Result<(), Errno> {
        self.cap.validate()?;
        if self.cap.cfg_type != VIRTIO_PCI_CAP_NOTIFY_CFG {
            return Err(Errno::Einval);
        }
        if (self.cap.cap_len as usize) < VIRTIO_PCI_NOTIFY_CAP_LEN {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the notify capability into its 20-byte little-endian wire layout.
    pub fn encode_le(&self) -> Result<[u8; VIRTIO_PCI_NOTIFY_CAP_LEN], Errno> {
        self.validate()?;
        let base = self.cap.encode_le()?;
        let mut out = [0u8; VIRTIO_PCI_NOTIFY_CAP_LEN];
        write_slice(&mut out, 0, &base);
        write_slice(&mut out, 16, &self.notify_off_multiplier.to_le_bytes());
        Ok(out)
    }

    /// Decodes a 20-byte little-endian notify capability, rejecting invalid length or fields.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != VIRTIO_PCI_NOTIFY_CAP_LEN {
            return Err(Errno::Einval);
        }
        let base_slice = bytes.get(..VIRTIO_PCI_CAP_LEN).ok_or(Errno::Einval)?;
        let cap = VirtioPciCap::decode_le(base_slice)?;
        let notify_off_multiplier = read_u32_le(bytes, 16).ok_or(Errno::Einval)?;
        let notify = Self {
            cap,
            notify_off_multiplier,
        };
        notify.validate()?;
        Ok(notify)
    }

    /// Deterministically hashes canonical fields including `notify_off_multiplier`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.cap.hash_state(hasher);
        hasher.write_u32(self.notify_off_multiplier);
    }
}
