//! Deterministic, zero-allocation VirtIO input device config and event framing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Wire size in bytes of a [`VirtioInputEvent`] (`type`, `code`, `value`).
pub const VIRTIO_INPUT_EVENT_LEN: usize = 8;
/// Wire size in bytes of a [`VirtioInputAbsinfo`] (`min`, `max`, `fuzz`, `flat`, `res`).
pub const VIRTIO_INPUT_ABSINFO_LEN: usize = 20;
/// Wire size in bytes of a [`VirtioInputDevids`] (`bustype`, `vendor`, `product`, `version`).
pub const VIRTIO_INPUT_DEVIDS_LEN: usize = 8;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn fnv1a_byte(mut hash: u64, byte: u8) -> u64 {
    hash ^= byte as u64;
    hash.wrapping_mul(FNV_PRIME)
}

#[inline]
fn fnv1a_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash = fnv1a_byte(hash, b);
    }
    hash
}

/// VirtIO input configuration space selector (`VIRTIO_INPUT_CFG_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VirtioInputConfigSelect {
    /// Unset / no configuration selected (`0x00`).
    Unset = 0x00,
    /// Human-readable device name (`0x01`).
    IdName = 0x01,
    /// Device serial number (`0x02`).
    IdSerial = 0x02,
    /// Device IDs (`0x03`).
    IdDevids = 0x03,
    /// Input property bitmap (`0x10`).
    PropBits = 0x10,
    /// Supported event code bitmap for `subsel` event type (`0x11`).
    EvBits = 0x11,
    /// Absolute axis information for `subsel` axis code (`0x12`).
    AbsInfo = 0x12,
}

impl VirtioInputConfigSelect {
    /// Parses a raw selector byte into a [`VirtioInputConfigSelect`].
    ///
    /// Returns [`Errno::Einval`] for any undefined selector value.
    pub const fn from_u8(raw: u8) -> Result<Self, Errno> {
        match raw {
            0x00 => Ok(Self::Unset),
            0x01 => Ok(Self::IdName),
            0x02 => Ok(Self::IdSerial),
            0x03 => Ok(Self::IdDevids),
            0x10 => Ok(Self::PropBits),
            0x11 => Ok(Self::EvBits),
            0x12 => Ok(Self::AbsInfo),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw VirtIO selector byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// VirtIO input event record (8 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VirtioInputEvent {
    /// Linux input event type (`EV_*`).
    pub ev_type: u16,
    /// Linux input event code.
    pub code: u16,
    /// Linux input event value.
    pub value: u32,
}

impl VirtioInputEvent {
    /// Creates a new [`VirtioInputEvent`].
    pub const fn new(ev_type: u16, code: u16, value: u32) -> Self {
        Self {
            ev_type,
            code,
            value,
        }
    }

    /// Encodes the event into an 8-byte little-endian array.
    pub const fn encode(self) -> [u8; VIRTIO_INPUT_EVENT_LEN] {
        let ty = self.ev_type.to_le_bytes();
        let co = self.code.to_le_bytes();
        let va = self.value.to_le_bytes();
        [ty[0], ty[1], co[0], co[1], va[0], va[1], va[2], va[3]]
    }

    /// Decodes an event from an exact 8-byte little-endian slice.
    ///
    /// Returns [`Errno::Einval`] if `bytes.len() != VIRTIO_INPUT_EVENT_LEN`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let raw: &[u8; VIRTIO_INPUT_EVENT_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
        Ok(Self {
            ev_type: u16::from_le_bytes([raw[0], raw[1]]),
            code: u16::from_le_bytes([raw[2], raw[3]]),
            value: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// VirtIO input absolute axis information (20 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VirtioInputAbsinfo {
    /// Minimum axis value.
    pub min: u32,
    /// Maximum axis value.
    pub max: u32,
    /// Fuzz value for noise filtering.
    pub fuzz: u32,
    /// Flat center region value.
    pub flat: u32,
    /// Axis resolution.
    pub res: u32,
}

impl VirtioInputAbsinfo {
    /// Creates a new [`VirtioInputAbsinfo`].
    pub const fn new(min: u32, max: u32, fuzz: u32, flat: u32, res: u32) -> Self {
        Self {
            min,
            max,
            fuzz,
            flat,
            res,
        }
    }

    /// Encodes the absinfo record into a 20-byte little-endian array.
    pub const fn encode(self) -> [u8; VIRTIO_INPUT_ABSINFO_LEN] {
        let min = self.min.to_le_bytes();
        let max = self.max.to_le_bytes();
        let fuzz = self.fuzz.to_le_bytes();
        let flat = self.flat.to_le_bytes();
        let res = self.res.to_le_bytes();
        [
            min[0], min[1], min[2], min[3],
            max[0], max[1], max[2], max[3],
            fuzz[0], fuzz[1], fuzz[2], fuzz[3],
            flat[0], flat[1], flat[2], flat[3],
            res[0], res[1], res[2], res[3],
        ]
    }

    /// Decodes an absinfo record from an exact 20-byte little-endian slice.
    ///
    /// Returns [`Errno::Einval`] if `bytes.len() != VIRTIO_INPUT_ABSINFO_LEN`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let raw: &[u8; VIRTIO_INPUT_ABSINFO_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
        Ok(Self {
            min: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            max: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            fuzz: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flat: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            res: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
        })
    }
}

/// VirtIO input device identification fields (8 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VirtioInputDevids {
    /// Bus type (`BUS_*`).
    pub bustype: u16,
    /// Vendor identifier.
    pub vendor: u16,
    /// Product identifier.
    pub product: u16,
    /// Device version.
    pub version: u16,
}

impl VirtioInputDevids {
    /// Creates a new [`VirtioInputDevids`].
    pub const fn new(bustype: u16, vendor: u16, product: u16, version: u16) -> Self {
        Self {
            bustype,
            vendor,
            product,
            version,
        }
    }

    /// Encodes device IDs into an 8-byte little-endian array.
    pub const fn encode(self) -> [u8; VIRTIO_INPUT_DEVIDS_LEN] {
        let bt = self.bustype.to_le_bytes();
        let vn = self.vendor.to_le_bytes();
        let pr = self.product.to_le_bytes();
        let vr = self.version.to_le_bytes();
        [bt[0], bt[1], vn[0], vn[1], pr[0], pr[1], vr[0], vr[1]]
    }

    /// Decodes device IDs from an exact 8-byte little-endian slice.
    ///
    /// Returns [`Errno::Einval`] if `bytes.len() != VIRTIO_INPUT_DEVIDS_LEN`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let raw: &[u8; VIRTIO_INPUT_DEVIDS_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
        Ok(Self {
            bustype: u16::from_le_bytes([raw[0], raw[1]]),
            vendor: u16::from_le_bytes([raw[2], raw[3]]),
            product: u16::from_le_bytes([raw[4], raw[5]]),
            version: u16::from_le_bytes([raw[6], raw[7]]),
        })
    }
}

/// Computes a deterministic 64-bit FNV-1a digest over VirtIO input config and events.
pub fn hash_state(
    select: VirtioInputConfigSelect,
    devids: &VirtioInputDevids,
    absinfo: Option<&VirtioInputAbsinfo>,
    events: &[VirtioInputEvent],
) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    hash = fnv1a_byte(hash, select.as_u8());
    hash = fnv1a_bytes(hash, &devids.encode());
    match absinfo {
        Some(info) => {
            hash = fnv1a_byte(hash, 1);
            hash = fnv1a_bytes(hash, &info.encode());
        }
        None => {
            hash = fnv1a_byte(hash, 0);
        }
    }
    hash = fnv1a_bytes(hash, &(events.len() as u64).to_le_bytes());
    for event in events {
        hash = fnv1a_bytes(hash, &event.encode());
    }
    hash
}
