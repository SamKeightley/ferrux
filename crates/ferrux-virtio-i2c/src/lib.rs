//! Deterministic, zero-allocation VirtIO-I2C request header and status codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Wire size in bytes of a [`VirtioI2cOutHdr`].
pub const VIRTIO_I2C_OUT_HDR_LEN: usize = 8;
/// Wire size in bytes of a [`VirtioI2cInHdr`].
pub const VIRTIO_I2C_IN_HDR_LEN: usize = 1;

/// Flag: fail the next request in the same batch on error.
pub const VIRTIO_I2C_FLAGS_FAIL_NEXT: u32 = 1;
/// Flag: read transaction (`I2C_M_RD`).
pub const VIRTIO_I2C_FLAGS_M_RD: u32 = 2;
/// Bitmask of all defined VirtIO-I2C request flags.
pub const VIRTIO_I2C_KNOWN_FLAGS: u32 = VIRTIO_I2C_FLAGS_FAIL_NEXT | VIRTIO_I2C_FLAGS_M_RD;

/// Status: message transferred successfully.
pub const VIRTIO_I2C_MSG_OK: u8 = 0;
/// Status: message transfer failed.
pub const VIRTIO_I2C_MSG_ERR: u8 = 1;

/// Maximum valid 7-bit I2C target address.
pub const VIRTIO_I2C_ADDR_7BIT_MAX: u16 = 0x7f;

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

/// VirtIO-I2C outgoing request header (8 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VirtioI2cOutHdr {
    /// Target address in VirtIO-I2C wire format (`addr7 << 1`).
    pub addr: u16,
    /// Reserved padding (must be `0`).
    pub padding: u16,
    /// Request flags (`VIRTIO_I2C_FLAGS_*`).
    pub flags: u32,
}

impl VirtioI2cOutHdr {
    /// Validates raw wire fields (`addr`, `padding`, `flags`) and constructs a header.
    ///
    /// Rejects non-zero padding, unknown flags, odd wire addresses (bit 0 set),
    /// and addresses whose 7-bit value (`addr >> 1`) exceeds `0x7f` with [`Errno::Einval`].
    pub const fn new(addr: u16, padding: u16, flags: u32) -> Result<Self, Errno> {
        if padding != 0 {
            return Err(Errno::Einval);
        }
        if (flags & !VIRTIO_I2C_KNOWN_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if (addr & 1) != 0 || (addr >> 1) > VIRTIO_I2C_ADDR_7BIT_MAX {
            return Err(Errno::Einval);
        }
        Ok(Self {
            addr,
            padding,
            flags,
        })
    }

    /// Constructs a header from a 7-bit I2C address (`0x00..=0x7f`) and request flags.
    pub const fn from_7bit_addr(addr7: u16, flags: u32) -> Result<Self, Errno> {
        if addr7 > VIRTIO_I2C_ADDR_7BIT_MAX {
            return Err(Errno::Einval);
        }
        Self::new(addr7 << 1, 0, flags)
    }

    /// Extracts the 7-bit I2C target address (`addr >> 1`).
    pub const fn addr_7bit(self) -> Result<u16, Errno> {
        if (self.addr & 1) != 0 || (self.addr >> 1) > VIRTIO_I2C_ADDR_7BIT_MAX {
            return Err(Errno::Einval);
        }
        Ok(self.addr >> 1)
    }

    /// Returns `true` if `VIRTIO_I2C_FLAGS_FAIL_NEXT` is set.
    pub const fn fail_next(self) -> bool {
        (self.flags & VIRTIO_I2C_FLAGS_FAIL_NEXT) != 0
    }

    /// Returns `true` if `VIRTIO_I2C_FLAGS_M_RD` is set.
    pub const fn is_read(self) -> bool {
        (self.flags & VIRTIO_I2C_FLAGS_M_RD) != 0
    }

    /// Encodes the header into an 8-byte little-endian array.
    pub const fn encode(self) -> [u8; VIRTIO_I2C_OUT_HDR_LEN] {
        let a = self.addr.to_le_bytes();
        let p = self.padding.to_le_bytes();
        let f = self.flags.to_le_bytes();
        [a[0], a[1], p[0], p[1], f[0], f[1], f[2], f[3]]
    }

    /// Decodes and validates a header from an exact 8-byte little-endian slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let raw: &[u8; VIRTIO_I2C_OUT_HDR_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
        let addr = u16::from_le_bytes([raw[0], raw[1]]);
        let padding = u16::from_le_bytes([raw[2], raw[3]]);
        let flags = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Self::new(addr, padding, flags)
    }
}

/// VirtIO-I2C incoming response status header (1 byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirtioI2cInHdr {
    /// Transfer status (`VIRTIO_I2C_MSG_OK = 0` or `VIRTIO_I2C_MSG_ERR = 1`).
    pub status: u8,
}

impl VirtioI2cInHdr {
    /// Canonical success status header.
    pub const OK: Self = Self {
        status: VIRTIO_I2C_MSG_OK,
    };
    /// Canonical error status header.
    pub const ERR: Self = Self {
        status: VIRTIO_I2C_MSG_ERR,
    };

    /// Validates and constructs a [`VirtioI2cInHdr`].
    pub const fn new(status: u8) -> Result<Self, Errno> {
        match status {
            VIRTIO_I2C_MSG_OK | VIRTIO_I2C_MSG_ERR => Ok(Self { status }),
            _ => Err(Errno::Einval),
        }
    }

    /// Encodes the status header into a 1-byte array.
    pub const fn encode(self) -> [u8; VIRTIO_I2C_IN_HDR_LEN] {
        [self.status]
    }

    /// Decodes and validates a status header from an exact 1-byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let raw: &[u8; VIRTIO_I2C_IN_HDR_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
        Self::new(raw[0])
    }
}

/// Computes a deterministic 64-bit FNV-1a digest over an outgoing header and optional status.
pub fn hash_state(out_hdr: &VirtioI2cOutHdr, in_hdr: Option<&VirtioI2cInHdr>) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    hash = fnv1a_bytes(hash, &out_hdr.encode());
    match in_hdr {
        Some(hdr) => {
            hash = fnv1a_byte(hash, 1);
            hash = fnv1a_bytes(hash, &hdr.encode());
        }
        None => {
            hash = fnv1a_byte(hash, 0);
        }
    }
    hash
}
