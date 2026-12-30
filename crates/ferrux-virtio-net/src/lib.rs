#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Wire length in bytes of `struct virtio_net_hdr_v1`.
pub const VIRTIO_NET_HDR_V1_LEN: usize = 12;

/// Packet requires checksum calculation starting at `csum_start` + `csum_offset`.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
/// Packet checksum has already been validated by the device/host.
pub const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;
/// Mask of supported `virtio_net_hdr_v1.flags` bits.
const VIRTIO_NET_HDR_VALID_FLAGS: u8 = VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;

/// No segmentation offload.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// TCPv4 segmentation offload.
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
/// UDP fragmentation offload.
pub const VIRTIO_NET_HDR_GSO_UDP: u8 = 3;
/// TCPv6 segmentation offload.
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
/// ECN flag OR'd with a TCP/UDP GSO type.
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

fn write_slice(dst: &mut [u8], start: usize, src: &[u8]) {
    let Some(end) = start.checked_add(src.len()) else {
        return;
    };
    if let Some(target) = dst.get_mut(start..end) {
        target.copy_from_slice(src);
    }
}

fn read_u16_le(src: &[u8], start: usize) -> Option<u16> {
    let end = start.checked_add(2)?;
    let bytes: [u8; 2] = src.get(start..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

/// VirtIO 1.x `struct virtio_net_hdr_v1` (12-byte little-endian framing).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

impl VirtioNetHdr {
    /// Returns the base GSO type with `VIRTIO_NET_HDR_GSO_ECN` masked off.
    #[must_use]
    pub const fn gso_base_type(&self) -> u8 {
        self.gso_type & !VIRTIO_NET_HDR_GSO_ECN
    }

    /// Returns `true` if `VIRTIO_NET_HDR_F_NEEDS_CSUM` is set.
    #[must_use]
    pub const fn needs_csum(&self) -> bool {
        (self.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0
    }

    /// Returns `true` if `VIRTIO_NET_HDR_F_DATA_VALID` is set.
    #[must_use]
    pub const fn data_valid(&self) -> bool {
        (self.flags & VIRTIO_NET_HDR_F_DATA_VALID) != 0
    }

    /// Returns `true` if `VIRTIO_NET_HDR_GSO_ECN` is set.
    #[must_use]
    pub const fn has_ecn(&self) -> bool {
        (self.gso_type & VIRTIO_NET_HDR_GSO_ECN) != 0
    }

    /// Encodes the header into its canonical 12-byte little-endian wire representation.
    #[must_use]
    pub fn encode_le(&self) -> [u8; VIRTIO_NET_HDR_V1_LEN] {
        let mut out = [0u8; VIRTIO_NET_HDR_V1_LEN];
        write_slice(&mut out, 0, &[self.flags]);
        write_slice(&mut out, 1, &[self.gso_type]);
        write_slice(&mut out, 2, &self.hdr_len.to_le_bytes());
        write_slice(&mut out, 4, &self.gso_size.to_le_bytes());
        write_slice(&mut out, 6, &self.csum_start.to_le_bytes());
        write_slice(&mut out, 8, &self.csum_offset.to_le_bytes());
        write_slice(&mut out, 10, &self.num_buffers.to_le_bytes());
        out
    }

    /// Decodes a 12-byte little-endian `virtio_net_hdr_v1`, rejecting truncated buffers.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < VIRTIO_NET_HDR_V1_LEN {
            return Err(Errno::Einval);
        }
        let flags = bytes.first().copied().ok_or(Errno::Einval)?;
        let gso_type = bytes.get(1).copied().ok_or(Errno::Einval)?;
        let hdr_len = read_u16_le(bytes, 2).ok_or(Errno::Einval)?;
        let gso_size = read_u16_le(bytes, 4).ok_or(Errno::Einval)?;
        let csum_start = read_u16_le(bytes, 6).ok_or(Errno::Einval)?;
        let csum_offset = read_u16_le(bytes, 8).ok_or(Errno::Einval)?;
        let num_buffers = read_u16_le(bytes, 10).ok_or(Errno::Einval)?;
        Ok(Self {
            flags,
            gso_type,
            hdr_len,
            gso_size,
            csum_start,
            csum_offset,
            num_buffers,
        })
    }

    /// Validates header flags, GSO type/fields, and checksum bounds against `frame_len`.
    ///
    /// Rules:
    /// - Rejects unknown flag bits outside `NEEDS_CSUM | DATA_VALID`.
    /// - Accepts base GSO types `NONE`, `TCPV4`, `UDP`, `TCPV6` (optionally OR'd with `GSO_ECN`).
    /// - Rejects `GSO_ECN` with `GSO_NONE`, `gso_size == 0` when GSO is active, and
    ///   `hdr_len > frame_len` when GSO is active.
    /// - When `NEEDS_CSUM` is set, enforces `csum_start + csum_offset + 2 <= frame_len`
    ///   using checked arithmetic.
    pub fn validate(&self, frame_len: usize) -> Result<(), Errno> {
        if (self.flags & !VIRTIO_NET_HDR_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }

        let base = self.gso_base_type();
        match base {
            VIRTIO_NET_HDR_GSO_NONE => {
                if self.has_ecn() {
                    return Err(Errno::Einval);
                }
            }
            VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_UDP | VIRTIO_NET_HDR_GSO_TCPV6 => {
                if self.gso_size == 0 {
                    return Err(Errno::Einval);
                }
                if (self.hdr_len as usize) > frame_len {
                    return Err(Errno::Einval);
                }
            }
            _ => return Err(Errno::Einval),
        }

        if self.needs_csum() {
            let csum_end = (self.csum_start as usize)
                .checked_add(self.csum_offset as usize)
                .and_then(|v| v.checked_add(2))
                .ok_or(Errno::Einval)?;
            if csum_end > frame_len {
                return Err(Errno::Einval);
            }
        }

        Ok(())
    }

    /// Decodes a packet buffer into `(header, frame_payload)` and validates offloads.
    pub fn parse_and_validate(packet: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let hdr = Self::decode_le(packet)?;
        let frame = packet.get(VIRTIO_NET_HDR_V1_LEN..).ok_or(Errno::Einval)?;
        hdr.validate(frame.len())?;
        Ok((hdr, frame))
    }

    /// Deterministically hashes this header's canonical 12-byte wire encoding.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.encode_le());
    }
}
