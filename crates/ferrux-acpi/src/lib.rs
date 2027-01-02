// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Pure `#![no_std]`, `#![forbid(unsafe_code)]` firmware table parser contracts.
//!
//! Provides bounds-checked, allocation-free parsers for:
//! - ACPI RSDP (v1.0 and v2.0+), SDT headers, RSDT, and XSDT with wrapping 8-bit checksum validation
//! - ACPI MADT (`APIC`) interrupt controller summary extraction, entry iteration, and typed decoding
//! - ACPI FADT (`FACP`) fixed hardware summary extraction
//! - Flattened Devicetree (FDT/DTB) header validation, memory-reservation iteration,
//!   and structure-block token/node iteration
//! - Deterministic `hash_state` hooks via [`DeterministicHasher`]

use ferrux_types::{DeterministicHasher, Errno};

pub mod wmi;

/// ACPI RSDP 8-byte signature (`"RSD PTR "`).
pub const RSDP_SIGNATURE: [u8; 8] = *b"RSD PTR ";
/// Size of an ACPI 1.0 RSDP structure in bytes.
pub const RSDP_V1_LEN: usize = 20;
/// Minimum size of an ACPI 2.0+ extended RSDP structure in bytes.
pub const RSDP_V2_MIN_LEN: usize = 36;

/// Size of an ACPI System Description Table (SDT) header in bytes.
pub const SDT_HEADER_LEN: usize = 36;
/// ACPI RSDT table signature (`"RSDT"`).
pub const RSDT_SIGNATURE: [u8; 4] = *b"RSDT";
/// ACPI XSDT table signature (`"XSDT"`).
pub const XSDT_SIGNATURE: [u8; 4] = *b"XSDT";
/// ACPI MADT table signature (`"APIC"`).
pub const MADT_SIGNATURE: [u8; 4] = *b"APIC";
/// ACPI FADT table signature (`"FACP"`).
pub const FADT_SIGNATURE: [u8; 4] = *b"FACP";

/// Minimum size of an ACPI MADT table in bytes (SDT header + local APIC addr + flags).
pub const MADT_MIN_LEN: usize = 44;
/// MADT flag indicating dual-8259 legacy PIC compatibility (`PCAT_COMPAT`).
pub const MADT_FLAG_PCAT_COMPAT: u32 = 1 << 0;
/// MADT ICS entry type: Processor Local APIC.
pub const MADT_TYPE_LOCAL_APIC: u8 = 0;
/// MADT ICS entry type: I/O APIC.
pub const MADT_TYPE_IO_APIC: u8 = 1;
/// MADT ICS entry type: Interrupt Source Override.
pub const MADT_TYPE_ISO: u8 = 2;
/// MADT ICS entry type: Local APIC NMI.
pub const MADT_TYPE_LOCAL_APIC_NMI: u8 = 4;
/// MADT ICS entry type: Processor Local x2APIC.
pub const MADT_TYPE_X2APIC: u8 = 9;
/// MADT ICS entry type: GIC CPU Interface (GICC).
pub const MADT_TYPE_GICC: u8 = 11;
/// Local APIC / x2APIC flag bit: Enabled.
pub const MADT_LAPIC_FLAG_ENABLED: u32 = 1 << 0;
/// Local APIC / x2APIC flag bit: Online Capable (ACPI 6.3+).
pub const MADT_LAPIC_FLAG_ONLINE_CAPABLE: u32 = 1 << 1;

/// Minimum size of an ACPI 1.0 FADT table in bytes (through `flags` at offset 112..116).
pub const FADT_MIN_LEN: usize = 116;

/// Big-endian Flattened Devicetree (FDT/DTB) header magic number.
pub const FDT_MAGIC: u32 = 0xd00d_feed;
/// Size of an FDT header in bytes.
pub const FDT_HEADER_LEN: usize = 40;
/// Size of one FDT memory reservation entry (`address: u64, size: u64`).
pub const FDT_MEM_RESERVE_ENTRY_LEN: usize = 16;
/// FDT structure token: begin node.
pub const FDT_BEGIN_NODE: u32 = 0x0000_0001;
/// FDT structure token: end node.
pub const FDT_END_NODE: u32 = 0x0000_0002;
/// FDT structure token: property.
pub const FDT_PROP: u32 = 0x0000_0003;
/// FDT structure token: nop.
pub const FDT_NOP: u32 = 0x0000_0004;
/// FDT structure token: end of structure block.
pub const FDT_END: u32 = 0x0000_0009;
/// Maximum node nesting depth accepted by [`Fdt::summarize`].
pub const FDT_MAX_DEPTH: usize = 64;

/// Errors returned while validating or parsing ACPI tables.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum AcpiError {
    BufferTooShort,
    BadSignature,
    BadChecksum,
    BadLength,
    InvalidEntry,
    ArithmeticOverflow,
}

impl AcpiError {
    /// Maps an ACPI parse error to its canonical Linux [`Errno`].
    #[must_use]
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::ArithmeticOverflow => Errno::Eoverflow,
            Self::BufferTooShort
            | Self::BadSignature
            | Self::BadChecksum
            | Self::BadLength
            | Self::InvalidEntry => Errno::Einval,
        }
    }
}

/// Errors returned while validating or iterating a Flattened Devicetree (FDT/DTB).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum FdtError {
    BufferTooShort,
    BadMagic,
    BadSize,
    BadAlignment,
    BadOffset,
    BadVersion,
    InvalidToken,
    UnterminatedString,
    StringOutOfBounds,
    UnbalancedNode,
    DepthExceeded,
    MissingEndToken,
    ArithmeticOverflow,
}

impl FdtError {
    /// Maps an FDT parse error to its canonical Linux [`Errno`].
    #[must_use]
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::ArithmeticOverflow => Errno::Eoverflow,
            Self::BufferTooShort
            | Self::BadMagic
            | Self::BadSize
            | Self::BadAlignment
            | Self::BadOffset
            | Self::BadVersion
            | Self::InvalidToken
            | Self::UnterminatedString
            | Self::StringOutOfBounds
            | Self::UnbalancedNode
            | Self::DepthExceeded
            | Self::MissingEndToken => Errno::Einval,
        }
    }
}

/// Computes the ACPI wrapping 8-bit sum and returns `true` when it equals `0`.
#[must_use]
pub fn acpi_checksum_valid(bytes: &[u8]) -> bool {
    let mut sum: u8 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

fn read_u8(bytes: &[u8], off: usize) -> Option<u8> {
    bytes.get(off).copied()
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = bytes.get(off..end)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = bytes.get(off..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice = bytes.get(off..end)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn read_u32_be(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = bytes.get(off..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn read_u64_be(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice = bytes.get(off..end)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

fn read_array<const N: usize>(bytes: &[u8], off: usize) -> Option<[u8; N]> {
    let end = off.checked_add(N)?;
    let slice = bytes.get(off..end)?;
    slice.try_into().ok()
}

fn hash_u8(hasher: &mut DeterministicHasher, val: u8) {
    hasher.write_bytes(&[val]);
}

fn hash_u16(hasher: &mut DeterministicHasher, val: u16) {
    hasher.write_bytes(&val.to_le_bytes());
}

fn hash_opt_u8(hasher: &mut DeterministicHasher, val: Option<u8>) {
    match val {
        Some(v) => {
            hash_u8(hasher, 1);
            hash_u8(hasher, v);
        }
        None => hash_u8(hasher, 0),
    }
}

fn hash_opt_u64(hasher: &mut DeterministicHasher, val: Option<u64>) {
    match val {
        Some(v) => {
            hash_u8(hasher, 1);
            hasher.write_u64(v);
        }
        None => hash_u8(hasher, 0),
    }
}

/// Validated ACPI Root System Description Pointer (RSDP v1.0 or v2.0+).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Rsdp {
    pub oem_id: [u8; 6],
    pub revision: u8,
    pub rsdt_address: u32,
    pub length: u32,
    pub xsdt_address: Option<u64>,
}

impl Rsdp {
    /// Parses and validates an ACPI RSDP structure from `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, AcpiError> {
        let base = bytes.get(..RSDP_V1_LEN).ok_or(AcpiError::BufferTooShort)?;
        let sig: [u8; 8] = read_array(base, 0).ok_or(AcpiError::BufferTooShort)?;
        if sig != RSDP_SIGNATURE {
            return Err(AcpiError::BadSignature);
        }
        if !acpi_checksum_valid(base) {
            return Err(AcpiError::BadChecksum);
        }

        let oem_id: [u8; 6] = read_array(base, 9).ok_or(AcpiError::BufferTooShort)?;
        let revision = read_u8(base, 15).ok_or(AcpiError::BufferTooShort)?;
        let rsdt_address = read_u32_le(base, 16).ok_or(AcpiError::BufferTooShort)?;

        if revision == 0 {
            return Ok(Self {
                oem_id,
                revision,
                rsdt_address,
                length: RSDP_V1_LEN as u32,
                xsdt_address: None,
            });
        }

        let v2_head = bytes
            .get(..RSDP_V2_MIN_LEN)
            .ok_or(AcpiError::BufferTooShort)?;
        let length_u32 = read_u32_le(v2_head, 20).ok_or(AcpiError::BufferTooShort)?;
        let length = usize::try_from(length_u32).map_err(|_| AcpiError::BadLength)?;
        if length < RSDP_V2_MIN_LEN || length > bytes.len() {
            return Err(AcpiError::BadLength);
        }
        let full = bytes.get(..length).ok_or(AcpiError::BufferTooShort)?;
        if !acpi_checksum_valid(full) {
            return Err(AcpiError::BadChecksum);
        }
        let xsdt_address = read_u64_le(v2_head, 24).ok_or(AcpiError::BufferTooShort)?;

        Ok(Self {
            oem_id,
            revision,
            rsdt_address,
            length: length_u32,
            xsdt_address: Some(xsdt_address),
        })
    }

    /// Feeds the canonical RSDP fields into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.oem_id);
        hash_u8(hasher, self.revision);
        hasher.write_u32(self.rsdt_address);
        hasher.write_u32(self.length);
        hash_opt_u64(hasher, self.xsdt_address);
    }
}

/// Validated 36-byte ACPI System Description Table (SDT) header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SdtHeader {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub oem_table_id: [u8; 8],
    pub oem_revision: u32,
    pub creator_id: u32,
    pub creator_revision: u32,
}

impl SdtHeader {
    /// Parses an SDT header and validates that `length` fits within `bytes` and that the
    /// full table checksum over `bytes[..length]` is zero.
    pub fn parse(bytes: &[u8]) -> Result<Self, AcpiError> {
        let hdr = bytes
            .get(..SDT_HEADER_LEN)
            .ok_or(AcpiError::BufferTooShort)?;
        let signature: [u8; 4] = read_array(hdr, 0).ok_or(AcpiError::BufferTooShort)?;
        let length = read_u32_le(hdr, 4).ok_or(AcpiError::BufferTooShort)?;
        let length_usize = usize::try_from(length).map_err(|_| AcpiError::BadLength)?;
        if length_usize < SDT_HEADER_LEN || length_usize > bytes.len() {
            return Err(AcpiError::BadLength);
        }
        let table = bytes.get(..length_usize).ok_or(AcpiError::BufferTooShort)?;
        if !acpi_checksum_valid(table) {
            return Err(AcpiError::BadChecksum);
        }

        Ok(Self {
            signature,
            length,
            revision: read_u8(hdr, 8).ok_or(AcpiError::BufferTooShort)?,
            checksum: read_u8(hdr, 9).ok_or(AcpiError::BufferTooShort)?,
            oem_id: read_array(hdr, 10).ok_or(AcpiError::BufferTooShort)?,
            oem_table_id: read_array(hdr, 16).ok_or(AcpiError::BufferTooShort)?,
            oem_revision: read_u32_le(hdr, 24).ok_or(AcpiError::BufferTooShort)?,
            creator_id: read_u32_le(hdr, 28).ok_or(AcpiError::BufferTooShort)?,
            creator_revision: read_u32_le(hdr, 32).ok_or(AcpiError::BufferTooShort)?,
        })
    }

    /// Feeds the canonical SDT header fields into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.signature);
        hasher.write_u32(self.length);
        hash_u8(hasher, self.revision);
        hash_u8(hasher, self.checksum);
        hasher.write_bytes(&self.oem_id);
        hasher.write_bytes(&self.oem_table_id);
        hasher.write_u32(self.oem_revision);
        hasher.write_u32(self.creator_id);
        hasher.write_u32(self.creator_revision);
    }
}

/// Validated ACPI SDT header paired with its bounded payload slice.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SdtTable<'a> {
    pub header: SdtHeader,
    pub payload: &'a [u8],
}

impl<'a> SdtTable<'a> {
    /// Parses and checksum-validates an SDT table, returning its header and payload slice.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, AcpiError> {
        let header = SdtHeader::parse(bytes)?;
        let len = usize::try_from(header.length).map_err(|_| AcpiError::BadLength)?;
        let payload = bytes.get(SDT_HEADER_LEN..len).ok_or(AcpiError::BadLength)?;
        Ok(Self { header, payload })
    }
}

/// Validated ACPI Root System Description Table (RSDT) containing 32-bit SDT pointers.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Rsdt<'a> {
    pub header: SdtHeader,
    entries_bytes: &'a [u8],
}

impl<'a> Rsdt<'a> {
    /// Parses and validates an ACPI RSDT table, enforcing signature, checksum, and 4-byte entry alignment.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, AcpiError> {
        let table = SdtTable::parse(bytes)?;
        if table.header.signature != RSDT_SIGNATURE {
            return Err(AcpiError::BadSignature);
        }
        if table.payload.len().checked_rem(4) != Some(0) {
            return Err(AcpiError::BadLength);
        }
        Ok(Self {
            header: table.header,
            entries_bytes: table.payload,
        })
    }

    /// Number of 32-bit SDT physical address entries in this RSDT.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entries_bytes.len() / 4
    }

    /// Returns the 32-bit SDT physical address at `index`, if in bounds.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<u32> {
        let off = index.checked_mul(4)?;
        read_u32_le(self.entries_bytes, off)
    }

    /// Returns an iterator over all 32-bit SDT physical addresses in table order.
    #[must_use]
    pub const fn entries(&self) -> RsdtEntryIter<'a> {
        RsdtEntryIter {
            bytes: self.entries_bytes,
            offset: 0,
        }
    }

    /// Feeds the RSDT header and entries into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.header.hash_state(hasher);
        hasher.write_u64(self.entry_count() as u64);
        for addr in self.entries() {
            hasher.write_u32(addr);
        }
    }
}

/// Bounds-checked iterator over 32-bit RSDT physical address entries.
#[derive(Debug, Clone)]
pub struct RsdtEntryIter<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Iterator for RsdtEntryIter<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        let addr = read_u32_le(self.bytes, self.offset)?;
        self.offset = self.offset.checked_add(4)?;
        Some(addr)
    }
}

/// Validated ACPI Extended System Description Table (XSDT) containing 64-bit SDT pointers.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Xsdt<'a> {
    pub header: SdtHeader,
    entries_bytes: &'a [u8],
}

impl<'a> Xsdt<'a> {
    /// Parses and validates an ACPI XSDT table, enforcing signature, checksum, and 8-byte entry alignment.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, AcpiError> {
        let table = SdtTable::parse(bytes)?;
        if table.header.signature != XSDT_SIGNATURE {
            return Err(AcpiError::BadSignature);
        }
        if table.payload.len().checked_rem(8) != Some(0) {
            return Err(AcpiError::BadLength);
        }
        Ok(Self {
            header: table.header,
            entries_bytes: table.payload,
        })
    }

    /// Number of 64-bit SDT physical address entries in this XSDT.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entries_bytes.len() / 8
    }

    /// Returns the 64-bit SDT physical address at `index`, if in bounds.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<u64> {
        let off = index.checked_mul(8)?;
        read_u64_le(self.entries_bytes, off)
    }

    /// Returns an iterator over all 64-bit SDT physical addresses in table order.
    #[must_use]
    pub const fn entries(&self) -> XsdtEntryIter<'a> {
        XsdtEntryIter {
            bytes: self.entries_bytes,
            offset: 0,
        }
    }

    /// Feeds the XSDT header and entries into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.header.hash_state(hasher);
        hasher.write_u64(self.entry_count() as u64);
        for addr in self.entries() {
            hasher.write_u64(addr);
        }
    }
}

/// Bounds-checked iterator over 64-bit XSDT physical address entries.
#[derive(Debug, Clone)]
pub struct XsdtEntryIter<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Iterator for XsdtEntryIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        let addr = read_u64_le(self.bytes, self.offset)?;
        self.offset = self.offset.checked_add(8)?;
        Some(addr)
    }
}

/// Raw Interrupt Controller Structure entry yielded by [`MadtEntryIter`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MadtRawEntry<'a> {
    pub entry_type: u8,
    pub data: &'a [u8],
}

/// Typed, bounds-checked ACPI MADT Interrupt Controller Structure entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum MadtEntry<'a> {
    LocalApic {
        acpi_processor_id: u8,
        apic_id: u8,
        flags: u32,
    },
    IoApic {
        io_apic_id: u8,
        address: u32,
        global_system_interrupt_base: u32,
    },
    InterruptSourceOverride {
        bus: u8,
        source: u8,
        global_system_interrupt: u32,
        flags: u16,
    },
    LocalApicNmi {
        acpi_processor_id: u8,
        flags: u16,
        lint: u8,
    },
    X2Apic {
        x2apic_id: u32,
        flags: u32,
        acpi_processor_uid: u32,
    },
    Gicc {
        cpu_interface_number: u32,
        acpi_processor_uid: u32,
        flags: u32,
    },
    Unknown {
        entry_type: u8,
        data: &'a [u8],
    },
}

impl<'a> MadtEntry<'a> {
    /// Decodes a [`MadtRawEntry`] into a typed structure, rejecting truncated entries.
    pub fn parse(raw: MadtRawEntry<'a>) -> Result<Self, AcpiError> {
        match raw.entry_type {
            MADT_TYPE_LOCAL_APIC => {
                if raw.data.len() < 8 {
                    return Err(AcpiError::InvalidEntry);
                }
                Ok(Self::LocalApic {
                    acpi_processor_id: read_u8(raw.data, 2).ok_or(AcpiError::InvalidEntry)?,
                    apic_id: read_u8(raw.data, 3).ok_or(AcpiError::InvalidEntry)?,
                    flags: read_u32_le(raw.data, 4).ok_or(AcpiError::InvalidEntry)?,
                })
            }
            MADT_TYPE_IO_APIC => {
                if raw.data.len() < 12 {
                    return Err(AcpiError::InvalidEntry);
                }
                Ok(Self::IoApic {
                    io_apic_id: read_u8(raw.data, 2).ok_or(AcpiError::InvalidEntry)?,
                    address: read_u32_le(raw.data, 4).ok_or(AcpiError::InvalidEntry)?,
                    global_system_interrupt_base: read_u32_le(raw.data, 8)
                        .ok_or(AcpiError::InvalidEntry)?,
                })
            }
            MADT_TYPE_ISO => {
                if raw.data.len() < 10 {
                    return Err(AcpiError::InvalidEntry);
                }
                Ok(Self::InterruptSourceOverride {
                    bus: read_u8(raw.data, 2).ok_or(AcpiError::InvalidEntry)?,
                    source: read_u8(raw.data, 3).ok_or(AcpiError::InvalidEntry)?,
                    global_system_interrupt: read_u32_le(raw.data, 4)
                        .ok_or(AcpiError::InvalidEntry)?,
                    flags: read_u16_le(raw.data, 8).ok_or(AcpiError::InvalidEntry)?,
                })
            }
            MADT_TYPE_LOCAL_APIC_NMI => {
                if raw.data.len() < 6 {
                    return Err(AcpiError::InvalidEntry);
                }
                Ok(Self::LocalApicNmi {
                    acpi_processor_id: read_u8(raw.data, 2).ok_or(AcpiError::InvalidEntry)?,
                    flags: read_u16_le(raw.data, 3).ok_or(AcpiError::InvalidEntry)?,
                    lint: read_u8(raw.data, 5).ok_or(AcpiError::InvalidEntry)?,
                })
            }
            MADT_TYPE_X2APIC => {
                if raw.data.len() < 16 {
                    return Err(AcpiError::InvalidEntry);
                }
                Ok(Self::X2Apic {
                    x2apic_id: read_u32_le(raw.data, 4).ok_or(AcpiError::InvalidEntry)?,
                    flags: read_u32_le(raw.data, 8).ok_or(AcpiError::InvalidEntry)?,
                    acpi_processor_uid: read_u32_le(raw.data, 12).ok_or(AcpiError::InvalidEntry)?,
                })
            }
            MADT_TYPE_GICC => {
                if raw.data.len() < 16 {
                    return Err(AcpiError::InvalidEntry);
                }
                Ok(Self::Gicc {
                    cpu_interface_number: read_u32_le(raw.data, 4)
                        .ok_or(AcpiError::InvalidEntry)?,
                    acpi_processor_uid: read_u32_le(raw.data, 8).ok_or(AcpiError::InvalidEntry)?,
                    flags: read_u32_le(raw.data, 12).ok_or(AcpiError::InvalidEntry)?,
                })
            }
            entry_type => Ok(Self::Unknown {
                entry_type,
                data: raw.data,
            }),
        }
    }
}

/// Bounds-checked iterator over MADT Interrupt Controller Structure entries.
#[derive(Debug, Clone)]
pub struct MadtEntryIter<'a> {
    remaining: &'a [u8],
    done: bool,
}

impl<'a> MadtEntryIter<'a> {
    /// Creates a new iterator over the slice starting immediately after the 8-byte MADT header.
    #[must_use]
    pub const fn new(entries: &'a [u8]) -> Self {
        Self {
            remaining: entries,
            done: false,
        }
    }
}

impl<'a> Iterator for MadtEntryIter<'a> {
    type Item = Result<MadtRawEntry<'a>, AcpiError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.remaining.is_empty() {
            return None;
        }
        let Some(entry_type) = read_u8(self.remaining, 0) else {
            self.done = true;
            return Some(Err(AcpiError::InvalidEntry));
        };
        let Some(entry_len_u8) = read_u8(self.remaining, 1) else {
            self.done = true;
            return Some(Err(AcpiError::InvalidEntry));
        };
        let entry_len = usize::from(entry_len_u8);
        if entry_len < 2 || entry_len > self.remaining.len() {
            self.done = true;
            return Some(Err(AcpiError::InvalidEntry));
        }
        let Some(data) = self.remaining.get(..entry_len) else {
            self.done = true;
            return Some(Err(AcpiError::InvalidEntry));
        };
        let Some(rest) = self.remaining.get(entry_len..) else {
            self.done = true;
            return Some(Err(AcpiError::InvalidEntry));
        };
        self.remaining = rest;
        Some(Ok(MadtRawEntry { entry_type, data }))
    }
}

/// Parsed summary of an ACPI Multiple APIC Description Table (MADT / `APIC`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MadtSummary {
    pub header: SdtHeader,
    pub local_apic_address: u32,
    pub flags: u32,
    pub local_apic_count: u32,
    pub enabled_local_apic_count: u32,
    pub io_apic_count: u32,
    pub iso_count: u32,
    pub nmi_count: u32,
    pub x2apic_count: u32,
    pub enabled_x2apic_count: u32,
    pub gicc_count: u32,
    pub unknown_entry_count: u32,
    pub total_entry_count: u32,
}

impl MadtSummary {
    /// Returns `true` if the `PCAT_COMPAT` dual-8259 flag is set.
    #[must_use]
    pub const fn has_pcat_compat(&self) -> bool {
        (self.flags & MADT_FLAG_PCAT_COMPAT) != 0
    }

    /// Parses and validates an ACPI MADT (`APIC`) table and summarizes its ICS entries.
    pub fn parse(bytes: &[u8]) -> Result<Self, AcpiError> {
        let table = SdtTable::parse(bytes)?;
        if table.header.signature != MADT_SIGNATURE {
            return Err(AcpiError::BadSignature);
        }
        let total_len = usize::try_from(table.header.length).map_err(|_| AcpiError::BadLength)?;
        if total_len < MADT_MIN_LEN {
            return Err(AcpiError::BufferTooShort);
        }
        let local_apic_address = read_u32_le(table.payload, 0).ok_or(AcpiError::BufferTooShort)?;
        let flags = read_u32_le(table.payload, 4).ok_or(AcpiError::BufferTooShort)?;
        let entries = table.payload.get(8..).ok_or(AcpiError::BufferTooShort)?;

        let mut summary = Self {
            header: table.header,
            local_apic_address,
            flags,
            local_apic_count: 0,
            enabled_local_apic_count: 0,
            io_apic_count: 0,
            iso_count: 0,
            nmi_count: 0,
            x2apic_count: 0,
            enabled_x2apic_count: 0,
            gicc_count: 0,
            unknown_entry_count: 0,
            total_entry_count: 0,
        };

        for item in MadtEntryIter::new(entries) {
            let entry = item?;
            summary.total_entry_count = summary
                .total_entry_count
                .checked_add(1)
                .ok_or(AcpiError::ArithmeticOverflow)?;
            match entry.entry_type {
                MADT_TYPE_LOCAL_APIC => {
                    if entry.data.len() < 8 {
                        return Err(AcpiError::InvalidEntry);
                    }
                    let lapic_flags = read_u32_le(entry.data, 4).ok_or(AcpiError::InvalidEntry)?;
                    summary.local_apic_count = summary
                        .local_apic_count
                        .checked_add(1)
                        .ok_or(AcpiError::ArithmeticOverflow)?;
                    if (lapic_flags & (MADT_LAPIC_FLAG_ENABLED | MADT_LAPIC_FLAG_ONLINE_CAPABLE))
                        != 0
                    {
                        summary.enabled_local_apic_count = summary
                            .enabled_local_apic_count
                            .checked_add(1)
                            .ok_or(AcpiError::ArithmeticOverflow)?;
                    }
                }
                MADT_TYPE_IO_APIC => {
                    if entry.data.len() < 12 {
                        return Err(AcpiError::InvalidEntry);
                    }
                    summary.io_apic_count = summary
                        .io_apic_count
                        .checked_add(1)
                        .ok_or(AcpiError::ArithmeticOverflow)?;
                }
                MADT_TYPE_ISO => {
                    if entry.data.len() < 10 {
                        return Err(AcpiError::InvalidEntry);
                    }
                    summary.iso_count = summary
                        .iso_count
                        .checked_add(1)
                        .ok_or(AcpiError::ArithmeticOverflow)?;
                }
                MADT_TYPE_LOCAL_APIC_NMI => {
                    if entry.data.len() < 6 {
                        return Err(AcpiError::InvalidEntry);
                    }
                    summary.nmi_count = summary
                        .nmi_count
                        .checked_add(1)
                        .ok_or(AcpiError::ArithmeticOverflow)?;
                }
                MADT_TYPE_X2APIC => {
                    if entry.data.len() < 16 {
                        return Err(AcpiError::InvalidEntry);
                    }
                    let x2_flags = read_u32_le(entry.data, 8).ok_or(AcpiError::InvalidEntry)?;
                    summary.x2apic_count = summary
                        .x2apic_count
                        .checked_add(1)
                        .ok_or(AcpiError::ArithmeticOverflow)?;
                    if (x2_flags & (MADT_LAPIC_FLAG_ENABLED | MADT_LAPIC_FLAG_ONLINE_CAPABLE)) != 0
                    {
                        summary.enabled_x2apic_count = summary
                            .enabled_x2apic_count
                            .checked_add(1)
                            .ok_or(AcpiError::ArithmeticOverflow)?;
                    }
                }
                MADT_TYPE_GICC => {
                    if entry.data.len() < 16 {
                        return Err(AcpiError::InvalidEntry);
                    }
                    summary.gicc_count = summary
                        .gicc_count
                        .checked_add(1)
                        .ok_or(AcpiError::ArithmeticOverflow)?;
                }
                _ => {
                    summary.unknown_entry_count = summary
                        .unknown_entry_count
                        .checked_add(1)
                        .ok_or(AcpiError::ArithmeticOverflow)?;
                }
            }
        }

        Ok(summary)
    }

    /// Feeds the canonical MADT summary state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.header.hash_state(hasher);
        hasher.write_u32(self.local_apic_address);
        hasher.write_u32(self.flags);
        hasher.write_u32(self.local_apic_count);
        hasher.write_u32(self.enabled_local_apic_count);
        hasher.write_u32(self.io_apic_count);
        hasher.write_u32(self.iso_count);
        hasher.write_u32(self.nmi_count);
        hasher.write_u32(self.x2apic_count);
        hasher.write_u32(self.enabled_x2apic_count);
        hasher.write_u32(self.gicc_count);
        hasher.write_u32(self.unknown_entry_count);
        hasher.write_u32(self.total_entry_count);
    }
}

/// Parsed summary of an ACPI Fixed ACPI Description Table (FADT / `FACP`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FadtSummary {
    pub header: SdtHeader,
    pub firmware_ctrl: u32,
    pub dsdt: u32,
    pub preferred_pm_profile: u8,
    pub sci_interrupt: u16,
    pub smi_command_port: u32,
    pub acpi_enable: u8,
    pub acpi_disable: u8,
    pub pm1a_event_block: u32,
    pub pm1a_control_block: u32,
    pub pm_timer_block: u32,
    pub pm_timer_length: u8,
    pub century: u8,
    pub iapc_boot_arch: u16,
    pub flags: u32,
    pub reset_value: Option<u8>,
    pub x_firmware_ctrl: Option<u64>,
    pub x_dsdt: Option<u64>,
}

impl FadtSummary {
    /// Parses and validates an ACPI FADT (`FACP`) table and extracts core PM/boot fields.
    pub fn parse(bytes: &[u8]) -> Result<Self, AcpiError> {
        let header = SdtHeader::parse(bytes)?;
        if header.signature != FADT_SIGNATURE {
            return Err(AcpiError::BadSignature);
        }
        let len = usize::try_from(header.length).map_err(|_| AcpiError::BadLength)?;
        if len < FADT_MIN_LEN {
            return Err(AcpiError::BufferTooShort);
        }
        let table = bytes.get(..len).ok_or(AcpiError::BufferTooShort)?;

        let reset_value = if len >= 129 {
            read_u8(table, 128)
        } else {
            None
        };
        let x_firmware_ctrl = if len >= 140 {
            read_u64_le(table, 132)
        } else {
            None
        };
        let x_dsdt = if len >= 148 {
            read_u64_le(table, 140)
        } else {
            None
        };

        Ok(Self {
            header,
            firmware_ctrl: read_u32_le(table, 36).ok_or(AcpiError::BufferTooShort)?,
            dsdt: read_u32_le(table, 40).ok_or(AcpiError::BufferTooShort)?,
            preferred_pm_profile: read_u8(table, 45).ok_or(AcpiError::BufferTooShort)?,
            sci_interrupt: read_u16_le(table, 46).ok_or(AcpiError::BufferTooShort)?,
            smi_command_port: read_u32_le(table, 48).ok_or(AcpiError::BufferTooShort)?,
            acpi_enable: read_u8(table, 52).ok_or(AcpiError::BufferTooShort)?,
            acpi_disable: read_u8(table, 53).ok_or(AcpiError::BufferTooShort)?,
            pm1a_event_block: read_u32_le(table, 56).ok_or(AcpiError::BufferTooShort)?,
            pm1a_control_block: read_u32_le(table, 64).ok_or(AcpiError::BufferTooShort)?,
            pm_timer_block: read_u32_le(table, 76).ok_or(AcpiError::BufferTooShort)?,
            pm_timer_length: read_u8(table, 91).ok_or(AcpiError::BufferTooShort)?,
            century: read_u8(table, 108).ok_or(AcpiError::BufferTooShort)?,
            iapc_boot_arch: read_u16_le(table, 109).ok_or(AcpiError::BufferTooShort)?,
            flags: read_u32_le(table, 112).ok_or(AcpiError::BufferTooShort)?,
            reset_value,
            x_firmware_ctrl,
            x_dsdt,
        })
    }

    /// Feeds the canonical FADT summary state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.header.hash_state(hasher);
        hasher.write_u32(self.firmware_ctrl);
        hasher.write_u32(self.dsdt);
        hash_u8(hasher, self.preferred_pm_profile);
        hash_u16(hasher, self.sci_interrupt);
        hasher.write_u32(self.smi_command_port);
        hash_u8(hasher, self.acpi_enable);
        hash_u8(hasher, self.acpi_disable);
        hasher.write_u32(self.pm1a_event_block);
        hasher.write_u32(self.pm1a_control_block);
        hasher.write_u32(self.pm_timer_block);
        hash_u8(hasher, self.pm_timer_length);
        hash_u8(hasher, self.century);
        hash_u16(hasher, self.iapc_boot_arch);
        hasher.write_u32(self.flags);
        hash_opt_u8(hasher, self.reset_value);
        hash_opt_u64(hasher, self.x_firmware_ctrl);
        hash_opt_u64(hasher, self.x_dsdt);
    }
}

/// Validated big-endian Flattened Devicetree (FDT/DTB) header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FdtHeader {
    pub magic: u32,
    pub totalsize: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
    pub size_dt_strings: u32,
    pub size_dt_struct: u32,
}

impl FdtHeader {
    /// Parses and bounds-validates an FDT header against the provided slice length.
    pub fn parse(bytes: &[u8]) -> Result<Self, FdtError> {
        let hdr = bytes
            .get(..FDT_HEADER_LEN)
            .ok_or(FdtError::BufferTooShort)?;
        let magic = read_u32_be(hdr, 0).ok_or(FdtError::BufferTooShort)?;
        if magic != FDT_MAGIC {
            return Err(FdtError::BadMagic);
        }

        let totalsize = read_u32_be(hdr, 4).ok_or(FdtError::BufferTooShort)?;
        let off_dt_struct = read_u32_be(hdr, 8).ok_or(FdtError::BufferTooShort)?;
        let off_dt_strings = read_u32_be(hdr, 12).ok_or(FdtError::BufferTooShort)?;
        let off_mem_rsvmap = read_u32_be(hdr, 16).ok_or(FdtError::BufferTooShort)?;
        let version = read_u32_be(hdr, 20).ok_or(FdtError::BufferTooShort)?;
        let last_comp_version = read_u32_be(hdr, 24).ok_or(FdtError::BufferTooShort)?;
        let boot_cpuid_phys = read_u32_be(hdr, 28).ok_or(FdtError::BufferTooShort)?;
        let size_dt_strings = read_u32_be(hdr, 32).ok_or(FdtError::BufferTooShort)?;
        let size_dt_struct = read_u32_be(hdr, 36).ok_or(FdtError::BufferTooShort)?;

        let total_usize = usize::try_from(totalsize).map_err(|_| FdtError::BadSize)?;
        if total_usize < FDT_HEADER_LEN || total_usize > bytes.len() {
            return Err(FdtError::BadSize);
        }
        if last_comp_version > version {
            return Err(FdtError::BadVersion);
        }

        let rsv_off = usize::try_from(off_mem_rsvmap).map_err(|_| FdtError::BadOffset)?;
        if rsv_off < FDT_HEADER_LEN || rsv_off > total_usize {
            return Err(FdtError::BadOffset);
        }
        if rsv_off.checked_rem(8) != Some(0) {
            return Err(FdtError::BadAlignment);
        }

        let struct_off = usize::try_from(off_dt_struct).map_err(|_| FdtError::BadOffset)?;
        let struct_size = usize::try_from(size_dt_struct).map_err(|_| FdtError::BadSize)?;
        if struct_off < FDT_HEADER_LEN {
            return Err(FdtError::BadOffset);
        }
        if struct_off.checked_rem(4) != Some(0) || struct_size.checked_rem(4) != Some(0) {
            return Err(FdtError::BadAlignment);
        }
        let struct_end = struct_off
            .checked_add(struct_size)
            .ok_or(FdtError::ArithmeticOverflow)?;
        if struct_end > total_usize {
            return Err(FdtError::BadOffset);
        }

        let strings_off = usize::try_from(off_dt_strings).map_err(|_| FdtError::BadOffset)?;
        let strings_size = usize::try_from(size_dt_strings).map_err(|_| FdtError::BadSize)?;
        if strings_off < FDT_HEADER_LEN {
            return Err(FdtError::BadOffset);
        }
        let strings_end = strings_off
            .checked_add(strings_size)
            .ok_or(FdtError::ArithmeticOverflow)?;
        if strings_end > total_usize {
            return Err(FdtError::BadOffset);
        }

        Ok(Self {
            magic,
            totalsize,
            off_dt_struct,
            off_dt_strings,
            off_mem_rsvmap,
            version,
            last_comp_version,
            boot_cpuid_phys,
            size_dt_strings,
            size_dt_struct,
        })
    }

    /// Feeds the canonical FDT header fields into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.magic);
        hasher.write_u32(self.totalsize);
        hasher.write_u32(self.off_dt_struct);
        hasher.write_u32(self.off_dt_strings);
        hasher.write_u32(self.off_mem_rsvmap);
        hasher.write_u32(self.version);
        hasher.write_u32(self.last_comp_version);
        hasher.write_u32(self.boot_cpuid_phys);
        hasher.write_u32(self.size_dt_strings);
        hasher.write_u32(self.size_dt_struct);
    }
}

/// Memory reservation entry (`struct fdt_reserve_entry`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MemReserveEntry {
    pub address: u64,
    pub size: u64,
}

impl MemReserveEntry {
    /// Feeds the memory reservation entry into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.address);
        hasher.write_u64(self.size);
    }
}

/// Bounds-checked iterator over FDT memory reservation entries.
#[derive(Debug, Clone)]
pub struct MemReserveIter<'a> {
    data: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> Iterator for MemReserveIter<'a> {
    type Item = Result<MemReserveEntry, FdtError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let Some(end) = self.offset.checked_add(FDT_MEM_RESERVE_ENTRY_LEN) else {
            self.done = true;
            return Some(Err(FdtError::ArithmeticOverflow));
        };
        let Some(entry_bytes) = self.data.get(self.offset..end) else {
            self.done = true;
            return Some(Err(FdtError::BufferTooShort));
        };
        let (Some(address), Some(size)) =
            (read_u64_be(entry_bytes, 0), read_u64_be(entry_bytes, 8))
        else {
            self.done = true;
            return Some(Err(FdtError::BufferTooShort));
        };
        self.offset = end;
        if address == 0 && size == 0 {
            self.done = true;
            return None;
        }
        Some(Ok(MemReserveEntry { address, size }))
    }
}

/// Structure-block token yielded by [`FdtTokenIter`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum FdtToken<'a> {
    BeginNode { name: &'a [u8] },
    EndNode,
    Property { name: &'a [u8], value: &'a [u8] },
    Nop,
    End,
}

/// Bounds-checked iterator over FDT structure-block tokens.
#[derive(Debug, Clone)]
pub struct FdtTokenIter<'a> {
    struct_block: &'a [u8],
    strings_block: &'a [u8],
    offset: usize,
    done: bool,
}

fn align_up_4(value: usize) -> Result<usize, FdtError> {
    let added = value.checked_add(3).ok_or(FdtError::ArithmeticOverflow)?;
    Ok(added & !3)
}

fn read_cstr_slice(buf: &[u8], start: usize) -> Result<(&[u8], usize), FdtError> {
    let tail = buf.get(start..).ok_or(FdtError::BufferTooShort)?;
    let nul_rel = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(FdtError::UnterminatedString)?;
    let end = start
        .checked_add(nul_rel)
        .ok_or(FdtError::ArithmeticOverflow)?;
    let name = buf.get(start..end).ok_or(FdtError::BufferTooShort)?;
    let after_nul = end.checked_add(1).ok_or(FdtError::ArithmeticOverflow)?;
    Ok((name, after_nul))
}

impl<'a> Iterator for FdtTokenIter<'a> {
    type Item = Result<FdtToken<'a>, FdtError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let Some(token) = read_u32_be(self.struct_block, self.offset) else {
            self.done = true;
            return Some(Err(FdtError::MissingEndToken));
        };
        let Some(after_token) = self.offset.checked_add(4) else {
            self.done = true;
            return Some(Err(FdtError::ArithmeticOverflow));
        };

        match token {
            FDT_BEGIN_NODE => match read_cstr_slice(self.struct_block, after_token)
                .and_then(|(name, after_nul)| Ok((name, align_up_4(after_nul)?)))
            {
                Ok((name, next_off)) => {
                    self.offset = next_off;
                    Some(Ok(FdtToken::BeginNode { name }))
                }
                Err(err) => {
                    self.done = true;
                    Some(Err(err))
                }
            },
            FDT_END_NODE => {
                self.offset = after_token;
                Some(Ok(FdtToken::EndNode))
            }
            FDT_PROP => {
                let (Some(prop_len_u32), Some(name_off_u32)) = (
                    read_u32_be(self.struct_block, after_token),
                    after_token
                        .checked_add(4)
                        .and_then(|o| read_u32_be(self.struct_block, o)),
                ) else {
                    self.done = true;
                    return Some(Err(FdtError::BufferTooShort));
                };
                let (Ok(prop_len), Ok(name_off)) =
                    (usize::try_from(prop_len_u32), usize::try_from(name_off_u32))
                else {
                    self.done = true;
                    return Some(Err(FdtError::ArithmeticOverflow));
                };
                let Some(val_start) = after_token.checked_add(8) else {
                    self.done = true;
                    return Some(Err(FdtError::ArithmeticOverflow));
                };
                let Some(val_end) = val_start.checked_add(prop_len) else {
                    self.done = true;
                    return Some(Err(FdtError::ArithmeticOverflow));
                };
                let Some(value) = self.struct_block.get(val_start..val_end) else {
                    self.done = true;
                    return Some(Err(FdtError::BufferTooShort));
                };
                let next_off = match align_up_4(val_end) {
                    Ok(o) => o,
                    Err(err) => {
                        self.done = true;
                        return Some(Err(err));
                    }
                };
                let name = match read_cstr_slice(self.strings_block, name_off) {
                    Ok((n, _)) => n,
                    Err(_) => {
                        self.done = true;
                        return Some(Err(FdtError::StringOutOfBounds));
                    }
                };
                self.offset = next_off;
                Some(Ok(FdtToken::Property { name, value }))
            }
            FDT_NOP => {
                self.offset = after_token;
                Some(Ok(FdtToken::Nop))
            }
            FDT_END => {
                self.offset = after_token;
                self.done = true;
                Some(Ok(FdtToken::End))
            }
            _ => {
                self.done = true;
                Some(Err(FdtError::InvalidToken))
            }
        }
    }
}

/// Summary statistics extracted by validating an entire FDT blob.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FdtSummary {
    pub header: FdtHeader,
    pub mem_reserve_count: u32,
    pub node_count: u32,
    pub property_count: u32,
    pub max_depth: u32,
}

impl FdtSummary {
    /// Feeds the canonical FDT summary state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.header.hash_state(hasher);
        hasher.write_u32(self.mem_reserve_count);
        hasher.write_u32(self.node_count);
        hasher.write_u32(self.property_count);
        hasher.write_u32(self.max_depth);
    }
}

/// Validated Flattened Devicetree (FDT/DTB) blob handle.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Fdt<'a> {
    header: FdtHeader,
    bytes: &'a [u8],
}

impl<'a> Fdt<'a> {
    /// Parses and bounds-checks the FDT header, returning a handle scoped to `totalsize`.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FdtError> {
        let header = FdtHeader::parse(bytes)?;
        let total = usize::try_from(header.totalsize).map_err(|_| FdtError::BadSize)?;
        let bounded = bytes.get(..total).ok_or(FdtError::BufferTooShort)?;
        Ok(Self {
            header,
            bytes: bounded,
        })
    }

    /// Returns the validated [`FdtHeader`].
    #[must_use]
    pub const fn header(&self) -> FdtHeader {
        self.header
    }

    /// Returns a bounds-checked iterator over the memory reservation map.
    #[must_use]
    pub fn mem_reservations(&self) -> MemReserveIter<'a> {
        let offset = usize::try_from(self.header.off_mem_rsvmap).unwrap_or(self.bytes.len());
        MemReserveIter {
            data: self.bytes,
            offset,
            done: false,
        }
    }

    /// Returns a bounds-checked iterator over structure-block tokens.
    #[must_use]
    pub fn tokens(&self) -> FdtTokenIter<'a> {
        let s_off = usize::try_from(self.header.off_dt_struct).unwrap_or(self.bytes.len());
        let s_len = usize::try_from(self.header.size_dt_struct).unwrap_or(0);
        let s_end = s_off.saturating_add(s_len);
        let struct_block = self.bytes.get(s_off..s_end).unwrap_or(&[]);

        let st_off = usize::try_from(self.header.off_dt_strings).unwrap_or(self.bytes.len());
        let st_len = usize::try_from(self.header.size_dt_strings).unwrap_or(0);
        let st_end = st_off.saturating_add(st_len);
        let strings_block = self.bytes.get(st_off..st_end).unwrap_or(&[]);

        FdtTokenIter {
            struct_block,
            strings_block,
            offset: 0,
            done: false,
        }
    }

    /// Walks all memory reservations and structure tokens, verifying balanced nodes and
    /// terminating `FDT_END`, and returns an [`FdtSummary`].
    pub fn summarize(&self) -> Result<FdtSummary, FdtError> {
        let mut mem_reserve_count: u32 = 0;
        for entry in self.mem_reservations() {
            let _ = entry?;
            mem_reserve_count = mem_reserve_count
                .checked_add(1)
                .ok_or(FdtError::ArithmeticOverflow)?;
        }

        let mut node_count: u32 = 0;
        let mut property_count: u32 = 0;
        let mut depth: usize = 0;
        let mut max_depth: usize = 0;
        let mut saw_end = false;

        for tok in self.tokens() {
            match tok? {
                FdtToken::BeginNode { .. } => {
                    depth = depth.checked_add(1).ok_or(FdtError::ArithmeticOverflow)?;
                    if depth > FDT_MAX_DEPTH {
                        return Err(FdtError::DepthExceeded);
                    }
                    if depth > max_depth {
                        max_depth = depth;
                    }
                    node_count = node_count
                        .checked_add(1)
                        .ok_or(FdtError::ArithmeticOverflow)?;
                }
                FdtToken::EndNode => {
                    depth = depth.checked_sub(1).ok_or(FdtError::UnbalancedNode)?;
                }
                FdtToken::Property { .. } => {
                    if depth == 0 {
                        return Err(FdtError::UnbalancedNode);
                    }
                    property_count = property_count
                        .checked_add(1)
                        .ok_or(FdtError::ArithmeticOverflow)?;
                }
                FdtToken::Nop => {}
                FdtToken::End => {
                    saw_end = true;
                    break;
                }
            }
        }

        if !saw_end {
            return Err(FdtError::MissingEndToken);
        }
        if depth != 0 {
            return Err(FdtError::UnbalancedNode);
        }

        let max_depth_u32 = u32::try_from(max_depth).map_err(|_| FdtError::ArithmeticOverflow)?;
        Ok(FdtSummary {
            header: self.header,
            mem_reserve_count,
            node_count,
            property_count,
            max_depth: max_depth_u32,
        })
    }
}
