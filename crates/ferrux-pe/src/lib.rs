#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// DOS MZ header magic bytes.
pub const DOS_SIGNATURE: [u8; 2] = *b"MZ";
/// PE header magic bytes (`"PE\0\0"`).
pub const PE_SIGNATURE: [u8; 4] = *b"PE\0\0";

/// Minimum size of a DOS header containing `e_lfanew` at offset `0x3C`.
pub const DOS_HEADER_MIN_LEN: usize = 64;
/// Byte offset of `e_lfanew` inside the DOS header.
pub const DOS_E_LFANEW_OFFSET: usize = 0x3C;
/// Fixed wire size of a COFF header.
pub const COFF_HEADER_LEN: usize = 20;
/// Fixed wire size of a PE/COFF section header.
pub const SECTION_HEADER_LEN: usize = 40;

/// Standard PE/COFF machine constants.
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
pub const IMAGE_FILE_MACHINE_RISCV64: u16 = 0x5064;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

const FNV1A_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01B3;

const fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut rest = bytes;
    while let Some((&b, tail)) = rest.split_first() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A_PRIME);
        rest = tail;
    }
    hash
}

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

fn read_u32_le(src: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = src.get(start..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// 20-byte little-endian COFF file header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct CoffHeader {
    pub machine: u16,
    pub num_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub num_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

impl CoffHeader {
    /// Encodes this header into 20 little-endian bytes.
    #[must_use]
    pub fn encode_le(&self) -> [u8; COFF_HEADER_LEN] {
        let mut out = [0u8; COFF_HEADER_LEN];
        write_slice(&mut out, 0, &self.machine.to_le_bytes());
        write_slice(&mut out, 2, &self.num_sections.to_le_bytes());
        write_slice(&mut out, 4, &self.time_date_stamp.to_le_bytes());
        write_slice(&mut out, 8, &self.pointer_to_symbol_table.to_le_bytes());
        write_slice(&mut out, 12, &self.num_symbols.to_le_bytes());
        write_slice(&mut out, 16, &self.size_of_optional_header.to_le_bytes());
        write_slice(&mut out, 18, &self.characteristics.to_le_bytes());
        out
    }

    /// Decodes a 20-byte little-endian COFF header.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != COFF_HEADER_LEN {
            return Err(Errno::Einval);
        }
        Ok(Self {
            machine: read_u16_le(bytes, 0).ok_or(Errno::Einval)?,
            num_sections: read_u16_le(bytes, 2).ok_or(Errno::Einval)?,
            time_date_stamp: read_u32_le(bytes, 4).ok_or(Errno::Einval)?,
            pointer_to_symbol_table: read_u32_le(bytes, 8).ok_or(Errno::Einval)?,
            num_symbols: read_u32_le(bytes, 12).ok_or(Errno::Einval)?,
            size_of_optional_header: read_u16_le(bytes, 16).ok_or(Errno::Einval)?,
            characteristics: read_u16_le(bytes, 18).ok_or(Errno::Einval)?,
        })
    }

    /// Deterministic FNV-1a 64-bit hash of the canonical 20-byte encoding.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV1A_OFFSET_BASIS, &self.encode_le())
    }
}

/// 40-byte little-endian PE/COFF section header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct SectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

impl SectionHeader {
    /// Encodes this section header into 40 little-endian bytes.
    #[must_use]
    pub fn encode_le(&self) -> [u8; SECTION_HEADER_LEN] {
        let mut out = [0u8; SECTION_HEADER_LEN];
        write_slice(&mut out, 0, &self.name);
        write_slice(&mut out, 8, &self.virtual_size.to_le_bytes());
        write_slice(&mut out, 12, &self.virtual_address.to_le_bytes());
        write_slice(&mut out, 16, &self.size_of_raw_data.to_le_bytes());
        write_slice(&mut out, 20, &self.pointer_to_raw_data.to_le_bytes());
        write_slice(&mut out, 36, &self.characteristics.to_le_bytes());
        out
    }

    /// Decodes a 40-byte little-endian section header.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != SECTION_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let mut name = [0u8; 8];
        name.copy_from_slice(bytes.get(0..8).ok_or(Errno::Einval)?);
        Ok(Self {
            name,
            virtual_size: read_u32_le(bytes, 8).ok_or(Errno::Einval)?,
            virtual_address: read_u32_le(bytes, 12).ok_or(Errno::Einval)?,
            size_of_raw_data: read_u32_le(bytes, 16).ok_or(Errno::Einval)?,
            pointer_to_raw_data: read_u32_le(bytes, 20).ok_or(Errno::Einval)?,
            characteristics: read_u32_le(bytes, 36).ok_or(Errno::Einval)?,
        })
    }

    /// Overflow-safe check that the section's raw data fits inside `image_len`.
    pub fn validate_raw_bounds(&self, image_len: usize) -> Result<(), Errno> {
        let start = self.pointer_to_raw_data as usize;
        let size = self.size_of_raw_data as usize;
        let end = start.checked_add(size).ok_or(Errno::Einval)?;
        if end > image_len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Deterministic FNV-1a 64-bit hash of the canonical 40-byte encoding.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV1A_OFFSET_BASIS, &self.encode_le())
    }
}

/// Parsed DOS/PE header pair referencing a validated COFF header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PeHeader {
    pub e_lfanew: u32,
    pub coff: CoffHeader,
}

impl PeHeader {
    /// Parses and validates the DOS `"MZ"` header, `e_lfanew`, `"PE\0\0"` signature,
    /// and 20-byte COFF header, enforcing overflow-safe bounds within `image`.
    pub fn parse(image: &[u8]) -> Result<Self, Errno> {
        if image.len() < DOS_HEADER_MIN_LEN {
            return Err(Errno::Einval);
        }
        if image.get(0..2) != Some(&DOS_SIGNATURE[..]) {
            return Err(Errno::Einval);
        }
        let e_lfanew = read_u32_le(image, DOS_E_LFANEW_OFFSET).ok_or(Errno::Einval)?;
        let pe_offset = e_lfanew as usize;
        let coff_offset = pe_offset
            .checked_add(PE_SIGNATURE.len())
            .ok_or(Errno::Einval)?;
        let coff_end = coff_offset
            .checked_add(COFF_HEADER_LEN)
            .ok_or(Errno::Einval)?;

        if image.get(pe_offset..coff_offset) != Some(&PE_SIGNATURE[..]) {
            return Err(Errno::Einval);
        }
        let coff_bytes = image.get(coff_offset..coff_end).ok_or(Errno::Einval)?;
        let coff = CoffHeader::decode_le(coff_bytes)?;

        // Ensure optional header fits inside the image without overflow.
        let opt_end = coff_end
            .checked_add(coff.size_of_optional_header as usize)
            .ok_or(Errno::Einval)?;
        if opt_end > image.len() {
            return Err(Errno::Einval);
        }

        Ok(Self { e_lfanew, coff })
    }

    /// Computes the overflow-safe byte offset of the first section header.
    pub fn section_table_offset(&self) -> Result<usize, Errno> {
        let pe_end = (self.e_lfanew as usize)
            .checked_add(PE_SIGNATURE.len())
            .ok_or(Errno::Einval)?;
        let coff_end = pe_end.checked_add(COFF_HEADER_LEN).ok_or(Errno::Einval)?;
        coff_end
            .checked_add(self.coff.size_of_optional_header as usize)
            .ok_or(Errno::Einval)
    }

    /// Parses section header `index` (`< num_sections`) with overflow-safe bounds checks.
    pub fn parse_section(&self, image: &[u8], index: u16) -> Result<SectionHeader, Errno> {
        if index >= self.coff.num_sections {
            return Err(Errno::Einval);
        }
        let table_off = self.section_table_offset()?;
        let entry_off = (index as usize)
            .checked_mul(SECTION_HEADER_LEN)
            .ok_or(Errno::Einval)?;
        let start = table_off.checked_add(entry_off).ok_or(Errno::Einval)?;
        let end = start.checked_add(SECTION_HEADER_LEN).ok_or(Errno::Einval)?;
        let bytes = image.get(start..end).ok_or(Errno::Einval)?;
        let section = SectionHeader::decode_le(bytes)?;
        section.validate_raw_bounds(image.len())?;
        Ok(section)
    }

    /// Deterministic FNV-1a 64-bit hash of `e_lfanew` and the COFF header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let h = fnv1a_update(FNV1A_OFFSET_BASIS, &self.e_lfanew.to_le_bytes());
        fnv1a_update(h, &self.coff.encode_le())
    }
}
