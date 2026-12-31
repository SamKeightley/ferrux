//! Deterministic, zero-allocation JVM ClassFile header and constant pool tag
//! codec and validator (big-endian layout).
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`ClassFileHeader`] 10-byte BE header enforcing magic `0xCAFE_BABE`,
//!   `major_version` in `45..=70`, and `constant_pool_count >= 1`.
//! - [`ConstantPoolTag`] enum covering standard JVMS tags with `slot_count()`
//!   (`2` for `Long`/`Double`, `1` otherwise).
//! - Deterministic FNV-1a `hash_state()` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Big-endian JVM ClassFile magic number.
pub const JVM_CLASS_MAGIC: u32 = 0xCAFE_BABE;
/// Serialized length of [`ClassFileHeader`] in bytes.
pub const JVM_CLASS_HEADER_LEN: usize = 10;
/// Minimum supported JVM class major version (Java 1.1).
pub const JVM_MIN_MAJOR_VERSION: u16 = 45;
/// Maximum supported JVM class major version.
pub const JVM_MAX_MAJOR_VERSION: u16 = 70;

fn read_u16_be(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

fn read_u32_be(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(slice);
    Ok(u32::from_be_bytes(bytes))
}

fn write_u16_be(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_be_bytes());
    Ok(())
}

fn write_u32_be(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_be_bytes());
    Ok(())
}

/// 10-byte big-endian JVM ClassFile header.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ClassFileHeader {
    pub magic: u32,
    pub minor_version: u16,
    pub major_version: u16,
    pub constant_pool_count: u16,
}

impl ClassFileHeader {
    /// Validates magic (`0xCAFE_BABE`), `major_version` (`45..=70`), and
    /// `constant_pool_count >= 1`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic != JVM_CLASS_MAGIC {
            return Err(Errno::Einval);
        }
        if !(JVM_MIN_MAJOR_VERSION..=JVM_MAX_MAJOR_VERSION).contains(&self.major_version) {
            return Err(Errno::Einval);
        }
        if self.constant_pool_count == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the validated 10-byte big-endian header into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let target = dst.get_mut(..JVM_CLASS_HEADER_LEN).ok_or(Errno::Enospc)?;
        write_u32_be(target, 0, self.magic)?;
        write_u16_be(target, 4, self.minor_version)?;
        write_u16_be(target, 6, self.major_version)?;
        write_u16_be(target, 8, self.constant_pool_count)?;
        Ok(JVM_CLASS_HEADER_LEN)
    }

    /// Decodes and validates a 10-byte big-endian ClassFile header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let raw = src.get(..JVM_CLASS_HEADER_LEN).ok_or(Errno::Einval)?;
        let hdr = Self {
            magic: read_u32_be(raw, 0)?,
            minor_version: read_u16_be(raw, 4)?,
            major_version: read_u16_be(raw, 6)?,
            constant_pool_count: read_u16_be(raw, 8)?,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Computes a deterministic FNV-1a digest of the header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.magic);
        hasher.write_bytes(&self.minor_version.to_be_bytes());
        hasher.write_bytes(&self.major_version.to_be_bytes());
        hasher.write_bytes(&self.constant_pool_count.to_be_bytes());
        hasher.finish()
    }
}

/// Standard JVMS constant pool entry tags.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum ConstantPoolTag {
    Utf8 = 1,
    Integer = 3,
    Float = 4,
    Long = 5,
    Double = 6,
    Class = 7,
    String = 8,
    Fieldref = 9,
    Methodref = 10,
    InterfaceMethodref = 11,
    NameAndType = 12,
    MethodHandle = 15,
    MethodType = 16,
    Dynamic = 17,
    InvokeDynamic = 18,
    Module = 19,
    Package = 20,
}

impl ConstantPoolTag {
    /// Parses a raw constant pool tag byte into a [`ConstantPoolTag`].
    pub const fn from_u8(tag: u8) -> Result<Self, Errno> {
        match tag {
            1 => Ok(Self::Utf8),
            3 => Ok(Self::Integer),
            4 => Ok(Self::Float),
            5 => Ok(Self::Long),
            6 => Ok(Self::Double),
            7 => Ok(Self::Class),
            8 => Ok(Self::String),
            9 => Ok(Self::Fieldref),
            10 => Ok(Self::Methodref),
            11 => Ok(Self::InterfaceMethodref),
            12 => Ok(Self::NameAndType),
            15 => Ok(Self::MethodHandle),
            16 => Ok(Self::MethodType),
            17 => Ok(Self::Dynamic),
            18 => Ok(Self::InvokeDynamic),
            19 => Ok(Self::Module),
            20 => Ok(Self::Package),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw JVMS tag byte value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the number of constant pool index slots consumed (`2` for
    /// `Long` and `Double`, `1` for all other tags).
    #[must_use]
    pub const fn slot_count(self) -> u8 {
        match self {
            Self::Long | Self::Double => 2,
            _ => 1,
        }
    }

    /// Computes a deterministic FNV-1a digest of this tag.
    #[must_use]
    pub fn hash_state(self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.as_u8()]);
        hasher.finish()
    }
}