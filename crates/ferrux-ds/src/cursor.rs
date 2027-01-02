// SPDX-License-Identifier: GPL-2.0-only
//! Zero-copy, bounds-checked little/big-endian binary wire readers and writers.

use ferrux_types::Errno;

/// Panic-free, bounds-checked binary cursor over an immutable byte slice.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[must_use]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn skip(&mut self, len: usize) -> Result<(), Errno> {
        let next = self.pos.checked_add(len).ok_or(Errno::Eoverflow)?;
        if next > self.buf.len() {
            return Err(Errno::Einval);
        }
        self.pos = next;
        Ok(())
    }

    pub fn subslice(&mut self, len: usize) -> Result<&'a [u8], Errno> {
        let end = self.pos.checked_add(len).ok_or(Errno::Eoverflow)?;
        let slice = self.buf.get(self.pos..end).ok_or(Errno::Einval)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn read_array<const K: usize>(&mut self) -> Result<[u8; K], Errno> {
        let slice = self.subslice(K)?;
        let mut out = [0u8; K];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub fn read_u8(&mut self) -> Result<u8, Errno> {
        let [b] = self.read_array::<1>()?;
        Ok(b)
    }

    pub fn read_u16_le(&mut self) -> Result<u16, Errno> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    pub fn read_u16_be(&mut self) -> Result<u16, Errno> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    pub fn read_u32_le(&mut self) -> Result<u32, Errno> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    pub fn read_u32_be(&mut self) -> Result<u32, Errno> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    pub fn read_u64_le(&mut self) -> Result<u64, Errno> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    pub fn read_u64_be(&mut self) -> Result<u64, Errno> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }
}

/// Panic-free, bounds-checked binary writer into a caller-provided mutable byte slice.
#[derive(Debug)]
pub struct ByteWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> ByteWriter<'a> {
    #[must_use]
    pub const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[must_use]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[must_use]
    pub fn written(&self) -> &[u8] {
        self.buf.get(..self.pos).unwrap_or(&[])
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Errno> {
        let end = self.pos.checked_add(bytes.len()).ok_or(Errno::Eoverflow)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(Errno::Enospc)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    pub fn write_u8(&mut self, val: u8) -> Result<(), Errno> {
        self.write_bytes(&[val])
    }

    pub fn write_u16_le(&mut self, val: u16) -> Result<(), Errno> {
        self.write_bytes(&val.to_le_bytes())
    }

    pub fn write_u16_be(&mut self, val: u16) -> Result<(), Errno> {
        self.write_bytes(&val.to_be_bytes())
    }

    pub fn write_u32_le(&mut self, val: u32) -> Result<(), Errno> {
        self.write_bytes(&val.to_le_bytes())
    }

    pub fn write_u32_be(&mut self, val: u32) -> Result<(), Errno> {
        self.write_bytes(&val.to_be_bytes())
    }

    pub fn write_u64_le(&mut self, val: u64) -> Result<(), Errno> {
        self.write_bytes(&val.to_le_bytes())
    }

    pub fn write_u64_be(&mut self, val: u64) -> Result<(), Errno> {
        self.write_bytes(&val.to_be_bytes())
    }
}
