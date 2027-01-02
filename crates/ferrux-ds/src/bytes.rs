// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-capacity inline byte buffers and validated UTF-8 strings (`FixedBytes`, `FixedStr`).

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use ferrux_types::{DeterministicHasher, Errno, HashState, InvariantError, VerifyInvariants};

/// Fixed-capacity inline byte buffer (`[u8; N] + len`) with canonical equality & ordering.
#[derive(Debug, Copy, Clone)]
pub struct FixedBytes<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for FixedBytes<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FixedBytes<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    pub fn from_slice(src: &[u8]) -> Result<Self, Errno> {
        if src.len() > N {
            return Err(Errno::Enametoolong);
        }
        let mut out = Self::new();
        if let Some(dst) = out.buf.get_mut(..src.len()) {
            dst.copy_from_slice(src);
        }
        out.len = src.len();
        Ok(out)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    pub fn push(&mut self, byte: u8) -> Result<(), Errno> {
        let slot = self.buf.get_mut(self.len).ok_or(Errno::Enospc)?;
        *slot = byte;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    pub fn extend_from_slice(&mut self, src: &[u8]) -> Result<(), Errno> {
        let new_len = self.len.checked_add(src.len()).ok_or(Errno::Eoverflow)?;
        if new_len > N {
            return Err(Errno::Enospc);
        }
        if let Some(dst) = self.buf.get_mut(self.len..new_len) {
            dst.copy_from_slice(src);
        }
        self.len = new_len;
        Ok(())
    }

    pub fn truncate(&mut self, new_len: usize) {
        if new_len < self.len {
            if let Some(tail) = self.buf.get_mut(new_len..self.len) {
                tail.fill(0);
            }
            self.len = new_len;
        }
    }

    pub fn clear(&mut self) {
        self.truncate(0);
    }
}

impl<const N: usize> PartialEq for FixedBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> Eq for FixedBytes<N> {}

impl<const N: usize> PartialOrd for FixedBytes<N> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<const N: usize> Ord for FixedBytes<N> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<const N: usize> Hash for FixedBytes<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl<const N: usize> HashState for FixedBytes<N> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        h.write_len_bytes(self.as_bytes());
    }
}

impl<const N: usize> VerifyInvariants for FixedBytes<N> {
    fn verify_invariants(&self) -> Result<(), InvariantError> {
        if self.len > N {
            return Err(InvariantError::new(
                "ferrux-ds::FixedBytes",
                Errno::Einval,
                "len exceeds capacity",
            ));
        }
        Ok(())
    }
}

/// Fixed-capacity validated UTF-8 string forbidding interior NUL bytes.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FixedStr<const N: usize> {
    inner: FixedBytes<N>,
}

impl<const N: usize> Default for FixedStr<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FixedStr<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: FixedBytes::new(),
        }
    }

    /// Creates a `FixedStr` from UTF-8 `&str`, rejecting interior NUL bytes and strings `> N`.
    pub fn from_str_checked(s: &str) -> Result<Self, Errno> {
        if s.as_bytes().contains(&0) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            inner: FixedBytes::from_slice(s.as_bytes())?,
        })
    }

    /// Creates a non-empty validated name (rejects empty, interior NUL, `/`, `.`, `..`, and `> N`).
    pub fn from_nonempty_name(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.is_empty() || bytes == b"." || bytes == b".." {
            return Err(Errno::Einval);
        }
        if bytes.contains(&0) || bytes.contains(&b'/') {
            return Err(Errno::Einval);
        }
        let s = core::str::from_utf8(bytes).map_err(|_| Errno::Einval)?;
        Self::from_str_checked(s)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.inner.as_bytes()).unwrap_or("")
    }

    pub fn push_str(&mut self, s: &str) -> Result<(), Errno> {
        if s.as_bytes().contains(&0) {
            return Err(Errno::Einval);
        }
        self.inner.extend_from_slice(s.as_bytes())
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

impl<const N: usize> fmt::Write for FixedStr<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s).map_err(|_| fmt::Error)
    }
}

impl<const N: usize> HashState for FixedStr<N> {
    fn hash_state(&self, h: &mut DeterministicHasher) {
        self.inner.hash_state(h);
    }
}

impl<const N: usize> VerifyInvariants for FixedStr<N> {
    fn verify_invariants(&self) -> Result<(), InvariantError> {
        self.inner.verify_invariants()?;
        if self.as_bytes().contains(&0) || core::str::from_utf8(self.as_bytes()).is_err() {
            return Err(InvariantError::new(
                "ferrux-ds::FixedStr",
                Errno::Einval,
                "invalid UTF-8 or interior NUL in FixedStr",
            ));
        }
        Ok(())
    }
}
