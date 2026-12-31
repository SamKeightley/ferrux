//! Zero-allocation parser for Linux `/proc/<pid>/io`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/<pid>/io`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcPidIoError {
    /// A row was missing a `:` separator or had an empty key.
    InvalidRow,
    /// A counter value was not a valid base-10 `u64`.
    InvalidValue,
}

impl fmt::Display for ProcPidIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRow => f.write_str("invalid /proc/<pid>/io row"),
            Self::InvalidValue => f.write_str("invalid /proc/<pid>/io counter value"),
        }
    }
}

/// A parsed `key: <u64>` entry borrowing the key slice from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoEntry<'a> {
    /// Field name without trailing colon.
    pub key: &'a str,
    /// Parsed counter value.
    pub value: u64,
}

/// A parsed `/proc/<pid>/io` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcPidIo<'a> {
    input: &'a str,
}

impl<'a> ProcPidIo<'a> {
    /// Creates a lazy parser over `/proc/<pid>/io` text.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty `key: <u64>` rows.
    pub fn iter(&self) -> IoIter<'a> {
        IoIter { rest: self.input }
    }

    /// Looks up the value for the first row matching `key`.
    pub fn get(&self, key: &str) -> Result<Option<u64>, ProcPidIoError> {
        for item in self.iter() {
            let entry = item?;
            if entry.key == key {
                return Ok(Some(entry.value));
            }
        }
        Ok(None)
    }

    /// Returns `rchar` (characters read via read-like syscalls).
    pub fn rchar(&self) -> Result<Option<u64>, ProcPidIoError> {
        self.get("rchar")
    }

    /// Returns `wchar` (characters written via write-like syscalls).
    pub fn wchar(&self) -> Result<Option<u64>, ProcPidIoError> {
        self.get("wchar")
    }

    /// Returns `syscr` (read syscall count).
    pub fn syscr(&self) -> Result<Option<u64>, ProcPidIoError> {
        self.get("syscr")
    }

    /// Returns `syscw` (write syscall count).
    pub fn syscw(&self) -> Result<Option<u64>, ProcPidIoError> {
        self.get("syscw")
    }

    /// Returns `read_bytes` (bytes fetched from the storage layer).
    pub fn read_bytes(&self) -> Result<Option<u64>, ProcPidIoError> {
        self.get("read_bytes")
    }

    /// Returns `write_bytes` (bytes sent to the storage layer).
    pub fn write_bytes(&self) -> Result<Option<u64>, ProcPidIoError> {
        self.get("write_bytes")
    }

    /// Returns `cancelled_write_bytes` (bytes cancelled due to truncation).
    pub fn cancelled_write_bytes(&self) -> Result<Option<u64>, ProcPidIoError> {
        self.get("cancelled_write_bytes")
    }

    /// Computes `write_bytes.saturating_sub(cancelled_write_bytes)` if `write_bytes` is present.
    pub fn net_write_bytes(&self) -> Result<Option<u64>, ProcPidIoError> {
        let Some(written) = self.write_bytes()? else {
            return Ok(None);
        };
        let cancelled = self.cancelled_write_bytes()?.unwrap_or(0);
        Ok(Some(written.saturating_sub(cancelled)))
    }
}

/// Lazy iterator over [`IoEntry`] rows in a [`ProcPidIo`] document.
#[derive(Debug, Clone)]
pub struct IoIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for IoIter<'a> {
    type Item = Result<IoEntry<'a>, ProcPidIoError>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        let (raw_key, raw_val) = match line.split_once(':') {
            Some(pair) => pair,
            None => return Some(Err(ProcPidIoError::InvalidRow)),
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Some(Err(ProcPidIoError::InvalidRow));
        }
        let value = match raw_val.trim().parse::<u64>() {
            Ok(v) => v,
            Err(_) => return Some(Err(ProcPidIoError::InvalidValue)),
        };
        Some(Ok(IoEntry { key, value }))
    }
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn next_nonempty_line<'a>(rest: &mut &'a str) -> Option<&'a str> {
    loop {
        if rest.is_empty() {
            return None;
        }
        let (raw_line, next_rest) = match rest.split_once('\n') {
            Some((l, r)) => (l, r),
            None => (*rest, ""),
        };
        *rest = next_rest;
        let line = strip_cr(raw_line).trim();
        if !line.is_empty() {
            return Some(line);
        }
    }
}
