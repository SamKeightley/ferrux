//! Zero-allocation parser and lookup for Linux `/proc/<pid>/status`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcStatusError {
    /// A row was missing a `:` separator or had an empty key.
    InvalidRow,
    /// A typed field value failed to parse.
    InvalidValue,
}

impl fmt::Display for ProcStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRow => f.write_str("invalid /proc/<pid>/status row"),
            Self::InvalidValue => f.write_str("invalid /proc/<pid>/status field value"),
        }
    }
}

/// Real, effective, saved, and filesystem IDs from `Uid:` or `Gid:` rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdQuad {
    /// Real ID.
    pub real: u32,
    /// Effective ID.
    pub effective: u32,
    /// Saved set ID.
    pub saved: u32,
    /// Filesystem ID.
    pub filesystem: u32,
}

/// A parsed `Key:\t<value>` entry borrowing from the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusEntry<'a> {
    /// Field name without trailing colon.
    pub key: &'a str,
    /// Trimmed field value.
    pub value: &'a str,
}

/// A parsed `/proc/<pid>/status` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStatus<'a> {
    input: &'a str,
}

impl<'a> ProcStatus<'a> {
    /// Creates a lazy parser over `/proc/<pid>/status` text.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty `Key: value` rows.
    pub fn iter(&self) -> StatusIter<'a> {
        StatusIter { rest: self.input }
    }

    /// Looks up the raw trimmed value for the first row matching `key`.
    pub fn get(&self, key: &str) -> Result<Option<&'a str>, ProcStatusError> {
        for item in self.iter() {
            let entry = item?;
            if entry.key == key {
                return Ok(Some(entry.value));
            }
        }
        Ok(None)
    }

    /// Returns the `Name` field value.
    pub fn name(&self) -> Result<Option<&'a str>, ProcStatusError> {
        self.get("Name")
    }

    /// Returns the single-character process state code from the `State` field (e.g., `'R'`, `'S'`).
    pub fn state_code(&self) -> Result<Option<char>, ProcStatusError> {
        match self.get("State")? {
            Some(val) => {
                let code = val.chars().next().ok_or(ProcStatusError::InvalidValue)?;
                if !code.is_ascii_alphabetic() {
                    return Err(ProcStatusError::InvalidValue);
                }
                Ok(Some(code))
            }
            None => Ok(None),
        }
    }

    /// Parses the `Pid` field as a `u32`.
    pub fn pid(&self) -> Result<Option<u32>, ProcStatusError> {
        self.parse_u32("Pid")
    }

    /// Parses the `PPid` field as a `u32`.
    pub fn ppid(&self) -> Result<Option<u32>, ProcStatusError> {
        self.parse_u32("PPid")
    }

    /// Parses the `Threads` field as a `u32`.
    pub fn threads(&self) -> Result<Option<u32>, ProcStatusError> {
        self.parse_u32("Threads")
    }

    /// Parses the `Uid` real/effective/saved/filesystem quadruple.
    pub fn uid(&self) -> Result<Option<IdQuad>, ProcStatusError> {
        self.parse_id_quad("Uid")
    }

    /// Parses the `Gid` real/effective/saved/filesystem quadruple.
    pub fn gid(&self) -> Result<Option<IdQuad>, ProcStatusError> {
        self.parse_id_quad("Gid")
    }

    /// Parses a memory metric formatted as `<u64>` or `<u64> kB`.
    pub fn metric_kb(&self, key: &str) -> Result<Option<u64>, ProcStatusError> {
        match self.get(key)? {
            Some(val) => {
                let mut parts = val.split_ascii_whitespace();
                let num = parts
                    .next()
                    .ok_or(ProcStatusError::InvalidValue)?
                    .parse::<u64>()
                    .map_err(|_| ProcStatusError::InvalidValue)?;
                match parts.next() {
                    None => Ok(Some(num)),
                    Some(unit) if (unit == "kB" || unit == "KB") && parts.next().is_none() => {
                        Ok(Some(num))
                    }
                    _ => Err(ProcStatusError::InvalidValue),
                }
            }
            None => Ok(None),
        }
    }

    /// Parses the `VmSize` metric in kB.
    pub fn vm_size_kb(&self) -> Result<Option<u64>, ProcStatusError> {
        self.metric_kb("VmSize")
    }

    /// Parses the `VmRSS` metric in kB.
    pub fn vm_rss_kb(&self) -> Result<Option<u64>, ProcStatusError> {
        self.metric_kb("VmRSS")
    }

    /// Parses the `VmPeak` metric in kB.
    pub fn vm_peak_kb(&self) -> Result<Option<u64>, ProcStatusError> {
        self.metric_kb("VmPeak")
    }

    /// Parses a hexadecimal capability mask field (e.g., `CapEff`, `CapPrm`, `CapInh`).
    pub fn cap_hex(&self, key: &str) -> Result<Option<u64>, ProcStatusError> {
        match self.get(key)? {
            Some(val) => {
                let stripped = val
                    .strip_prefix("0x")
                    .or_else(|| val.strip_prefix("0X"))
                    .unwrap_or(val);
                if stripped.is_empty() {
                    return Err(ProcStatusError::InvalidValue);
                }
                u64::from_str_radix(stripped, 16)
                    .map(Some)
                    .map_err(|_| ProcStatusError::InvalidValue)
            }
            None => Ok(None),
        }
    }

    /// Parses the `CapEff` hexadecimal capability mask.
    pub fn cap_eff(&self) -> Result<Option<u64>, ProcStatusError> {
        self.cap_hex("CapEff")
    }

    /// Parses the `CapPrm` hexadecimal capability mask.
    pub fn cap_prm(&self) -> Result<Option<u64>, ProcStatusError> {
        self.cap_hex("CapPrm")
    }

    /// Parses the `CapInh` hexadecimal capability mask.
    pub fn cap_inh(&self) -> Result<Option<u64>, ProcStatusError> {
        self.cap_hex("CapInh")
    }

    fn parse_u32(&self, key: &str) -> Result<Option<u32>, ProcStatusError> {
        match self.get(key)? {
            Some(val) => val
                .parse::<u32>()
                .map(Some)
                .map_err(|_| ProcStatusError::InvalidValue),
            None => Ok(None),
        }
    }

    fn parse_id_quad(&self, key: &str) -> Result<Option<IdQuad>, ProcStatusError> {
        match self.get(key)? {
            Some(val) => {
                let mut parts = val.split_ascii_whitespace();
                let real = parts
                    .next()
                    .ok_or(ProcStatusError::InvalidValue)?
                    .parse::<u32>()
                    .map_err(|_| ProcStatusError::InvalidValue)?;
                let effective = parts
                    .next()
                    .ok_or(ProcStatusError::InvalidValue)?
                    .parse::<u32>()
                    .map_err(|_| ProcStatusError::InvalidValue)?;
                let saved = parts
                    .next()
                    .ok_or(ProcStatusError::InvalidValue)?
                    .parse::<u32>()
                    .map_err(|_| ProcStatusError::InvalidValue)?;
                let filesystem = parts
                    .next()
                    .ok_or(ProcStatusError::InvalidValue)?
                    .parse::<u32>()
                    .map_err(|_| ProcStatusError::InvalidValue)?;
                if parts.next().is_some() {
                    return Err(ProcStatusError::InvalidValue);
                }
                Ok(Some(IdQuad {
                    real,
                    effective,
                    saved,
                    filesystem,
                }))
            }
            None => Ok(None),
        }
    }
}

/// Lazy iterator over [`StatusEntry`] rows in a [`ProcStatus`] document.
#[derive(Debug, Clone)]
pub struct StatusIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for StatusIter<'a> {
    type Item = Result<StatusEntry<'a>, ProcStatusError>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        let (raw_key, raw_val) = match line.split_once(':') {
            Some(pair) => pair,
            None => return Some(Err(ProcStatusError::InvalidRow)),
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Some(Err(ProcStatusError::InvalidRow));
        }
        Some(Ok(StatusEntry {
            key,
            value: raw_val.trim(),
        }))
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
