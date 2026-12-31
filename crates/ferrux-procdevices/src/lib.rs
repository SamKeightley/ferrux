//! Zero-allocation parser and lookup for Linux `/proc/devices`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicesError {
    /// A device row appeared before any `Character devices:` or `Block devices:` header.
    MissingSection,
    /// An unrecognized section header line ending in `:` was encountered.
    InvalidHeader,
    /// A device row did not have exactly 2 fields (`<major> <name>`).
    InvalidRow,
    /// The major device number was not a valid base-10 `u32`.
    InvalidMajor,
}

impl fmt::Display for DevicesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSection => f.write_str("device entry appeared before any section header"),
            Self::InvalidHeader => f.write_str("invalid /proc/devices section header"),
            Self::InvalidRow => f.write_str("invalid /proc/devices row"),
            Self::InvalidMajor => f.write_str("invalid device major number"),
        }
    }
}

/// Device class section from `/proc/devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    /// Entries under `Character devices:`.
    Char,
    /// Entries under `Block devices:`.
    Block,
}

/// A parsed `/proc/devices` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Devices<'a> {
    input: &'a str,
}

impl<'a> Devices<'a> {
    /// Wraps a `/proc/devices` text slice for zero-allocation iteration and lookup.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a lazy iterator over all device entries across both sections.
    pub fn iter(&self) -> DevicesIter<'a> {
        DevicesIter {
            rest: self.input,
            current_class: None,
        }
    }

    /// Looks up a device entry by class and major number.
    pub fn find_by_major(
        &self,
        class: DeviceClass,
        major: u32,
    ) -> Result<Option<Device<'a>>, DevicesError> {
        for item in self.iter() {
            let entry = item?;
            if entry.class == class && entry.major == major {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Looks up a device entry by class and exact driver/device name.
    pub fn find_by_name(
        &self,
        class: DeviceClass,
        name: &str,
    ) -> Result<Option<Device<'a>>, DevicesError> {
        for item in self.iter() {
            let entry = item?;
            if entry.class == class && entry.name == name {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

/// Lazy iterator over [`Device`] entries in a [`Devices`] document.
#[derive(Debug, Clone)]
pub struct DevicesIter<'a> {
    rest: &'a str,
    current_class: Option<DeviceClass>,
}

impl<'a> Iterator for DevicesIter<'a> {
    type Item = Result<Device<'a>, DevicesError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (raw_line, next_rest) = match self.rest.split_once('\n') {
                Some((l, r)) => (l, r),
                None => (self.rest, ""),
            };
            self.rest = next_rest;
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.ends_with(':') {
                match line {
                    "Character devices:" => self.current_class = Some(DeviceClass::Char),
                    "Block devices:" => self.current_class = Some(DeviceClass::Block),
                    _ => return Some(Err(DevicesError::InvalidHeader)),
                }
                continue;
            }
            let class = match self.current_class {
                Some(c) => c,
                None => return Some(Err(DevicesError::MissingSection)),
            };
            return Some(parse_row(class, line));
        }
    }
}

/// A single `<major> <name>` entry from `/proc/devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Device<'a> {
    /// Device class (`Char` or `Block`).
    pub class: DeviceClass,
    /// Major device number.
    pub major: u32,
    /// Driver or device group name.
    pub name: &'a str,
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn parse_row(class: DeviceClass, line: &str) -> Result<Device<'_>, DevicesError> {
    let mut iter = line.split_ascii_whitespace();
    let major = iter
        .next()
        .ok_or(DevicesError::InvalidRow)?
        .parse::<u32>()
        .map_err(|_| DevicesError::InvalidMajor)?;
    let name = iter.next().ok_or(DevicesError::InvalidRow)?;
    if iter.next().is_some() {
        return Err(DevicesError::InvalidRow);
    }
    Ok(Device { class, major, name })
}
