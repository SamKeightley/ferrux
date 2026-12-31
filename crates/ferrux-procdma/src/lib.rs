//! Zero-allocation parser and lookup for Linux `/proc/dma`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/dma`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaError {
    /// A row was missing `:` or had an empty driver name.
    InvalidLine,
    /// The DMA channel number was not a valid base-10 `u32`.
    InvalidChannel,
}

impl fmt::Display for DmaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLine => f.write_str("invalid /proc/dma line"),
            Self::InvalidChannel => f.write_str("invalid DMA channel number"),
        }
    }
}

/// A parsed `/proc/dma` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dma<'a> {
    input: &'a str,
}

impl<'a> Dma<'a> {
    /// Wraps a `/proc/dma` text slice for zero-allocation iteration and lookup.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a lazy iterator over all non-empty DMA channel rows.
    pub fn iter(&self) -> DmaIter<'a> {
        DmaIter { rest: self.input }
    }

    /// Looks up an entry by DMA channel number.
    pub fn find_by_channel(&self, channel: u32) -> Result<Option<DmaEntry<'a>>, DmaError> {
        for item in self.iter() {
            let entry = item?;
            if entry.channel == channel {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Looks up the first entry matching `driver` exactly.
    pub fn find_by_driver(&self, driver: &str) -> Result<Option<DmaEntry<'a>>, DmaError> {
        for item in self.iter() {
            let entry = item?;
            if entry.driver == driver {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

/// Lazy iterator over [`DmaEntry`] rows in a [`Dma`] document.
#[derive(Debug, Clone)]
pub struct DmaIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for DmaIter<'a> {
    type Item = Result<DmaEntry<'a>, DmaError>;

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
            return Some(parse_line(line));
        }
    }
}

/// A single `<channel>: <driver>` entry from `/proc/dma`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaEntry<'a> {
    /// DMA channel number.
    pub channel: u32,
    /// Driver or reservation label.
    pub driver: &'a str,
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn parse_line(line: &str) -> Result<DmaEntry<'_>, DmaError> {
    let (chan_str, driver_str) = line.split_once(':').ok_or(DmaError::InvalidLine)?;
    let channel = chan_str
        .trim()
        .parse::<u32>()
        .map_err(|_| DmaError::InvalidChannel)?;
    let driver = driver_str.trim();
    if driver.is_empty() {
        return Err(DmaError::InvalidLine);
    }
    Ok(DmaEntry { channel, driver })
}
