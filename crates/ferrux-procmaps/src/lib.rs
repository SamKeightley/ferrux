//! Zero-allocation parser and lookup for Linux `/proc/<pid>/maps`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/<pid>/maps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcMapsError {
    /// The `<start_hex>-<end_hex>` address range was missing or malformed.
    InvalidRange,
    /// The 4-character permissions field (`rwx[ps]`) was missing or malformed.
    InvalidPerms,
    /// The hexadecimal file offset was missing or malformed.
    InvalidOffset,
    /// The `<major>:<minor>` hexadecimal device pair was missing or malformed.
    InvalidDevice,
    /// The decimal inode number was missing or malformed.
    InvalidInode,
}

impl fmt::Display for ProcMapsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRange => f.write_str("invalid /proc/<pid>/maps address range"),
            Self::InvalidPerms => f.write_str("invalid /proc/<pid>/maps permissions"),
            Self::InvalidOffset => f.write_str("invalid /proc/<pid>/maps offset"),
            Self::InvalidDevice => f.write_str("invalid /proc/<pid>/maps device pair"),
            Self::InvalidInode => f.write_str("invalid /proc/<pid>/maps inode"),
        }
    }
}

/// Memory mapping permissions parsed from the 4-character `<perms>` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Perms {
    /// Readable (`r`).
    pub read: bool,
    /// Writable (`w`).
    pub write: bool,
    /// Executable (`x`).
    pub execute: bool,
    /// Shared (`s`); `false` indicates private copy-on-write (`p`).
    pub shared: bool,
}

impl Perms {
    /// Returns `true` if the mapping is private (`p`).
    pub fn is_private(&self) -> bool {
        !self.shared
    }
}

/// A parsed `/proc/<pid>/maps` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcMaps<'a> {
    input: &'a str,
}

impl<'a> ProcMaps<'a> {
    /// Creates a lazy parser over `/proc/<pid>/maps` text.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty mapping rows.
    pub fn iter(&self) -> ProcMapsIter<'a> {
        ProcMapsIter { rest: self.input }
    }

    /// Looks up the first mapping whose half-open range `[start, end)` contains `addr`.
    pub fn find_by_addr(&self, addr: u64) -> Result<Option<MapEntry<'a>>, ProcMapsError> {
        for item in self.iter() {
            let entry = item?;
            if entry.contains_addr(addr) {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Returns a zero-allocation iterator yielding mappings whose pathname contains `needle`.
    pub fn by_pathname<'m>(&self, needle: &'m str) -> PathFilterIter<'a, 'm> {
        PathFilterIter {
            iter: self.iter(),
            needle,
        }
    }
}

/// Lazy iterator over [`MapEntry`] rows in a [`ProcMaps`] document.
#[derive(Debug, Clone)]
pub struct ProcMapsIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for ProcMapsIter<'a> {
    type Item = Result<MapEntry<'a>, ProcMapsError>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        Some(parse_row(line))
    }
}

/// Filtered iterator yielding mappings whose pathname contains a substring.
#[derive(Debug, Clone)]
pub struct PathFilterIter<'a, 'm> {
    iter: ProcMapsIter<'a>,
    needle: &'m str,
}

impl<'a> Iterator for PathFilterIter<'a, '_> {
    type Item = Result<MapEntry<'a>, ProcMapsError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) => {
                    if let Some(path) = entry.pathname
                        && path.contains(self.needle)
                    {
                        return Some(Ok(entry));
                    }
                }
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

/// A parsed `/proc/<pid>/maps` row borrowing the optional pathname from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapEntry<'a> {
    /// Start virtual address (inclusive).
    pub start: u64,
    /// End virtual address (exclusive).
    pub end: u64,
    /// Mapping permissions.
    pub perms: Perms,
    /// Byte offset into the backing file.
    pub offset: u64,
    /// Backing device major number (parsed as hexadecimal).
    pub dev_major: u32,
    /// Backing device minor number (parsed as hexadecimal).
    pub dev_minor: u32,
    /// Backing inode number.
    pub inode: u64,
    /// Optional pathname or pseudo-path (e.g., `[heap]`, `[stack]`, `[vdso]`).
    pub pathname: Option<&'a str>,
}

impl MapEntry<'_> {
    /// Computes the mapping length (`end - start`) using checked arithmetic.
    pub fn len_bytes(&self) -> Option<u64> {
        self.end.checked_sub(self.start)
    }

    /// Returns `true` if `addr` lies in the half-open range `[start, end)`.
    pub fn contains_addr(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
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

fn next_field<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        *rest = "";
        return None;
    }
    match trimmed.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((tok, after)) => {
            *rest = after;
            Some(tok)
        }
        None => {
            *rest = "";
            Some(trimmed)
        }
    }
}

fn parse_hex_u64(raw: &str) -> Option<u64> {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if stripped.is_empty() {
        return None;
    }
    u64::from_str_radix(stripped, 16).ok()
}

fn parse_perms(raw: &str) -> Option<Perms> {
    let mut chars = raw.chars();
    let r = chars.next()?;
    let w = chars.next()?;
    let x = chars.next()?;
    let s = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    let read = match r {
        'r' => true,
        '-' => false,
        _ => return None,
    };
    let write = match w {
        'w' => true,
        '-' => false,
        _ => return None,
    };
    let execute = match x {
        'x' => true,
        '-' => false,
        _ => return None,
    };
    let shared = match s {
        's' => true,
        'p' => false,
        _ => return None,
    };
    Some(Perms {
        read,
        write,
        execute,
        shared,
    })
}

fn parse_row(line: &str) -> Result<MapEntry<'_>, ProcMapsError> {
    let mut rest = line;

    let range_tok = next_field(&mut rest).ok_or(ProcMapsError::InvalidRange)?;
    let (start_raw, end_raw) = range_tok
        .split_once('-')
        .ok_or(ProcMapsError::InvalidRange)?;
    let start = parse_hex_u64(start_raw).ok_or(ProcMapsError::InvalidRange)?;
    let end = parse_hex_u64(end_raw).ok_or(ProcMapsError::InvalidRange)?;
    if end < start {
        return Err(ProcMapsError::InvalidRange);
    }

    let perms_tok = next_field(&mut rest).ok_or(ProcMapsError::InvalidPerms)?;
    let perms = parse_perms(perms_tok).ok_or(ProcMapsError::InvalidPerms)?;

    let offset_tok = next_field(&mut rest).ok_or(ProcMapsError::InvalidOffset)?;
    let offset = parse_hex_u64(offset_tok).ok_or(ProcMapsError::InvalidOffset)?;

    let dev_tok = next_field(&mut rest).ok_or(ProcMapsError::InvalidDevice)?;
    let (maj_raw, min_raw) = dev_tok.split_once(':').ok_or(ProcMapsError::InvalidDevice)?;
    let dev_major = u32::from_str_radix(maj_raw, 16).map_err(|_| ProcMapsError::InvalidDevice)?;
    let dev_minor = u32::from_str_radix(min_raw, 16).map_err(|_| ProcMapsError::InvalidDevice)?;

    let inode_tok = next_field(&mut rest).ok_or(ProcMapsError::InvalidInode)?;
    let inode = inode_tok
        .parse::<u64>()
        .map_err(|_| ProcMapsError::InvalidInode)?;

    let path_trimmed = rest.trim();
    let pathname = if path_trimmed.is_empty() {
        None
    } else {
        Some(path_trimmed)
    };

    Ok(MapEntry {
        start,
        end,
        perms,
        offset,
        dev_major,
        dev_minor,
        inode,
        pathname,
    })
}