//! Zero-allocation parser and lookup table for Linux NVMe-oF subsystem-level
//! Sanitize capability and policy tables.
//!
//! Each data row has six whitespace-separated fields:
//!
//! ```text
//! subnqn nsid supported no_dealloc allow_crypto_erase state
//! ```
//!
//! An optional header line
//! `SubNQN  Nsid  Supported  NoDealloc  CryptoErase  State` is accepted only as
//! the first non-empty line. Duplicate or misplaced header lines are rejected
//! with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`NvmeSubsysSanitizeTable`].
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF subsystem-level Sanitize capability and policy entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeSubsysSanitizeEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Namespace identifier (`nsid`).
    pub nsid: u32,
    /// Whether Sanitize operations are supported (`supported`).
    pub supported: bool,
    /// Whether no-deallocate after sanitize is enabled (`no_dealloc`).
    pub no_dealloc: bool,
    /// Whether cryptographic erase is permitted (`allow_crypto_erase`).
    pub allow_crypto_erase: bool,
    /// Policy state (for example `active`, `restricted`, or `disabled`).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeSubsysSanitizeEntry`] rows
/// borrowed directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysSanitizeTable<'a> {
    entries: [NvmeSubsysSanitizeEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl Default for NvmeSubsysSanitizeTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> NvmeSubsysSanitizeTable<'a> {
    /// Creates an empty [`NvmeSubsysSanitizeTable`].
    #[must_use]
    pub const fn new() -> Self {
        const EMPTY: NvmeSubsysSanitizeEntry<'static> = NvmeSubsysSanitizeEntry {
            subnqn: "",
            nsid: 0,
            supported: false,
            no_dealloc: false,
            allow_crypto_erase: false,
            state: "",
        };
        Self {
            entries: [EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a complete table from `input`.
    ///
    /// Tolerates blank lines and `\r\n` line endings. Accepts the header line
    /// `SubNQN  Nsid  Supported  NoDealloc  CryptoErase  State` only as the
    /// first non-empty line.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] for malformed rows, invalid `nsid` integers,
    /// non-boolean flag tokens (accepted: `true`/`1`/`yes` and
    /// `false`/`0`/`no`), extra columns, or duplicate/misplaced header lines.
    /// Returns [`Errno::Eoverflow`] when more than [`MAX_ENTRIES`] data rows
    /// appear.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut table = Self::new();
        let mut saw_non_empty = false;

        for raw_line in input.split('\n') {
            let line = raw_line.trim_end_matches('\r').trim();
            if line.is_empty() {
                continue;
            }

            if is_header_line(line) {
                if saw_non_empty {
                    return Err(Errno::Einval);
                }
                saw_non_empty = true;
                continue;
            }

            saw_non_empty = true;
            let entry = parse_entry(line)?;
            table.push(entry)?;
        }

        Ok(table)
    }

    /// Returns the number of parsed entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the table contains no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the parsed entries as a slice.
    #[must_use]
    pub fn entries(&self) -> &[NvmeSubsysSanitizeEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeSubsysSanitizeEntry<'a>> {
        self.entries().iter()
    }

    /// Returns the first entry whose `subnqn` matches exactly.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&NvmeSubsysSanitizeEntry<'a>> {
        self.entries().iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Returns the first entry whose `nsid` matches.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<&NvmeSubsysSanitizeEntry<'a>> {
        self.entries().iter().find(|entry| entry.nsid == nsid)
    }

    /// Returns the first entry whose `state` matches exactly.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeSubsysSanitizeEntry<'a>> {
        self.entries().iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.subnqn == subnqn {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Counts entries matching `nsid`.
    #[must_use]
    pub fn count_by_nsid(&self, nsid: u32) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.nsid == nsid {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.state == state {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn push(&mut self, entry: NvmeSubsysSanitizeEntry<'a>) -> Result<(), Errno> {
        let next_len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = entry;
        self.len = next_len;
        Ok(())
    }
}

fn is_header_line(line: &str) -> bool {
    let mut fields = line.split_ascii_whitespace();
    matches!(
        (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ),
        (
            Some("SubNQN"),
            Some("Nsid"),
            Some("Supported"),
            Some("NoDealloc"),
            Some("CryptoErase"),
            Some("State"),
            None,
        )
    )
}

fn parse_entry(line: &str) -> Result<NvmeSubsysSanitizeEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_str = fields.next().ok_or(Errno::Einval)?;
    let supported_str = fields.next().ok_or(Errno::Einval)?;
    let no_dealloc_str = fields.next().ok_or(Errno::Einval)?;
    let allow_crypto_erase_str = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = parse_u32(nsid_str)?;
    let supported = parse_bool(supported_str)?;
    let no_dealloc = parse_bool(no_dealloc_str)?;
    let allow_crypto_erase = parse_bool(allow_crypto_erase_str)?;

    Ok(NvmeSubsysSanitizeEntry {
        subnqn,
        nsid,
        supported,
        no_dealloc,
        allow_crypto_erase,
        state,
    })
}

fn parse_u32(token: &str) -> Result<u32, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u32>().map_err(|_| Errno::Einval)
}

fn parse_bool(token: &str) -> Result<bool, Errno> {
    match token {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(Errno::Einval),
    }
}
