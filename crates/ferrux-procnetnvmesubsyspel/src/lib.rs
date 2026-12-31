//! Deterministic, zero-allocation Linux NVMe-oF subsystem Persistent Event Log (PEL) policy table parser.
//!
//! Parses fixed-capacity tables (up to [`MAX_ENTRIES`] rows) containing:
//! `subnqn ctrl_id supported max_bytes event_mask state`
//! with an optional first-line header:
//! `SubNQN  Ctrl  Supported  MaxBytes  EventMask  State`

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of PEL policy entries stored in a single [`NvmeSubsysPelTable`].
pub const MAX_ENTRIES: usize = 64;

const COLUMN_COUNT: usize = 6;

/// A single parsed NVMe-oF subsystem Persistent Event Log (PEL) policy entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeSubsysPelEntry<'a> {
    /// NVMe subsystem NQN (borrowed from input).
    pub subnqn: &'a str,
    /// NVMe controller identifier.
    pub ctrl_id: u16,
    /// Whether persistent event logging is supported.
    pub supported: bool,
    /// Maximum persistent event log size in bytes.
    pub max_bytes: u64,
    /// Bitmask of enabled persistent event types.
    pub event_mask: u32,
    /// Persistent event log policy state label (borrowed from input).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeSubsysPelEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysPelTable<'a> {
    entries: [NvmeSubsysPelEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> NvmeSubsysPelTable<'a> {
    /// Creates an empty [`NvmeSubsysPelTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [NvmeSubsysPelEntry {
                subnqn: "",
                ctrl_id: 0,
                supported: false,
                max_bytes: 0,
                event_mask: 0,
                state: "",
            }; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a Linux NVMe-oF subsystem Persistent Event Log policy table from text.
    ///
    /// Accepts an optional first-line header (`SubNQN  Ctrl  Supported  MaxBytes  EventMask  State`),
    /// tolerates blank lines and CRLF line endings, strictly parses booleans (`true`/`1`/`yes`
    /// and `false`/`0`/`no`, ASCII case-insensitive), rejects duplicate or misplaced headers
    /// and malformed rows with [`Errno::Einval`], and rejects inputs exceeding [`MAX_ENTRIES`]
    /// rows with [`Errno::Eoverflow`].
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] on malformed rows, invalid numeric or boolean fields, empty
    /// string fields, or duplicate/misplaced header lines. Returns [`Errno::Eoverflow`] when
    /// more than [`MAX_ENTRIES`] data rows are present.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut table = Self::new();
        let mut seen_non_empty = false;

        for raw_line in input.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            let cols = split_exact_columns(line)?;

            if is_header(&cols) {
                if seen_non_empty {
                    return Err(Errno::Einval);
                }
                seen_non_empty = true;
                continue;
            }

            seen_non_empty = true;

            let entry = parse_entry(&cols)?;
            let Some(slot) = table.entries.get_mut(table.len) else {
                return Err(Errno::Eoverflow);
            };
            *slot = entry;
            table.len = table.len.checked_add(1).ok_or(Errno::Eoverflow)?;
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
    pub fn as_slice(&self) -> &[NvmeSubsysPelEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&NvmeSubsysPelEntry<'a>> {
        self.as_slice().get(index)
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeSubsysPelEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `subnqn`, if any.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&NvmeSubsysPelEntry<'a>> {
        self.as_slice().iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Returns the first entry matching `ctrl_id`, if any.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeSubsysPelEntry<'a>> {
        self.as_slice()
            .iter()
            .find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry matching `state`, if any.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeSubsysPelEntry<'a>> {
        self.as_slice().iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.subnqn == subnqn)
            .count()
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.ctrl_id == ctrl_id)
            .count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.state == state)
            .count()
    }
}

impl Default for NvmeSubsysPelTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

fn split_exact_columns(line: &str) -> Result<[&str; COLUMN_COUNT], Errno> {
    let mut cols = [""; COLUMN_COUNT];
    let mut iter = line.split_ascii_whitespace();

    for slot in &mut cols {
        let Some(token) = iter.next() else {
            return Err(Errno::Einval);
        };
        *slot = token;
    }

    if iter.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(cols)
}

fn is_header(cols: &[&str; COLUMN_COUNT]) -> bool {
    let [c0, c1, c2, c3, c4, c5] = *cols;
    c0.eq_ignore_ascii_case("SubNQN")
        && c1.eq_ignore_ascii_case("Ctrl")
        && c2.eq_ignore_ascii_case("Supported")
        && c3.eq_ignore_ascii_case("MaxBytes")
        && c4.eq_ignore_ascii_case("EventMask")
        && c5.eq_ignore_ascii_case("State")
}

fn parse_bool(raw: &str) -> Result<bool, Errno> {
    if raw.eq_ignore_ascii_case("true") || raw == "1" || raw.eq_ignore_ascii_case("yes") {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("false") || raw == "0" || raw.eq_ignore_ascii_case("no") {
        Ok(false)
    } else {
        Err(Errno::Einval)
    }
}

fn parse_u32_auto(raw: &str) -> Result<u32, Errno> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if hex.is_empty() {
            return Err(Errno::Einval);
        }
        u32::from_str_radix(hex, 16).map_err(|_| Errno::Einval)
    } else {
        raw.parse::<u32>().map_err(|_| Errno::Einval)
    }
}

fn parse_entry<'a>(cols: &[&'a str; COLUMN_COUNT]) -> Result<NvmeSubsysPelEntry<'a>, Errno> {
    let [
        subnqn_raw,
        ctrl_raw,
        supported_raw,
        max_bytes_raw,
        event_mask_raw,
        state_raw,
    ] = *cols;

    if subnqn_raw.is_empty() || state_raw.is_empty() {
        return Err(Errno::Einval);
    }

    let ctrl_id = ctrl_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let supported = parse_bool(supported_raw)?;
    let max_bytes = max_bytes_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let event_mask = parse_u32_auto(event_mask_raw)?;

    Ok(NvmeSubsysPelEntry {
        subnqn: subnqn_raw,
        ctrl_id,
        supported,
        max_bytes,
        event_mask,
        state: state_raw,
    })
}
