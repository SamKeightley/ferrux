//! Deterministic, zero-allocation Linux NVMe-oF controller Persistent Event Log (PEL) table parser.
//!
//! Parses fixed-capacity tables (up to [`MAX_ENTRIES`] rows) containing:
//! `ctrl_id total_events seq_num log_bytes context_active state`
//! with an optional first-line header:
//! `Ctrl  TotalEvents  SeqNum  LogBytes  CtxActive  State`

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of PEL entries stored in a single [`NvmeCtrlPelTable`].
pub const MAX_ENTRIES: usize = 64;

const COLUMN_COUNT: usize = 6;

/// A single parsed NVMe-oF controller Persistent Event Log (PEL) entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeCtrlPelEntry<'a> {
    /// NVMe controller identifier.
    pub ctrl_id: u16,
    /// Total number of persistent events recorded.
    pub total_events: u32,
    /// Latest persistent event sequence number.
    pub seq_num: u32,
    /// Persistent event log size in bytes.
    pub log_bytes: u64,
    /// Whether the persistent event log reporting context is active.
    pub context_active: bool,
    /// Persistent event log state label (borrowed from input).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeCtrlPelEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlPelTable<'a> {
    entries: [NvmeCtrlPelEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> NvmeCtrlPelTable<'a> {
    /// Creates an empty [`NvmeCtrlPelTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [NvmeCtrlPelEntry {
                ctrl_id: 0,
                total_events: 0,
                seq_num: 0,
                log_bytes: 0,
                context_active: false,
                state: "",
            }; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a Linux NVMe-oF controller Persistent Event Log table from text.
    ///
    /// Accepts an optional first-line header (`Ctrl  TotalEvents  SeqNum  LogBytes  CtxActive  State`),
    /// tolerates blank lines and CRLF line endings, strictly parses booleans (`true`/`1`/`yes`
    /// and `false`/`0`/`no`, ASCII case-insensitive), rejects duplicate or misplaced headers
    /// and malformed rows with [`Errno::Einval`], and rejects inputs exceeding [`MAX_ENTRIES`]
    /// rows with [`Errno::Eoverflow`].
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] on malformed rows, invalid numeric or boolean fields, empty
    /// state fields, or duplicate/misplaced header lines. Returns [`Errno::Eoverflow`] when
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
    pub fn as_slice(&self) -> &[NvmeCtrlPelEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&NvmeCtrlPelEntry<'a>> {
        self.as_slice().get(index)
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeCtrlPelEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `ctrl_id`, if any.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeCtrlPelEntry<'a>> {
        self.as_slice()
            .iter()
            .find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry matching `context_active`, if any.
    #[must_use]
    pub fn find_by_context_active(&self, context_active: bool) -> Option<&NvmeCtrlPelEntry<'a>> {
        self.as_slice()
            .iter()
            .find(|entry| entry.context_active == context_active)
    }

    /// Returns the first entry matching `state`, if any.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeCtrlPelEntry<'a>> {
        self.as_slice().iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.ctrl_id == ctrl_id)
            .count()
    }

    /// Counts entries matching `context_active`.
    #[must_use]
    pub fn count_by_context_active(&self, context_active: bool) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.context_active == context_active)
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

impl Default for NvmeCtrlPelTable<'_> {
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
    c0.eq_ignore_ascii_case("Ctrl")
        && c1.eq_ignore_ascii_case("TotalEvents")
        && c2.eq_ignore_ascii_case("SeqNum")
        && c3.eq_ignore_ascii_case("LogBytes")
        && c4.eq_ignore_ascii_case("CtxActive")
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

fn parse_entry<'a>(cols: &[&'a str; COLUMN_COUNT]) -> Result<NvmeCtrlPelEntry<'a>, Errno> {
    let [
        ctrl_raw,
        total_events_raw,
        seq_num_raw,
        log_bytes_raw,
        ctx_active_raw,
        state_raw,
    ] = *cols;

    let ctrl_id = ctrl_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let total_events = total_events_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let seq_num = seq_num_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let log_bytes = log_bytes_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let context_active = parse_bool(ctx_active_raw)?;

    if state_raw.is_empty() {
        return Err(Errno::Einval);
    }

    Ok(NvmeCtrlPelEntry {
        ctrl_id,
        total_events,
        seq_num,
        log_bytes,
        context_active,
        state: state_raw,
    })
}