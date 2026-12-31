//! Deterministic, zero-allocation Linux NVMe-oF controller Telemetry log table parser.
//!
//! Parses fixed-capacity tables (up to [`MAX_ENTRIES`] rows) containing:
//! `ctrl_id log_id generation area_bytes errors state`
//! with an optional first-line header:
//! `Ctrl  LogId  Gen  AreaBytes  Errors  State`

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of telemetry log entries stored in a single [`NvmeCtrlTelemetryTable`].
pub const MAX_ENTRIES: usize = 64;

const COLUMN_COUNT: usize = 6;

/// A single parsed NVMe-oF controller telemetry log entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeCtrlTelemetryEntry<'a> {
    /// NVMe controller identifier.
    pub ctrl_id: u16,
    /// Telemetry log page identifier.
    pub log_id: u8,
    /// Telemetry data generation number.
    pub generation: u32,
    /// Telemetry data area size in bytes.
    pub area_bytes: u64,
    /// Telemetry error counter.
    pub errors: u64,
    /// Telemetry log state label (borrowed from input).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeCtrlTelemetryEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlTelemetryTable<'a> {
    entries: [NvmeCtrlTelemetryEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> NvmeCtrlTelemetryTable<'a> {
    /// Creates an empty [`NvmeCtrlTelemetryTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [NvmeCtrlTelemetryEntry {
                ctrl_id: 0,
                log_id: 0,
                generation: 0,
                area_bytes: 0,
                errors: 0,
                state: "",
            }; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a Linux NVMe-oF controller telemetry log table from text.
    ///
    /// Accepts an optional first-line header (`Ctrl  LogId  Gen  AreaBytes  Errors  State`),
    /// tolerates blank lines and CRLF line endings, rejects duplicate or misplaced headers
    /// and malformed rows with [`Errno::Einval`], and rejects inputs exceeding [`MAX_ENTRIES`]
    /// rows with [`Errno::Eoverflow`].
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] on malformed rows, invalid numeric fields, empty state fields,
    /// or duplicate/misplaced header lines. Returns [`Errno::Eoverflow`] when more than
    /// [`MAX_ENTRIES`] data rows are present.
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
    pub fn as_slice(&self) -> &[NvmeCtrlTelemetryEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&NvmeCtrlTelemetryEntry<'a>> {
        self.as_slice().get(index)
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeCtrlTelemetryEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `ctrl_id`, if any.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeCtrlTelemetryEntry<'a>> {
        self.as_slice()
            .iter()
            .find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry matching `log_id`, if any.
    #[must_use]
    pub fn find_by_log_id(&self, log_id: u8) -> Option<&NvmeCtrlTelemetryEntry<'a>> {
        self.as_slice().iter().find(|entry| entry.log_id == log_id)
    }

    /// Returns the first entry matching `state`, if any.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeCtrlTelemetryEntry<'a>> {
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

    /// Counts entries matching `log_id`.
    #[must_use]
    pub fn count_by_log_id(&self, log_id: u8) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.log_id == log_id)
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

impl Default for NvmeCtrlTelemetryTable<'_> {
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
        && c1.eq_ignore_ascii_case("LogId")
        && c2.eq_ignore_ascii_case("Gen")
        && c3.eq_ignore_ascii_case("AreaBytes")
        && c4.eq_ignore_ascii_case("Errors")
        && c5.eq_ignore_ascii_case("State")
}

fn parse_entry<'a>(cols: &[&'a str; COLUMN_COUNT]) -> Result<NvmeCtrlTelemetryEntry<'a>, Errno> {
    let [
        ctrl_raw,
        log_id_raw,
        gen_raw,
        area_raw,
        errors_raw,
        state_raw,
    ] = *cols;

    let ctrl_id = ctrl_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let log_id = log_id_raw.parse::<u8>().map_err(|_| Errno::Einval)?;
    let generation = gen_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let area_bytes = area_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let errors = errors_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    if state_raw.is_empty() {
        return Err(Errno::Einval);
    }

    Ok(NvmeCtrlTelemetryEntry {
        ctrl_id,
        log_id,
        generation,
        area_bytes,
        errors,
        state: state_raw,
    })
}
