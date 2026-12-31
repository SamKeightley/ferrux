#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF port-to-TLS PSK listener configuration table parser and lookup crate.
//!
//! Parses lines of the form:
//! `port_id trtype tls_version cipher_suite psk_key_ring state`
//! with an optional header line:
//! `Port  TrType  TLSVer  Cipher  KeyRing  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF port-to-TLS PSK listener configuration entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortTlsEntry<'a> {
    /// NVMe-oF target port identifier (`u16`).
    pub port_id: u16,
    /// Transport type string (e.g. `tcp`).
    pub trtype: &'a str,
    /// TLS protocol version string (e.g. `tls1.3`).
    pub tls_version: &'a str,
    /// Negotiated/configured TLS cipher suite string (e.g. `TLS_AES_256_GCM_SHA384`).
    pub cipher_suite: &'a str,
    /// PSK keyring identifier string (e.g. `.nvme`).
    pub psk_key_ring: &'a str,
    /// Listener TLS state string (e.g. `enabled`, `disabled`, `pending`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF port TLS table header.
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
            Some("Port"),
            Some("TrType"),
            Some("TLSVer"),
            Some("Cipher"),
            Some("KeyRing"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmePortTlsEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid `port_id`) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmePortTlsEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let port_raw = fields.next().ok_or(Errno::Einval)?;
    let trtype = fields.next().ok_or(Errno::Einval)?;
    let tls_version = fields.next().ok_or(Errno::Einval)?;
    let cipher_suite = fields.next().ok_or(Errno::Einval)?;
    let psk_key_ring = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_raw.parse::<u16>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmePortTlsEntry {
        port_id,
        trtype,
        tls_version,
        cipher_suite,
        psk_key_ring,
        state,
    }))
}

/// Parses a full NVMe-oF port-to-TLS PSK listener table into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmePortTlsEntry<'a>]) -> Result<usize, Errno> {
    let mut count: usize = 0;
    for line in input.lines() {
        if let Some(entry) = parse_line(line)? {
            let slot = out.get_mut(count).ok_or(Errno::Enomem)?;
            *slot = entry;
            count = count.checked_add(1).ok_or(Errno::Enomem)?;
        }
    }
    Ok(count)
}

/// Returns the first entry matching `port_id`, if present.
pub fn find_by_port_id<'a>(
    entries: &'a [NvmePortTlsEntry<'a>],
    port_id: u16,
) -> Option<&'a NvmePortTlsEntry<'a>> {
    entries.iter().find(|entry| entry.port_id == port_id)
}

/// Returns the first entry matching `tls_version`, if present.
pub fn find_by_tls_version<'a>(
    entries: &'a [NvmePortTlsEntry<'a>],
    tls_version: &str,
) -> Option<&'a NvmePortTlsEntry<'a>> {
    entries
        .iter()
        .find(|entry| entry.tls_version == tls_version)
}

/// Returns the first entry matching `cipher_suite`, if present.
pub fn find_by_cipher_suite<'a>(
    entries: &'a [NvmePortTlsEntry<'a>],
    cipher_suite: &str,
) -> Option<&'a NvmePortTlsEntry<'a>> {
    entries
        .iter()
        .find(|entry| entry.cipher_suite == cipher_suite)
}

/// Counts entries matching `port_id`.
pub fn count_by_port_id(entries: &[NvmePortTlsEntry<'_>], port_id: u16) -> usize {
    entries
        .iter()
        .filter(|entry| entry.port_id == port_id)
        .count()
}

/// Counts entries matching `tls_version`.
pub fn count_by_tls_version(entries: &[NvmePortTlsEntry<'_>], tls_version: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.tls_version == tls_version)
        .count()
}

/// Counts entries matching `cipher_suite`.
pub fn count_by_cipher_suite(entries: &[NvmePortTlsEntry<'_>], cipher_suite: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.cipher_suite == cipher_suite)
        .count()
}
