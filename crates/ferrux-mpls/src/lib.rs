#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation RFC 3032 MPLS Label Stack Entry (LSE) codec.

use ferrux_types::Errno;

/// Length of a single MPLS Label Stack Entry in bytes.
pub const MPLS_ENTRY_LEN: usize = 4;

/// Maximum valid 20-bit MPLS label value.
pub const MAX_LABEL: u32 = 0x000F_FFFF;

/// Maximum valid 3-bit Traffic Class (TC) value.
pub const MAX_TC: u8 = 7;

/// Maximum label stack depth accepted by `parse_stack` and `encode_stack`.
pub const MAX_STACK_DEPTH: usize = 16;

/// Reserved label: IPv4 Explicit NULL Label (RFC 3032).
pub const LABEL_IPV4_EXPLICIT_NULL: u32 = 0;

/// Reserved label: Router Alert Label (RFC 3032).
pub const LABEL_ROUTER_ALERT: u32 = 1;

/// Reserved label: IPv6 Explicit NULL Label (RFC 3032).
pub const LABEL_IPV6_EXPLICIT_NULL: u32 = 2;

/// Reserved label: Implicit NULL Label (RFC 3032).
pub const LABEL_IMPLICIT_NULL: u32 = 3;

/// Decoded 4-byte RFC 3032 MPLS Label Stack Entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MplsLabel {
    /// 20-bit label value (`0..=0x000F_FFFF`).
    pub label: u32,
    /// 3-bit Traffic Class field (`0..=7`).
    pub tc: u8,
    /// Bottom-of-Stack (S) flag.
    pub bottom_of_stack: bool,
    /// 8-bit Time-to-Live field.
    pub ttl: u8,
}

impl MplsLabel {
    /// Decodes a 4-byte big-endian MPLS Label Stack Entry.
    #[must_use]
    pub const fn decode(bytes: [u8; 4]) -> Self {
        let word = u32::from_be_bytes(bytes);
        let label = word >> 12;
        let tc = ((word >> 9) & 0x07) as u8;
        let bottom_of_stack = ((word >> 8) & 0x01) != 0;
        let ttl = (word & 0xFF) as u8;
        Self {
            label,
            tc,
            bottom_of_stack,
            ttl,
        }
    }

    /// Encodes this label entry into 4 big-endian bytes.
    ///
    /// Returns `Err(Errno::Einval)` if `label > MAX_LABEL` or `tc > MAX_TC`.
    pub const fn encode(self) -> Result<[u8; 4], Errno> {
        if self.label > MAX_LABEL || self.tc > MAX_TC {
            return Err(Errno::Einval);
        }
        let bos = if self.bottom_of_stack { 1u32 << 8 } else { 0 };
        let word = (self.label << 12) | ((self.tc as u32) << 9) | bos | (self.ttl as u32);
        Ok(word.to_be_bytes())
    }
}

/// Parses an MPLS label stack from `packet` into `out_labels` until the
/// Bottom-of-Stack (S) bit is set.
///
/// Enforces `MAX_STACK_DEPTH` and `out_labels.len()`. Returns
/// `(label_count, payload)` on success, `Err(Errno::Enomem)` if `out_labels`
/// is too small, or `Err(Errno::Einval)` on truncation, missing BOS, or
/// exceeding `MAX_STACK_DEPTH`.
pub fn parse_stack<'a>(
    packet: &'a [u8],
    out_labels: &mut [MplsLabel],
) -> Result<(usize, &'a [u8]), Errno> {
    let mut rest = packet;
    let mut count = 0usize;

    while count < MAX_STACK_DEPTH {
        let raw = rest.get(..MPLS_ENTRY_LEN).ok_or(Errno::Einval)?;
        let (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) =
            (raw.first(), raw.get(1), raw.get(2), raw.get(3))
        else {
            return Err(Errno::Einval);
        };
        let entry = MplsLabel::decode([b0, b1, b2, b3]);
        let slot = out_labels.get_mut(count).ok_or(Errno::Enomem)?;
        *slot = entry;

        count = count.checked_add(1).ok_or(Errno::Einval)?;
        rest = rest.get(MPLS_ENTRY_LEN..).ok_or(Errno::Einval)?;

        if entry.bottom_of_stack {
            return Ok((count, rest));
        }
    }

    Err(Errno::Einval)
}

/// Encodes a non-empty MPLS label stack followed by `payload` into `out`.
///
/// Validates `1 <= labels.len() <= MAX_STACK_DEPTH` and each entry's `label`
/// and `tc` bounds. Ensures only the final emitted entry has
/// `bottom_of_stack == true`. Returns total bytes written, or
/// `Err(Errno::Enomem)` if `out` is too small.
pub fn encode_stack(
    labels: &[MplsLabel],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    if labels.is_empty() || labels.len() > MAX_STACK_DEPTH {
        return Err(Errno::Einval);
    }

    let last_idx = labels.len().checked_sub(1).ok_or(Errno::Einval)?;
    let hdr_bytes = labels
        .len()
        .checked_mul(MPLS_ENTRY_LEN)
        .ok_or(Errno::Enomem)?;
    let total = hdr_bytes.checked_add(payload.len()).ok_or(Errno::Enomem)?;

    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(stack_dst) = dst.get_mut(..hdr_bytes) {
        for (idx, (slot, &entry)) in stack_dst
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(labels.iter())
            .enumerate()
        {
            let normalized = MplsLabel {
                label: entry.label,
                tc: entry.tc,
                bottom_of_stack: idx == last_idx,
                ttl: entry.ttl,
            };
            *slot = normalized.encode()?;
        }
    }

    if let Some(payload_dst) = dst.get_mut(hdr_bytes..total) {
        payload_dst.copy_from_slice(payload);
    }

    Ok(total)
}
