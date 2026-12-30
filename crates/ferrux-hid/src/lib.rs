// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation USB HID 1.11 report descriptor item parser
//! for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`decode_short_item`]: decodes a single short item (0/1/2/4-byte
//!   little-endian payload) into [`HidShortItem`] with strict truncation checks.
//! - [`parse_report_descriptor`]: parses a full report descriptor with a
//!   bounded collection-depth stack (`HID_MAX_COLLECTION_DEPTH`), rejecting
//!   unmatched `EndCollection`, unclosed `Collection`, and truncated items.
//! - [`HidDescriptorSummary::hash_state`]: deterministic 64-bit FNV-1a digest
//!   over the parsed descriptor summary and item sequence.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum permitted nesting depth for HID `Collection` items.
pub const HID_MAX_COLLECTION_DEPTH: usize = 8;
/// Prefix byte reserved by USB HID 1.11 for long items (rejected as unsupported).
pub const HID_LONG_ITEM_PREFIX: u8 = 0xFE;

/// USB HID short-item type (`bType`, bits `3..=2` of the prefix byte).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum HidItemType {
    /// Main item (`bType == 0`).
    Main,
    /// Global item (`bType == 1`).
    Global,
    /// Local item (`bType == 2`).
    Local,
    /// Reserved item type (`bType == 3`).
    Reserved,
}

impl HidItemType {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Main,
            1 => Self::Global,
            2 => Self::Local,
            _ => Self::Reserved,
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::Main => 0,
            Self::Global => 1,
            Self::Local => 2,
            Self::Reserved => 3,
        }
    }
}

/// Decoded USB HID short-item tag (`bTag`, bits `7..=4` of the prefix byte).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum HidTag {
    /// Main: `Input` (`0x8`).
    Input,
    /// Main: `Output` (`0x9`).
    Output,
    /// Main: `Collection` (`0xA`).
    Collection,
    /// Main: `Feature` (`0xB`).
    Feature,
    /// Main: `EndCollection` (`0xC`).
    EndCollection,
    /// Global: `UsagePage` (`0x0`).
    UsagePage,
    /// Global: `LogicalMin` (`0x1`).
    LogicalMin,
    /// Global: `LogicalMax` (`0x2`).
    LogicalMax,
    /// Global: `ReportSize` (`0x7`).
    ReportSize,
    /// Global: `ReportId` (`0x8`).
    ReportId,
    /// Global: `ReportCount` (`0x9`).
    ReportCount,
    /// Local: `Usage` (`0x0`).
    Usage,
    /// Any other valid short-item tag.
    Unknown { item_type: HidItemType, tag: u8 },
}

impl HidTag {
    const fn decode(item_type: HidItemType, raw_tag: u8) -> Self {
        match (item_type, raw_tag) {
            (HidItemType::Main, 0x8) => Self::Input,
            (HidItemType::Main, 0x9) => Self::Output,
            (HidItemType::Main, 0xA) => Self::Collection,
            (HidItemType::Main, 0xB) => Self::Feature,
            (HidItemType::Main, 0xC) => Self::EndCollection,
            (HidItemType::Global, 0x0) => Self::UsagePage,
            (HidItemType::Global, 0x1) => Self::LogicalMin,
            (HidItemType::Global, 0x2) => Self::LogicalMax,
            (HidItemType::Global, 0x7) => Self::ReportSize,
            (HidItemType::Global, 0x8) => Self::ReportId,
            (HidItemType::Global, 0x9) => Self::ReportCount,
            (HidItemType::Local, 0x0) => Self::Usage,
            _ => Self::Unknown {
                item_type,
                tag: raw_tag,
            },
        }
    }
}

/// A single decoded USB HID short item.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct HidShortItem {
    /// Item type (`Main`, `Global`, `Local`, or `Reserved`).
    pub item_type: HidItemType,
    /// Decoded semantic tag.
    pub tag: HidTag,
    /// Raw 4-bit `bTag` value (`0..=15`).
    pub raw_tag: u8,
    /// Payload length in bytes (`0`, `1`, `2`, or `4`).
    pub data_len: u8,
    /// Little-endian payload zero-extended into `u32`.
    pub data: u32,
}

impl HidShortItem {
    /// Returns `data` sign-extended according to `data_len` (`0`, `1`, `2`, or `4` bytes).
    #[must_use]
    pub const fn data_signed(self) -> i32 {
        match self.data_len {
            0 => 0,
            1 => (self.data as u8) as i8 as i32,
            2 => (self.data as u16) as i16 as i32,
            _ => self.data as i32,
        }
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.item_type.code()));
        hasher.write_u32(u32::from(self.raw_tag));
        hasher.write_u32(u32::from(self.data_len));
        hasher.write_u32(self.data);
    }
}

/// Decodes a single HID short item from the front of `bytes`.
///
/// Returns `(item, bytes_consumed)`. Rejects empty slices, long-item prefix
/// `0xFE`, and truncated payloads with [`Errno::Einval`].
pub fn decode_short_item(bytes: &[u8]) -> Result<(HidShortItem, usize), Errno> {
    let prefix = *bytes.first().ok_or(Errno::Einval)?;
    if prefix == HID_LONG_ITEM_PREFIX {
        return Err(Errno::Einval);
    }
    let size_code = prefix & 0x03;
    let data_len: u8 = if size_code == 3 { 4 } else { size_code };
    let total_len = 1usize.checked_add(usize::from(data_len)).ok_or(Errno::Einval)?;
    if bytes.len() < total_len {
        return Err(Errno::Einval);
    }
    let item_type = HidItemType::from_bits(prefix.wrapping_shr(2));
    let raw_tag = prefix.wrapping_shr(4) & 0x0F;
    let tag = HidTag::decode(item_type, raw_tag);

    let mut data = 0u32;
    let payload = bytes.get(1..total_len).ok_or(Errno::Einval)?;
    for (idx, &b) in payload.iter().enumerate() {
        let shift = u32::try_from(idx).map_err(|_| Errno::Einval)?.saturating_mul(8);
        data |= u32::from(b).wrapping_shl(shift);
    }

    Ok((
        HidShortItem {
            item_type,
            tag,
            raw_tag,
            data_len,
            data,
        },
        total_len,
    ))
}

/// Deterministic summary produced by [`parse_report_descriptor`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct HidDescriptorSummary {
    /// Total number of short items decoded.
    pub item_count: usize,
    /// Number of `Input` main items.
    pub input_count: usize,
    /// Number of `Output` main items.
    pub output_count: usize,
    /// Number of `Feature` main items.
    pub feature_count: usize,
    /// Number of `Collection` main items opened (and matched by `EndCollection`).
    pub collection_count: usize,
    /// Maximum nested collection depth observed.
    pub max_collection_depth: usize,
    /// Whether any `ReportId` global item was encountered.
    pub has_report_id: bool,
    /// Most recent `UsagePage` value.
    pub last_usage_page: u32,
    /// Most recent `Usage` value.
    pub last_usage: u32,
    /// Most recent `ReportSize` value in bits.
    pub last_report_size: u32,
    /// Most recent `ReportCount` value.
    pub last_report_count: u32,
    /// Total bit width summed across all `Input` items.
    pub input_bits: u64,
    /// Total bit width summed across all `Output` items.
    pub output_bits: u64,
    /// Total bit width summed across all `Feature` items.
    pub feature_bits: u64,
    item_stream_hash: u64,
}

impl HidDescriptorSummary {
    /// Computes a deterministic 64-bit FNV-1a digest over the parsed summary
    /// and exact sequence of short items.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(u64::try_from(self.item_count).unwrap_or(0));
        h.write_u64(u64::try_from(self.input_count).unwrap_or(0));
        h.write_u64(u64::try_from(self.output_count).unwrap_or(0));
        h.write_u64(u64::try_from(self.feature_count).unwrap_or(0));
        h.write_u64(u64::try_from(self.collection_count).unwrap_or(0));
        h.write_u64(u64::try_from(self.max_collection_depth).unwrap_or(0));
        h.write_u32(u32::from(self.has_report_id));
        h.write_u32(self.last_usage_page);
        h.write_u32(self.last_usage);
        h.write_u32(self.last_report_size);
        h.write_u32(self.last_report_count);
        h.write_u64(self.input_bits);
        h.write_u64(self.output_bits);
        h.write_u64(self.feature_bits);
        h.write_u64(self.item_stream_hash);
        h.finish()
    }
}

/// Parses and validates a complete USB HID report descriptor without allocation.
///
/// Rejects:
/// - Empty descriptor slices (`Errno::Einval`).
/// - Truncated short items or unsupported long-item prefixes (`Errno::Einval`).
/// - Nesting deeper than [`HID_MAX_COLLECTION_DEPTH`] (`Errno::Einval`).
/// - Unmatched `EndCollection` or unclosed `Collection` (`Errno::Einval`).
pub fn parse_report_descriptor(bytes: &[u8]) -> Result<HidDescriptorSummary, Errno> {
    if bytes.is_empty() {
        return Err(Errno::Einval);
    }
    let mut offset = 0usize;
    let mut depth = 0usize;
    let mut stack = [0u8; HID_MAX_COLLECTION_DEPTH];
    let mut stream_hasher = DeterministicHasher::new();

    let mut summary = HidDescriptorSummary {
        item_count: 0,
        input_count: 0,
        output_count: 0,
        feature_count: 0,
        collection_count: 0,
        max_collection_depth: 0,
        has_report_id: false,
        last_usage_page: 0,
        last_usage: 0,
        last_report_size: 0,
        last_report_count: 0,
        input_bits: 0,
        output_bits: 0,
        feature_bits: 0,
        item_stream_hash: 0,
    };

    while offset < bytes.len() {
        let rest = bytes.get(offset..).ok_or(Errno::Einval)?;
        let (item, consumed) = decode_short_item(rest)?;
        offset = offset.checked_add(consumed).ok_or(Errno::Einval)?;
        summary.item_count = summary.item_count.saturating_add(1);
        item.hash_into(&mut stream_hasher);

        let field_bits = u64::from(summary.last_report_size)
            .saturating_mul(u64::from(summary.last_report_count));

        match item.tag {
            HidTag::UsagePage => summary.last_usage_page = item.data,
            HidTag::Usage => summary.last_usage = item.data,
            HidTag::ReportSize => summary.last_report_size = item.data,
            HidTag::ReportCount => summary.last_report_count = item.data,
            HidTag::ReportId => summary.has_report_id = true,
            HidTag::Input => {
                summary.input_count = summary.input_count.saturating_add(1);
                summary.input_bits = summary.input_bits.saturating_add(field_bits);
            }
            HidTag::Output => {
                summary.output_count = summary.output_count.saturating_add(1);
                summary.output_bits = summary.output_bits.saturating_add(field_bits);
            }
            HidTag::Feature => {
                summary.feature_count = summary.feature_count.saturating_add(1);
                summary.feature_bits = summary.feature_bits.saturating_add(field_bits);
            }
            HidTag::Collection => {
                let slot = stack.get_mut(depth).ok_or(Errno::Einval)?;
                *slot = item.data as u8;
                depth = depth.saturating_add(1);
                summary.collection_count = summary.collection_count.saturating_add(1);
                if depth > summary.max_collection_depth {
                    summary.max_collection_depth = depth;
                }
            }
            HidTag::EndCollection => {
                if depth == 0 {
                    return Err(Errno::Einval);
                }
                depth = depth.saturating_sub(1);
            }
            HidTag::LogicalMin | HidTag::LogicalMax | HidTag::Unknown { .. } => {}
        }
    }

    if depth != 0 {
        return Err(Errno::Einval);
    }
    summary.item_stream_hash = stream_hasher.finish();
    Ok(summary)
}
