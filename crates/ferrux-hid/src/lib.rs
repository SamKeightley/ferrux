// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation USB HID 1.11 report descriptor item parser
//! for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`decode_short_item`]: decodes a single short item (0/1/2/4-byte
//!   little-endian payload) into [`HidShortItem`] with strict truncation checks.
//! - [`HidItemIter`]: zero-allocation streaming iterator over short items.
//! - [`HidReportFlags`]: decodes Main item (`Input`/`Output`/`Feature`) flags.
//! - [`parse_report_descriptor`]: parses a full report descriptor with a
//!   bounded collection-depth stack (`HID_MAX_COLLECTION_DEPTH`) and bounded
//!   global-state `Push`/`Pop` stack (`HID_MAX_STATE_STACK_DEPTH`), rejecting
//!   unmatched `EndCollection`, unclosed `Collection`, empty-stack `Pop`, and
//!   truncated items.
//! - [`HidDescriptorSummary::hash_state`]: deterministic 64-bit FNV-1a digest
//!   over the parsed descriptor summary and item sequence.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum permitted nesting depth for HID `Collection` items.
pub const HID_MAX_COLLECTION_DEPTH: usize = 8;
/// Maximum permitted nesting depth for Global `Push`/`Pop` state items.
pub const HID_MAX_STATE_STACK_DEPTH: usize = 8;
/// Prefix byte reserved by USB HID 1.11 for long items (rejected as unsupported).
pub const HID_LONG_ITEM_PREFIX: u8 = 0xFE;
/// Maximum permitted HID `ReportSize` value in bits (matching Linux `hid-core.c`).
pub const HID_MAX_REPORT_SIZE: u32 = 256;
/// Maximum permitted HID `ReportCount` value (matching Linux `HID_MAX_USAGES`).
pub const HID_MAX_REPORT_COUNT: u32 = 12_288;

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
    /// Global: `Push` (`0xA`).
    Push,
    /// Global: `Pop` (`0xB`).
    Pop,
    /// Local: `Usage` (`0x0`).
    Usage,
    /// Local: `UsageMin` (`0x1`).
    UsageMin,
    /// Local: `UsageMax` (`0x2`).
    UsageMax,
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
            (HidItemType::Global, 0xA) => Self::Push,
            (HidItemType::Global, 0xB) => Self::Pop,
            (HidItemType::Local, 0x0) => Self::Usage,
            (HidItemType::Local, 0x1) => Self::UsageMin,
            (HidItemType::Local, 0x2) => Self::UsageMax,
            _ => Self::Unknown {
                item_type,
                tag: raw_tag,
            },
        }
    }
}

/// Decoded flags from a Main `Input`, `Output`, or `Feature` item payload.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct HidReportFlags {
    pub raw: u32,
}

impl HidReportFlags {
    /// Creates a decoded flag view from a Main item's raw payload.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self { raw }
    }

    #[must_use]
    pub const fn is_constant(self) -> bool {
        (self.raw & (1 << 0)) != 0
    }

    #[must_use]
    pub const fn is_variable(self) -> bool {
        (self.raw & (1 << 1)) != 0
    }

    #[must_use]
    pub const fn is_relative(self) -> bool {
        (self.raw & (1 << 2)) != 0
    }

    #[must_use]
    pub const fn is_wrap(self) -> bool {
        (self.raw & (1 << 3)) != 0
    }

    #[must_use]
    pub const fn is_non_linear(self) -> bool {
        (self.raw & (1 << 4)) != 0
    }

    #[must_use]
    pub const fn is_no_preferred(self) -> bool {
        (self.raw & (1 << 5)) != 0
    }

    #[must_use]
    pub const fn has_null_state(self) -> bool {
        (self.raw & (1 << 6)) != 0
    }

    #[must_use]
    pub const fn is_buffered_bytes(self) -> bool {
        (self.raw & (1 << 8)) != 0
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

    /// Interprets the payload as Main item (`Input`/`Output`/`Feature`) flags.
    #[must_use]
    pub const fn report_flags(self) -> HidReportFlags {
        HidReportFlags::from_raw(self.data)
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
/// Returns `(item, bytes_consumed)`. Rejects empty slices, reserved/long-item
/// prefixes `0xFC..=0xFF`, and truncated payloads with [`Errno::Einval`].
pub fn decode_short_item(bytes: &[u8]) -> Result<(HidShortItem, usize), Errno> {
    let prefix = *bytes.first().ok_or(Errno::Einval)?;
    if prefix >= 0xFC {
        return Err(Errno::Einval);
    }
    let size_code = prefix & 0x03;
    let data_len: u8 = if size_code == 3 { 4 } else { size_code };
    let total_len = 1usize
        .checked_add(usize::from(data_len))
        .ok_or(Errno::Einval)?;
    if bytes.len() < total_len {
        return Err(Errno::Einval);
    }
    let item_type = HidItemType::from_bits(prefix.wrapping_shr(2));
    let raw_tag = prefix.wrapping_shr(4) & 0x0F;
    let tag = HidTag::decode(item_type, raw_tag);

    let mut data = 0u32;
    let payload = bytes.get(1..total_len).ok_or(Errno::Einval)?;
    for (idx, &b) in payload.iter().enumerate() {
        let shift = u32::try_from(idx)
            .map_err(|_| Errno::Einval)?
            .saturating_mul(8);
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

/// Zero-allocation streaming iterator over short items in a HID report descriptor.
#[derive(Debug, Copy, Clone)]
pub struct HidItemIter<'a> {
    bytes: &'a [u8],
    offset: usize,
    failed: bool,
}

impl HidItemIter<'_> {
    /// Returns `true` if iteration halted on a truncated or unsupported item.
    #[must_use]
    pub const fn had_error(&self) -> bool {
        self.failed
    }
}

/// Returns a streaming iterator over HID short items in `bytes`.
#[must_use]
pub const fn iter_short_items(bytes: &[u8]) -> HidItemIter<'_> {
    HidItemIter {
        bytes,
        offset: 0,
        failed: false,
    }
}

impl Iterator for HidItemIter<'_> {
    type Item = HidShortItem;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.offset >= self.bytes.len() {
            return None;
        }
        let rest = self.bytes.get(self.offset..)?;
        match decode_short_item(rest) {
            Ok((item, consumed)) => {
                self.offset = self.offset.checked_add(consumed)?;
                Some(item)
            }
            Err(_) => {
                self.failed = true;
                None
            }
        }
    }
}

/// Snapshot of HID global item state saved/restored by `Push`/`Pop`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
struct HidGlobalState {
    usage_page: u32,
    logical_min: i32,
    logical_max: i32,
    report_size: u32,
    report_count: u32,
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
    /// Most recent signed `LogicalMin` value.
    pub last_logical_min: i32,
    /// Most recent signed `LogicalMax` value.
    pub last_logical_max: i32,
    /// Total bit width summed across all `Input` items.
    pub input_bits: u64,
    /// Total bit width summed across all `Output` items.
    pub output_bits: u64,
    /// Total bit width summed across all `Feature` items.
    pub feature_bits: u64,
    item_stream_hash: u64,
}

impl HidDescriptorSummary {
    /// Byte length required to hold all `Input` report bits (rounded up).
    #[must_use]
    pub const fn input_byte_len(&self) -> u64 {
        self.input_bits.div_ceil(8)
    }

    /// Byte length required to hold all `Output` report bits (rounded up).
    #[must_use]
    pub const fn output_byte_len(&self) -> u64 {
        self.output_bits.div_ceil(8)
    }

    /// Byte length required to hold all `Feature` report bits (rounded up).
    #[must_use]
    pub const fn feature_byte_len(&self) -> u64 {
        self.feature_bits.div_ceil(8)
    }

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
        h.write_u32(self.last_logical_min as u32);
        h.write_u32(self.last_logical_max as u32);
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
/// - Global `Push` deeper than [`HID_MAX_STATE_STACK_DEPTH`] or `Pop` on empty stack (`Errno::Einval`).
/// - Unmatched `EndCollection` or unclosed `Collection` (`Errno::Einval`).
pub fn parse_report_descriptor(bytes: &[u8]) -> Result<HidDescriptorSummary, Errno> {
    if bytes.is_empty() {
        return Err(Errno::Einval);
    }
    let mut offset = 0usize;
    let mut depth = 0usize;
    let mut stack = [0u8; HID_MAX_COLLECTION_DEPTH];
    let mut global_stack = [HidGlobalState::default(); HID_MAX_STATE_STACK_DEPTH];
    let mut global_depth = 0usize;
    let mut global = HidGlobalState::default();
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
        last_logical_min: 0,
        last_logical_max: 0,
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

        let field_bits =
            u64::from(global.report_size).saturating_mul(u64::from(global.report_count));

        match item.tag {
            HidTag::UsagePage => global.usage_page = item.data,
            HidTag::LogicalMin => global.logical_min = item.data_signed(),
            HidTag::LogicalMax => global.logical_max = item.data_signed(),
            HidTag::ReportSize => {
                if item.data > HID_MAX_REPORT_SIZE {
                    return Err(Errno::Einval);
                }
                global.report_size = item.data;
            }
            HidTag::ReportCount => {
                if item.data > HID_MAX_REPORT_COUNT {
                    return Err(Errno::Einval);
                }
                global.report_count = item.data;
            }
            HidTag::ReportId => {
                if item.data == 0 || item.data > 255 {
                    return Err(Errno::Einval);
                }
                summary.has_report_id = true;
            }
            HidTag::Push => {
                let slot = global_stack.get_mut(global_depth).ok_or(Errno::Einval)?;
                *slot = global;
                global_depth = global_depth.saturating_add(1);
            }
            HidTag::Pop => {
                if global_depth == 0 {
                    return Err(Errno::Einval);
                }
                global_depth = global_depth.saturating_sub(1);
                global = *global_stack.get(global_depth).ok_or(Errno::Einval)?;
            }
            HidTag::Usage => summary.last_usage = item.data,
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
            HidTag::UsageMin | HidTag::UsageMax | HidTag::Unknown { .. } => {}
        }
    }

    if depth != 0 {
        return Err(Errno::Einval);
    }
    summary.last_usage_page = global.usage_page;
    summary.last_report_size = global.report_size;
    summary.last_report_count = global.report_count;
    summary.last_logical_min = global.logical_min;
    summary.last_logical_max = global.logical_max;
    summary.item_stream_hash = stream_hasher.finish();
    Ok(summary)
}
