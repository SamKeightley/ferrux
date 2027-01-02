# Tracker Fragment — `drivers/input/` & `drivers/hid/`

- **Branch:** `feat/drivers-hid`
- **Base:** `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`
- **Crates Owned:** `crates/ferrux-hid`
- **Status:** Partial (HID 1.11 short-item streaming, `Push`/`Pop` global state stack, and report flags hardened; input-event ring / kernel wiring pending)

## What Changed

- Added `HidReportFlags` decoder, `HidItemIter` / `iter_short_items`, `UsageMin`/`UsageMax`/`Push`/`Pop` tags, and bounded `HID_MAX_STATE_STACK_DEPTH = 8` global state stack in `parse_report_descriptor`.
- Added signed `last_logical_min` / `last_logical_max` tracking and `input_byte_len` / `output_byte_len` / `feature_byte_len` helpers on `HidDescriptorSummary`.
- Expanded `tests/hid_it.rs` (4 integration tests, clippy-clean) and added `crates/ferrux-hid/README.md`.
