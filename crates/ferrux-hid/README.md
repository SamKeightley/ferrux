# `ferrux-hid`

Deterministic, zero-allocation (`#![no_std]`, `#![forbid(unsafe_code)]`) USB HID 1.11 report descriptor parser for Ferrux.

## Capabilities

- **Short-Item Decoding:** `decode_short_item` (0/1/2/4-byte LE payloads with `data_signed()`), `iter_short_items` (`HidItemIter` with `had_error()`), and `HidReportFlags` for `Input`/`Output`/`Feature` flags.
- **Full Descriptor Validation (`parse_report_descriptor`):** Bounded collection nesting (`HID_MAX_COLLECTION_DEPTH = 8`) and bounded Global `Push`/`Pop` state stack (`HID_MAX_STATE_STACK_DEPTH = 8`), tracking signed `LogicalMin`/`LogicalMax`, bit/byte report lengths (`input_byte_len`, `output_byte_len`, `feature_byte_len`), and deterministic FNV-1a `hash_state()`.

## Testing

```bash
cargo test -p ferrux-hid
cargo clippy -p ferrux-hid --all-targets -- -D warnings
```
