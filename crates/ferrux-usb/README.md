# `ferrux-usb`

Deterministic, zero-allocation (`#![no_std]`, `#![forbid(unsafe_code)]`) USB 2.0 descriptor framing, setup-packet decoding, endpoint validation, and device lifecycle state machine.

## Capabilities

- **Standard Descriptors:** Little-endian encode/decode for Device (`18` B, with `validate_ep0`), Configuration (`9` B, with `is_self_powered`, `remote_wakeup`, `max_power_ma`), Interface (`9` B), and Endpoint (`7` B, with `direction`, `endpoint_number`, `transfer_type`, `max_packet_size_bytes`, `additional_transactions`, and `validate`).
- **Bounded Descriptor Tree Walking:** `iter_descriptors` and `validate_config_bundle` traverse concatenated descriptors without allocation, rejecting zero-length headers (`bLength < 2`), truncated payloads, and inconsistent `wTotalLength`.
- **Setup Packets (`UsbSetupPacket`):** Standard request constants (`USB_REQ_*`) and `bmRequestType` decoders (`direction`, `request_type`, `recipient`).
- **Device State Machine (`UsbDeviceFsm`):** Enforces USB 2.0 enumeration, suspend/resume, reset, and detach transitions with deterministic FNV-1a `hash_state()`.

## Testing

```bash
cargo test -p ferrux-usb
cargo clippy -p ferrux-usb --all-targets -- -D warnings
```
