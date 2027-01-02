# Tracker Fragment — `drivers/usb/`

- **Branch:** `feat/drivers-usb`
- **Base:** `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`
- **Crates Owned:** `crates/ferrux-usb`
- **Status:** Partial (USB 2.0 descriptor/endpoint/bundle validation and setup-packet decoding hardened; host controller / `ferrux-kernel` wiring pending)

## What Changed

- Added standard USB 2.0 request constants (`USB_REQ_*`) and `bmRequestType` decoders (`UsbDirection`, `UsbRequestType`, `UsbRecipient`).
- Added `UsbDeviceDesc::validate_ep0`, `UsbConfigDesc` power/wakeup helpers, and `UsbEndpointDesc` transfer-type, packet-size, and reserved-bit validation.
- Added zero-allocation bounded descriptor bundle iterator (`iter_descriptors`, `UsbDescItem`, `UsbDescIter::had_error`) and `validate_config_bundle` with zero-length loop protection.
- Expanded `tests/usb_it.rs` (5 integration tests, clippy-clean) and added `crates/ferrux-usb/README.md`.
