# Tracker Fragment — `drivers/gpu/drm/`

- **Branch:** `feat/drivers-drm`
- **Base:** `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`
- **Crates Owned:** `crates/ferrux-drm`
- **Status:** Partial (KMS atomic modeset/page-flip/disable/busy-FB-destroy lifecycle hardened; hardware/kernel wiring pending)

## What Changed

- Added `DisplayMode::pixel_count` and `DumbFb::validate_stride_alignment` with power-of-two checks.
- Added atomic `DrmDevice::page_flip`, `DrmDevice::disable_crtc`, and busy-checked `DrmDevice::destroy_dumb_fb` (`Errno::Ebusy` while bound to a CRTC).
- Expanded `tests/drm_it.rs` (4 integration tests, clippy-clean) and added `crates/ferrux-drm/README.md`.
