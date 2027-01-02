# `ferrux-drm`

Deterministic, fixed-capacity (`#![no_std]`, `#![forbid(unsafe_code)]`) DRM/KMS mode-setting and dumb framebuffer state model.

## Capabilities

- **Display Modes & Dumb Framebuffers:** `DisplayMode` (`validate`, `pixel_count`) and `DumbFb` (`new_checked` with `u32`/`u64` overflow checks, `validate_stride_alignment`, `is_valid_for_mode`).
- **Atomic KMS Lifecycle:** `commit_modeset` (full validation with no partial mutation on failure), `page_flip` (atomic scanout FB swap), `disable_crtc` (unbinds CRTC and connector), and `destroy_dumb_fb` (returns `Errno::Ebusy` while scanned out).
- **Vblank & Determinism:** Monotonic per-CRTC `tick_vblank` and FNV-1a `state_hash()`.

## Testing

```bash
cargo test -p ferrux-drm
cargo clippy -p ferrux-drm --all-targets -- -D warnings
```
