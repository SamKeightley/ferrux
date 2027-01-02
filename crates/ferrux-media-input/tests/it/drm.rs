use ferrux_media_input::drm::{ConnectorId, CrtcId, DisplayMode, DrmDevice, FbId, ModesetRequest};
use ferrux_types::Errno;

#[test]
fn atomic_modeset_commit_and_rollback_on_invalid_requests() {
    let mut drm: DrmDevice = DrmDevice::new();
    let crtc = drm.add_crtc().ok();
    let conn_ok = drm.add_connector(true).ok();
    let conn_off = drm.add_connector(false).ok();
    let fb_hd = drm.create_dumb_fb(1280, 720, 32).ok();
    let fb_small = drm.create_dumb_fb(640, 480, 32).ok();

    let (Some(crtc), Some(conn_ok), Some(conn_off), Some(fb_hd), Some(fb_small)) =
        (crtc, conn_ok, conn_off, fb_hd, fb_small)
    else {
        return;
    };

    let mode_720p = DisplayMode::new(1280, 720, 60_000);
    assert_eq!(mode_720p.pixel_count(), Some(921_600));
    let ok_req = ModesetRequest {
        crtc_id: crtc,
        connector_id: conn_ok,
        fb_id: fb_hd,
        mode: mode_720p,
    };
    assert_eq!(drm.commit_modeset(&ok_req), Ok(()));
    let before_hash = drm.state_hash();

    // Disconnected connector rejected without mutating active state.
    let bad_conn = ModesetRequest {
        crtc_id: crtc,
        connector_id: conn_off,
        fb_id: fb_hd,
        mode: mode_720p,
    };
    assert_eq!(drm.commit_modeset(&bad_conn), Err(Errno::Enodev));
    assert_eq!(drm.state_hash(), before_hash);

    // Undersized framebuffer rejected without mutating active state.
    let bad_fb = ModesetRequest {
        crtc_id: crtc,
        connector_id: conn_ok,
        fb_id: fb_small,
        mode: mode_720p,
    };
    assert_eq!(drm.commit_modeset(&bad_fb), Err(Errno::Einval));
    assert_eq!(drm.state_hash(), before_hash);

    // Invalid IDs rejected without mutating active state.
    assert_eq!(
        drm.commit_modeset(&ModesetRequest {
            crtc_id: CrtcId(99),
            connector_id: conn_ok,
            fb_id: fb_hd,
            mode: mode_720p,
        }),
        Err(Errno::Enoent)
    );
    assert_eq!(
        drm.commit_modeset(&ModesetRequest {
            crtc_id: crtc,
            connector_id: ConnectorId(99),
            fb_id: fb_hd,
            mode: mode_720p,
        }),
        Err(Errno::Enoent)
    );
    assert_eq!(
        drm.commit_modeset(&ModesetRequest {
            crtc_id: crtc,
            connector_id: conn_ok,
            fb_id: FbId(99),
            mode: mode_720p,
        }),
        Err(Errno::Enoent)
    );
    assert_eq!(drm.state_hash(), before_hash);
}

#[test]
fn page_flip_disable_crtc_and_busy_fb_destroy() -> Result<(), Errno> {
    let mut drm: DrmDevice = DrmDevice::new();
    let crtc = drm.add_crtc()?;
    let conn = drm.add_connector(true)?;
    let fb1 = drm.create_dumb_fb(1280, 720, 32)?;
    let fb2 = drm.create_dumb_fb(1280, 720, 32)?;
    let fb_small = drm.create_dumb_fb(640, 480, 32)?;

    // Page flip on inactive CRTC rejected.
    assert_eq!(drm.page_flip(crtc, fb1), Err(Errno::Einval));

    let req = ModesetRequest {
        crtc_id: crtc,
        connector_id: conn,
        fb_id: fb1,
        mode: DisplayMode::new(1280, 720, 60_000),
    };
    drm.commit_modeset(&req)?;

    // Active FB cannot be destroyed.
    assert_eq!(drm.destroy_dumb_fb(fb1), Err(Errno::Ebusy));

    // Undersized page flip rejected without changing scanout FB.
    assert_eq!(drm.page_flip(crtc, fb_small), Err(Errno::Einval));
    assert_eq!(drm.crtc(crtc).and_then(|c| c.fb_id), Some(fb1));

    // Valid page flip swaps FB and releases old FB for destruction.
    drm.page_flip(crtc, fb2)?;
    assert_eq!(drm.crtc(crtc).and_then(|c| c.fb_id), Some(fb2));
    drm.destroy_dumb_fb(fb1)?;
    assert!(drm.fb(fb1).is_none());

    // Disabling CRTC unbinds connector and allows freeing fb2.
    drm.disable_crtc(crtc)?;
    assert_eq!(drm.crtc(crtc).and_then(|c| c.active_mode), None);
    assert_eq!(drm.connector(conn).and_then(|c| c.crtc_id), None);
    drm.destroy_dumb_fb(fb2)?;
    assert!(drm.fb(fb2).is_none());
    Ok(())
}

#[test]
fn dumb_fb_checked_overflow_and_alignment() {
    let mut drm: DrmDevice = DrmDevice::new();

    // Non-byte-aligned bpp rejected.
    assert_eq!(drm.create_dumb_fb(800, 600, 12), Err(Errno::Einval));
    // Zero dimension rejected.
    assert_eq!(drm.create_dumb_fb(0, 600, 32), Err(Errno::Einval));
    // Pitch overflow in u32 rejected with Eoverflow.
    assert_eq!(drm.create_dumb_fb(u32::MAX, 1, 32), Err(Errno::Eoverflow));

    // Valid 1920x1080x32 framebuffer has exact pitch and size.
    let fb_id = drm.create_dumb_fb(1920, 1080, 32);
    assert!(fb_id.is_ok());
    if let Ok(id) = fb_id
        && let Some(fb) = drm.fb(id)
    {
        assert_eq!(fb.pitch, 1920 * 4);
        assert_eq!(fb.size, (1920 * 4) * 1080);
        assert_eq!(fb.validate_stride_alignment(64), Ok(()));
        assert_eq!(fb.validate_stride_alignment(4096), Err(Errno::Einval));
        assert_eq!(fb.validate_stride_alignment(3), Err(Errno::Einval));
    }
}

#[test]
fn vblank_progression_and_hash_determinism() {
    let mut d1: DrmDevice = DrmDevice::new();
    let mut d2: DrmDevice = DrmDevice::new();

    for drm in [&mut d1, &mut d2] {
        let crtc = drm.add_crtc().ok();
        let conn = drm.add_connector(true).ok();
        let fb = drm.create_dumb_fb(800, 600, 32).ok();
        let (Some(crtc), Some(conn), Some(fb)) = (crtc, conn, fb) else {
            return;
        };

        // Inactive CRTC rejects vblank ticks.
        assert_eq!(drm.tick_vblank(crtc), Err(Errno::Einval));

        let req = ModesetRequest {
            crtc_id: crtc,
            connector_id: conn,
            fb_id: fb,
            mode: DisplayMode::new(800, 600, 60_000),
        };
        assert_eq!(drm.commit_modeset(&req), Ok(()));
        assert_eq!(drm.tick_vblank(crtc), Ok(1));
        assert_eq!(drm.tick_vblank(crtc), Ok(2));
    }

    assert_eq!(d1.state_hash(), d2.state_hash());
}
