use ferrux_most::{
    MOST_MAX_CTRL_BUFFER_SIZE, MostChannelCfg, MostChannelTable, MostDataType,
};
use ferrux_types::Errno;

#[test]
fn channel_cfg_validation() -> Result<(), Errno> {
    let valid_ctrl = MostChannelCfg {
        data_type: MostDataType::Control,
        direction_tx: true,
        num_buffers: 8,
        buffer_size: MOST_MAX_CTRL_BUFFER_SIZE,
        subbuffer_size: 32,
        packets_per_xact: 1,
    };
    assert_eq!(valid_ctrl.validate(), Ok(()));
    assert_eq!(valid_ctrl.total_queue_bytes()?, 512);

    // Control packet exceeding limit rejected.
    let bad_ctrl = MostChannelCfg {
        buffer_size: MOST_MAX_CTRL_BUFFER_SIZE + 1,
        ..valid_ctrl
    };
    assert_eq!(bad_ctrl.validate(), Err(Errno::Einval));

    // Zero buffers or zero buffer_size rejected.
    assert_eq!(
        MostChannelCfg {
            num_buffers: 0,
            ..valid_ctrl
        }
        .validate(),
        Err(Errno::Einval)
    );
    assert_eq!(
        MostChannelCfg {
            buffer_size: 0,
            ..valid_ctrl
        }
        .validate(),
        Err(Errno::Einval)
    );

    // subbuffer_size > buffer_size rejected.
    assert_eq!(
        MostChannelCfg {
            subbuffer_size: 128,
            ..valid_ctrl
        }
        .validate(),
        Err(Errno::Einval)
    );

    // Larger buffers allowed for Async/Sync/Isoc; subbuffer_size = 0 allowed.
    let sync_cfg = MostChannelCfg {
        data_type: MostDataType::Sync,
        direction_tx: false,
        num_buffers: 16,
        buffer_size: 2048,
        subbuffer_size: 0,
        packets_per_xact: 4,
    };
    assert_eq!(sync_cfg.validate(), Ok(()));
    assert_eq!(sync_cfg.total_queue_bytes()?, 32_768);
    Ok(())
}

#[test]
fn register_enable_disable_and_error_paths() -> Result<(), Errno> {
    let mut table: MostChannelTable<2> = MostChannelTable::new();
    let async_cfg = MostChannelCfg {
        data_type: MostDataType::Async,
        direction_tx: true,
        num_buffers: 4,
        buffer_size: 1024,
        subbuffer_size: 512,
        packets_per_xact: 2,
    };
    let isoc_cfg = MostChannelCfg {
        data_type: MostDataType::Isoc,
        direction_tx: false,
        num_buffers: 4,
        buffer_size: 512,
        subbuffer_size: 0,
        packets_per_xact: 1,
    };

    table.register(10, async_cfg)?;
    assert_eq!(table.register(10, isoc_cfg), Err(Errno::Eexist));
    table.register(20, isoc_cfg)?;
    assert_eq!(table.register(30, isoc_cfg), Err(Errno::Enospc));

    // Missing channel rejected with ENOENT.
    assert_eq!(table.enable(99), Err(Errno::Enoent));
    assert_eq!(table.disable(99), Err(Errno::Enoent));
    assert_eq!(table.unregister(99), Err(Errno::Enoent));

    table.enable(10)?;
    assert!(table.get(10).ok_or(Errno::Enoent)?.enabled);
    table.disable(10)?;
    assert!(!table.get(10).ok_or(Errno::Enoent)?.enabled);
    table.unregister(10)?;
    assert!(table.get(10).is_none());
    Ok(())
}

#[test]
fn hash_state_is_deterministic() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let mut table: MostChannelTable<4> = MostChannelTable::new();
        table.register(
            1,
            MostChannelCfg {
                data_type: MostDataType::Control,
                direction_tx: true,
                num_buffers: 4,
                buffer_size: 64,
                subbuffer_size: 0,
                packets_per_xact: 1,
            },
        )?;
        table.enable(1)?;
        Ok(table.hash_state())
    }
    let h1 = run()?;
    let h2 = run()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
