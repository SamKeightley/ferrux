#![forbid(unsafe_code)]

use ferrux_mmc::{
    CMD_ALL_SEND_CID, CMD_GO_IDLE_STATE, CMD_READ_SINGLE_BLOCK, CMD_SELECT_CARD,
    CMD_SEND_IF_COND, CMD_SEND_RELATIVE_ADDR, CMD_WRITE_SINGLE_BLOCK, CardState, MMC_CMD_LEN,
    MmcCard, MmcCommand, crc7,
};
use ferrux_types::Errno;

#[test]
fn cmd48_frame_crc7_roundtrip_and_corruption_rejection() -> Result<(), Errno> {
    // Well-known SD CMD0 vector: [0x40, 0x00, 0x00, 0x00, 0x00, 0x95].
    let cmd0 = MmcCommand::host(CMD_GO_IDLE_STATE, 0)?;
    let mut raw = [0u8; MMC_CMD_LEN];
    assert_eq!(cmd0.encode(&mut raw)?, MMC_CMD_LEN);
    assert_eq!(raw, [0x40, 0x00, 0x00, 0x00, 0x00, 0x95]);
    assert_eq!(crc7(&[0x40, 0x00, 0x00, 0x00, 0x00]), 0x4A);
    assert_eq!(MmcCommand::decode(&raw)?, cmd0);

    // Roundtrip CMD8 with typical voltage check pattern.
    let cmd8 = MmcCommand::host(CMD_SEND_IF_COND, 0x0000_01AA)?;
    let mut raw8 = [0u8; MMC_CMD_LEN];
    assert_eq!(cmd8.encode(&mut raw8)?, MMC_CMD_LEN);
    assert_eq!(MmcCommand::decode(&raw8)?, cmd8);

    // Corrupted CRC -> EIO.
    let mut bad_crc = raw8;
    if let Some(b) = bad_crc.get_mut(5) {
        *b ^= 0x02;
    }
    assert_eq!(MmcCommand::decode(&bad_crc), Err(Errno::Eio));

    // Bad start bit -> EINVAL.
    let mut bad_start = raw8;
    if let Some(b) = bad_start.get_mut(0) {
        *b |= 0x80;
    }
    assert_eq!(MmcCommand::decode(&bad_start), Err(Errno::Einval));

    // Bad end bit -> EINVAL.
    let mut bad_end = raw8;
    if let Some(b) = bad_end.get_mut(5) {
        *b &= !0x01;
    }
    assert_eq!(MmcCommand::decode(&bad_end), Err(Errno::Einval));

    // Short buffer / out-of-range index.
    assert_eq!(MmcCommand::decode(&[0u8; 3]), Err(Errno::Einval));
    assert_eq!(MmcCommand::host(64, 0), Err(Errno::Einval));
    Ok(())
}

#[test]
fn card_state_machine_transitions() -> Result<(), Errno> {
    let mut card = MmcCard::new();
    assert_eq!(card.state(), CardState::Idle);

    // CMD8 allowed in Idle.
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_SEND_IF_COND, 0x1AA)?)?,
        CardState::Idle
    );
    // Data commands disallowed outside Tran.
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_READ_SINGLE_BLOCK, 0)?),
        Err(Errno::Einval)
    );
    // CMD2 disallowed before Ready.
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_ALL_SEND_CID, 0)?),
        Err(Errno::Einval)
    );

    card.set_ready()?;
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_ALL_SEND_CID, 0)?)?,
        CardState::Ident
    );
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_SEND_RELATIVE_ADDR, 0x1234_0000)?)?,
        CardState::Stby
    );
    assert_eq!(card.rca(), 0x1234);

    // Select card into Tran.
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_SELECT_CARD, 0x1234_0000)?)?,
        CardState::Tran
    );
    assert!(card.is_selected());
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_READ_SINGLE_BLOCK, 10)?)?,
        CardState::Tran
    );
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_WRITE_SINGLE_BLOCK, 11)?)?,
        CardState::Tran
    );

    // Deselect back to Stby.
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_SELECT_CARD, 0)?)?,
        CardState::Stby
    );
    assert!(!card.is_selected());

    // CMD0 resets to Idle.
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_GO_IDLE_STATE, 0)?)?,
        CardState::Idle
    );
    assert_eq!(card.rca(), 0);

    // Inactive rejects commands with EIO.
    card.deactivate();
    assert_eq!(card.state(), CardState::Inactive);
    assert_eq!(
        card.apply_command(MmcCommand::host(CMD_GO_IDLE_STATE, 0)?),
        Err(Errno::Eio)
    );
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let run = |block: u32| -> Result<u64, Errno> {
        let mut card = MmcCard::new();
        card.set_ready()?;
        let _ = card.apply_command(MmcCommand::host(CMD_ALL_SEND_CID, 0)?)?;
        let _ = card.apply_command(MmcCommand::host(CMD_SEND_RELATIVE_ADDR, 0x0002_0000)?)?;
        let _ = card.apply_command(MmcCommand::host(CMD_SELECT_CARD, 0x0002_0000)?)?;
        let _ = card.apply_command(MmcCommand::host(CMD_READ_SINGLE_BLOCK, block)?)?;
        Ok(card.hash_state())
    };

    assert_eq!(run(5)?, run(5)?);
    assert_ne!(run(5)?, run(6)?);
    Ok(())
}
