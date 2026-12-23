use crate::types::TestResult;
use platform::terminal_wire::{decode_client, encode_end, encode_output, reason_byte, ClientFrame, ClientItem};
use remote_shell::session::CloseReason;
use std::collections::BTreeSet;
use zeroize::Zeroizing;


const DATA_CAP: usize = 65_536;


const END_TAG: u8 = 3;


const COLS: u16 = 0x0102;


const ROWS: u16 = 0x0203;


const WIDEST: u16 = 1_000;


const RESIZE: &[u8] = &[1, 1, 2, 2, 3];


const RESIZE_SHORT: &[u8] = &[1, 1, 2, 2];


const RESIZE_LONG: &[u8] = &[1, 1, 2, 2, 3, 0];


/// 1 000 is 0x03e8 and 1 001 is 0x03e9.
const RESIZE_WIDEST: &[u8] = &[1, 0x03, 0xe8, 0x03, 0xe8];


const RESIZE_SMALLEST: &[u8] = &[1, 0, 1, 0, 1];


const BAD: [&[u8]; 14] = [
    &[],
    &[0],
    &[3],
    &[3, 1],
    &[4, 1],
    &[255],
    &[1],
    RESIZE_SHORT,
    RESIZE_LONG,
    &[1, 0, 0, 0, 1],
    &[1, 0, 1, 0, 0],
    &[1, 0x03, 0xe9, 0, 1],
    &[1, 0, 1, 0x03, 0xe9],
    &[2, 0],
];


/// The numbers a client knows, written here on purpose: changing one breaks every client.
const REASONS: [(CloseReason, u8); 15] = [
    (CloseReason::IdleTimeout, 1),
    (CloseReason::MaxDuration, 2),
    (CloseReason::RecordingFailed, 3),
    (CloseReason::ChannelDead, 4),
    (CloseReason::UserClose, 5),
    (CloseReason::ClockSkew, 6),
    (CloseReason::IssueFailed, 7),
    (CloseReason::Abandoned, 8),
    (CloseReason::ClaimFailed, 9),
    (CloseReason::SecretExpired, 10),
    (CloseReason::AgentExit, 11),
    (CloseReason::UnauthenticatedEnd, 12),
    (CloseReason::FrameError, 13),
    (CloseReason::CountMismatch, 14),
    (CloseReason::Oversized, 15),
];


fn data_message(length: usize) -> Vec<u8> {
    let mut message = vec![b'x'; length + 1];
    if let Some(tag) = message.first_mut() {
        *tag = 0;
    }
    message
}


fn resize(cols: u16, rows: u16) -> Option<ClientFrame> {
    Some(ClientFrame::Item(ClientItem::Resize { cols, rows }))
}


#[test]
fn each_client_frame_decodes_or_is_bad_frame() -> TestResult {
    for length in [1, DATA_CAP] {
        let expected = ClientFrame::Item(ClientItem::Data(Zeroizing::new(vec![b'x'; length])));
        assert!(decode_client(&data_message(length)) == Some(expected), "{length}");
    }
    assert!(decode_client(&data_message(DATA_CAP + 1)).is_none());
    assert!(decode_client(RESIZE) == resize(COLS, ROWS));
    assert!(decode_client(RESIZE_WIDEST) == resize(WIDEST, WIDEST));
    assert!(decode_client(RESIZE_SMALLEST) == resize(1, 1));
    assert!(decode_client(b"\x02") == Some(ClientFrame::Close));
    for bad in BAD {
        assert!(decode_client(bad).is_none(), "{bad:?}");
    }
    Ok(())
}


#[test]
fn every_close_reason_has_its_own_byte() -> TestResult {
    for (reason, byte) in REASONS {
        assert_eq!(reason_byte(reason), byte, "{reason:?}");
        assert_eq!(encode_end(reason).as_ref(), [END_TAG, byte], "{reason:?}");
    }
    let distinct: BTreeSet<u8> = REASONS.iter().map(|(reason, _byte)| reason_byte(*reason)).collect();
    assert_eq!(distinct.len(), REASONS.len());
    Ok(())
}


#[test]
fn output_is_the_data_tag_then_the_bytes() -> TestResult {
    assert_eq!(encode_output(b"ls\n").as_ref(), b"\x00ls\n");
    Ok(())
}
