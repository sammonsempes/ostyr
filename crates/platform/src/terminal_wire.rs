//! The wire format between the platform and a terminal client: one tag byte, then the payload, in binary WebSocket messages only.
#![cfg(unix)]


use bytes::Bytes;
use remote_shell::bridge_model::{MAX_TERMINAL_SIDE, MIN_TERMINAL_SIDE};
use remote_shell::frames_model::MAX_BROWSER_MESSAGE_BYTES;
use remote_shell::session::CloseReason;
use std::ops::RangeInclusive;
use zeroize::Zeroizing;


/// Client to server: typed bytes. Server to client: terminal output.
pub const TAG_DATA: u8 = 0x00;


/// Client to server: columns then rows, two big endian `u16`.
pub const TAG_RESIZE: u8 = 0x01;


/// Client to server: the user closes the session.
pub const TAG_CLOSE: u8 = 0x02;


/// Server to client: the session ended, with one reason byte.
pub const TAG_END: u8 = 0x03;


/// The largest client message: the tag and `MAX_BROWSER_MESSAGE_BYTES` of data.
pub const MAX_WIRE_BYTES: usize = MAX_BROWSER_MESSAGE_BYTES + 1;


pub const TERMINAL_SIDES: RangeInclusive<u32> = MIN_TERMINAL_SIDE..=MAX_TERMINAL_SIDE;


pub const REASON_IDLE_TIMEOUT: u8 = 0x01;


pub const REASON_MAX_DURATION: u8 = 0x02;


pub const REASON_RECORDING_FAILED: u8 = 0x03;


pub const REASON_CHANNEL_DEAD: u8 = 0x04;


pub const REASON_USER_CLOSE: u8 = 0x05;


pub const REASON_CLOCK_SKEW: u8 = 0x06;


pub const REASON_ISSUE_FAILED: u8 = 0x07;


pub const REASON_ABANDONED: u8 = 0x08;


pub const REASON_CLAIM_FAILED: u8 = 0x09;


pub const REASON_SECRET_EXPIRED: u8 = 0x0a;


pub const REASON_AGENT_EXIT: u8 = 0x0b;


pub const REASON_UNAUTHENTICATED_END: u8 = 0x0c;


pub const REASON_FRAME_ERROR: u8 = 0x0d;


pub const REASON_COUNT_MISMATCH: u8 = 0x0e;


pub const REASON_OVERSIZED: u8 = 0x0f;


/// What a client asks of the shell, owned; the typed bytes are wiped on drop and the type has no `Debug`.
#[derive(PartialEq, Eq)]
pub enum ClientItem {
    Data(Zeroizing<Vec<u8>>),
    Resize { cols: u16, rows: u16 },
}


/// One decoded client message; a close is never an item.
#[derive(PartialEq, Eq)]
pub enum ClientFrame {
    Item(ClientItem),
    Close,
}


pub fn decode_resize(sides: &[u8]) -> Option<ClientFrame> {
    let (cols, rows) = match sides {
        [cols_high, cols_low, rows_high, rows_low] => {
            Some((u16::from_be_bytes([*cols_high, *cols_low]), u16::from_be_bytes([*rows_high, *rows_low])))
        }
        _other => None,
    }?;
    (TERMINAL_SIDES.contains(&u32::from(cols)) && TERMINAL_SIDES.contains(&u32::from(rows)))
        .then_some(ClientFrame::Item(ClientItem::Resize { cols, rows }))
}


/// One binary message of a client; `None` is a bad frame, which ends the socket.
pub fn decode_client(message: &[u8]) -> Option<ClientFrame> {
    match message.split_first() {
        Some((&TAG_DATA, data)) if (1..=MAX_BROWSER_MESSAGE_BYTES).contains(&data.len()) => {
            Some(ClientFrame::Item(ClientItem::Data(Zeroizing::new(data.to_vec()))))
        }
        Some((&TAG_RESIZE, sides)) => decode_resize(sides),
        Some((&TAG_CLOSE, [])) => Some(ClientFrame::Close),
        _bad => None,
    }
}


/// The byte a client reads for each reason: a number is never changed and never reused.
pub fn reason_byte(reason: CloseReason) -> u8 {
    match reason {
        CloseReason::IdleTimeout => REASON_IDLE_TIMEOUT,
        CloseReason::MaxDuration => REASON_MAX_DURATION,
        CloseReason::RecordingFailed => REASON_RECORDING_FAILED,
        CloseReason::ChannelDead => REASON_CHANNEL_DEAD,
        CloseReason::UserClose => REASON_USER_CLOSE,
        CloseReason::ClockSkew => REASON_CLOCK_SKEW,
        CloseReason::IssueFailed => REASON_ISSUE_FAILED,
        CloseReason::Abandoned => REASON_ABANDONED,
        CloseReason::ClaimFailed => REASON_CLAIM_FAILED,
        CloseReason::SecretExpired => REASON_SECRET_EXPIRED,
        CloseReason::AgentExit => REASON_AGENT_EXIT,
        CloseReason::UnauthenticatedEnd => REASON_UNAUTHENTICATED_END,
        CloseReason::FrameError => REASON_FRAME_ERROR,
        CloseReason::CountMismatch => REASON_COUNT_MISMATCH,
        CloseReason::Oversized => REASON_OVERSIZED,
    }
}


pub fn encode_output(data: &[u8]) -> Bytes {
    [&[TAG_DATA], data].concat().into()
}


pub fn encode_end(reason: CloseReason) -> Bytes {
    vec![TAG_END, reason_byte(reason)].into()
}
