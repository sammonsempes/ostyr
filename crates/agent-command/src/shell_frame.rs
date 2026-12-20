#![doc = "Sealed surface: no public item chooses a nonce or rebuilds a key. Each removed item must stay unreachable.\n\n```compile_fail\nuse agent_command::shell_frame::encrypt_body;\n```\n\n```compile_fail\nuse agent_command::shell_frame::frame_cipher;\n```\n\n```compile_fail\nuse agent_command::shell_frame::frame_nonce;\n```\n\n```compile_fail\nuse agent_command::shell_frame::frame_aad;\n```\n\n```compile_fail\nuse agent_command::shell_frame::send_key;\n```\n\n```compile_fail\nuse agent_command::shell_frame::receive_key;\n```\n\n```compile_fail\nuse agent_command::shell_frame::derive_keys;\n```\n\n```compile_fail\nuse agent_command::shell_frame::derive_keys_with;\n```\n\n```compile_fail\nuse agent_command::shell_frame::derive_frame_key;\n```\n\n```compile_fail\nuse agent_command::shell_frame::derive_frame_key_with;\n```\n\n```compile_fail\nuse agent_command::shell_frame::seal_with;\n```\n\n```compile_fail\nuse agent_command::shell_frame::expand_okm;\n```\n\n```compile_fail\nuse agent_command::shell_frame::frame_info;\n```\n\n```compile_fail\nuse agent_command::shell_frame::push_info_field;\n```\n\n```compile_fail\nuse agent_command::shell_frame::direction_byte;\n```\n\n```compile_fail\nuse agent_command::shell_frame::peer_of;\n```\n\n```compile_fail\nuse agent_command::shell_frame::outgoing_plaintext;\n```\n\n```compile_fail\nuse agent_command::shell_frame::parse_message;\n```\n\n```compile_fail\nuse agent_command::shell_frame::valid_dimension;\n```\n\n```compile_fail\nuse agent_command::shell_frame::Keys;\n```\n\n```compile_fail\nuse agent_command::types::ExpandFn;\n```\n\n```compile_fail\nuse agent_command::types::EncryptFn;\n```\n\n"]

use crate::desktop_claim::MAX_CLAIM_IDENTITY_BYTES;
use crate::error::FrameError;
use crate::model::MAX_SESSION_ID_BYTES;
use crate::shell_claim::{check_shell_identities, shell_secret_bytes, ShellSecret};
use crate::types::{DeriveFault, SealFault};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Error as AeadError, Key, KeyInit, Nonce, Tag};
use hkdf::{Hkdf, InvalidLength};
use sha2_11::Sha256;
use zeroize::Zeroizing;


pub const FRAME_LABEL: &[u8] = b"ostyr-shell-frames-v1";


pub const MAX_SHELL_FRAME_BYTES: usize = 65_536;


pub const SEQUENCE_BYTES: usize = 8;


pub const KIND_BYTES: usize = 1;


pub const TAG_BYTES: usize = 16;


pub const MAX_SHELL_DATA_BYTES: usize = MAX_SHELL_FRAME_BYTES - SEQUENCE_BYTES - KIND_BYTES - TAG_BYTES;


pub const MAX_FRAMES_PER_KEY: u64 = 1 << 32;


pub const MAX_TERMINAL_DIMENSION: u16 = 1_000;


pub const FRAME_KEY_BYTES: usize = 32;


pub const IDENTITY_COUNT: usize = 3;


const NONCE_PREFIX_BYTES: usize = 4;


const DIRECTION_AGENT_TO_PLATFORM: u8 = 0;


const DIRECTION_PLATFORM_TO_AGENT: u8 = 1;


const KIND_DATA: u8 = 0;


const KIND_END: u8 = 1;


const KIND_RESIZE: u8 = 2;


const KIND_TICK: u8 = 3;


const COUNT_BYTES: usize = 8;


const DIMENSION_BYTES: usize = 2;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Agent,
    Platform,
}


#[doc = "The sending half of one direction: its key, the counters and the limit; no `Debug`, no `Clone`, no conversion to the receiving half.\n\n```compile_fail\nfn show(state: &agent_command::shell_frame::SendState) -> String {\n    format!(\"{state:?}\")\n}\n```\n\n```compile_fail\nfn reset(state: &mut agent_command::shell_frame::SendState) {\n    state.next = 0;\n}\n```\n"]
pub struct SendState {
    key: Zeroizing<[u8; FRAME_KEY_BYTES]>,
    sender: Role,
    next: u64,
    data_bytes: u64,
    ended: bool,
    limit: u64,
    seal: SealFault,
}


#[doc = "The receiving half of one direction; it can only open, never seal.\n\n```compile_fail\nfn show(state: &agent_command::shell_frame::ReceiveState) -> String {\n    format!(\"{state:?}\")\n}\n```\n"]
pub struct ReceiveState {
    key: Zeroizing<[u8; FRAME_KEY_BYTES]>,
    sender: Role,
    next: u64,
    data_bytes: u64,
    ended: bool,
    limit: u64,
}


#[doc = "The two directions of one side: `send` is sealed by this side, `receive` is opened by it.\n\n```compile_fail\nuse agent_command::shell_frame::{seal, Channel, Outgoing};\nfn seal_on_receive(channel: &mut Channel) {\n    let _ = seal(&mut channel.receive, &Outgoing::Tick);\n}\n```\n\n```compile_fail\nuse agent_command::shell_frame::{open, Channel};\nfn open_on_send(channel: &mut Channel, frame: &[u8]) {\n    let _ = open(&mut channel.send, frame);\n}\n```\n\n```compile_fail\nuse agent_command::shell_frame::Channel;\nfn swap(channel: &mut Channel) {\n    std::mem::swap(&mut channel.send, &mut channel.receive);\n}\n```\n"]
pub struct Channel {
    pub send: SendState,
    pub receive: ReceiveState,
}


/// The two failure doubles of a channel: function pointers that receive nothing but the role, so no key, nonce or body reaches them.
#[derive(Clone, Copy)]
pub struct Faults {
    pub derive: DeriveFault,
    pub seal: SealFault,
}


/// What a side asks to send: data is 1 to `MAX_SHELL_DATA_BYTES`, the end carries the sender's own counts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outgoing<'data> {
    Data(&'data [u8]),
    End { reason: u8 },
    Resize { cols: u16, rows: u16 },
    Tick,
}


#[doc = "What an opened frame holds; the data is wiped on drop and the type has no `Debug`.\n\n```compile_fail\nfn show(message: &agent_command::shell_frame::Message) -> String {\n    format!(\"{message:?}\")\n}\n```\n"]
#[derive(PartialEq, Eq)]
pub enum Message {
    Data(Zeroizing<Vec<u8>>),
    End { reason: u8, frames: u64, bytes: u64 },
    Resize { cols: u16, rows: u16 },
    Tick,
}


/// The role on the other end.
fn peer_of(role: Role) -> Role {
    match role {
        Role::Agent => Role::Platform,
        Role::Platform => Role::Agent,
    }
}


/// The direction byte of the frames this role sends.
fn direction_byte(sender: Role) -> u8 {
    match sender {
        Role::Agent => DIRECTION_AGENT_TO_PLATFORM,
        Role::Platform => DIRECTION_PLATFORM_TO_AGENT,
    }
}


/// The HKDF-SHA256 expansion of one key; an output over 255 blocks is refused.
fn expand_okm(ikm: &[u8; FRAME_KEY_BYTES], info: &[u8], okm: &mut [u8]) -> Result<(), InvalidLength> {
    Hkdf::<Sha256>::new(None, ikm).expand(info, okm)
}


/// A length-prefixed field of the `info`; the identities are checked before, so the length fits.
fn push_info_field(info: &mut Vec<u8>, field: &str) {
    info.extend_from_slice(&(field.len() as u16).to_be_bytes());
    info.extend_from_slice(field.as_bytes());
}


/// `info` is the label, the direction byte, then tenant, agent and session id length-prefixed.
fn frame_info(sender: Role, tenant: &str, agent: &str, session_id: &str) -> Vec<u8> {
    let mut info = Vec::with_capacity(FRAME_LABEL.len() + KIND_BYTES + MAX_CLAIM_IDENTITY_BYTES + MAX_CLAIM_IDENTITY_BYTES + MAX_SESSION_ID_BYTES);
    info.extend_from_slice(FRAME_LABEL);
    info.push(direction_byte(sender));
    [tenant, agent, session_id].iter().for_each(|field| push_info_field(&mut info, field));
    info
}


#[doc = "Both directions of `role`, each counting from 0; the secret is consumed, so one secret gives one channel.\n\n```compile_fail\nuse agent_command::shell_claim::ShellSecret;\nuse agent_command::shell_frame::{open_channel, Role};\nfn twice(secret: ShellSecret) {\n    let _first = open_channel(secret, Role::Agent, \"t\", \"a\", \"s\");\n    let _second = open_channel(secret, Role::Agent, \"t\", \"a\", \"s\");\n}\n```\n\n```compile_fail\nuse agent_command::shell_claim::ShellSecret;\nuse agent_command::shell_frame::{open_channel, Role};\nfn borrowed(secret: &ShellSecret) {\n    let _channel = open_channel(secret, Role::Agent, \"t\", \"a\", \"s\");\n}\n```\n"]
pub fn open_channel(secret: ShellSecret, role: Role, tenant: &str, agent: &str, session_id: &str) -> Result<Channel, FrameError> {
    open_channel_limited(secret, role, [tenant, agent, session_id], MAX_FRAMES_PER_KEY)
}


/// `open_channel` with a smaller frame limit per direction (never above `MAX_FRAMES_PER_KEY`), for tests.
pub fn open_channel_limited(secret: ShellSecret, role: Role, ids: [&str; IDENTITY_COUNT], limit: u64) -> Result<Channel, FrameError> {
    open_channel_with(secret, role, ids, limit, production_faults())
}


/// The production doubles: neither ever fails.
fn production_faults() -> Faults {
    Faults {
        derive: no_derive_fault,
        seal: no_seal_fault,
    }
}


fn no_derive_fault(_sender: Role) -> Result<(), InvalidLength> {
    Ok(())
}


fn no_seal_fault() -> Result<(), AeadError> {
    Ok(())
}


/// `open_channel_limited` with the two failure doubles bound at construction; they receive no key, nonce or body.
pub fn open_channel_with(secret: ShellSecret, role: Role, ids: [&str; IDENTITY_COUNT], limit: u64, faults: Faults) -> Result<Channel, FrameError> {
    let capped = limit.min(MAX_FRAMES_PER_KEY);
    let send_key = derive_frame_key(&secret, role, ids, faults.derive)?;
    let receive_key = derive_frame_key(&secret, peer_of(role), ids, faults.derive)?;
    Ok(Channel {
        send: SendState {
            key: send_key,
            sender: role,
            next: 0,
            data_bytes: 0,
            ended: false,
            limit: capped,
            seal: faults.seal,
        },
        receive: ReceiveState {
            key: receive_key,
            sender: peer_of(role),
            next: 0,
            data_bytes: 0,
            ended: false,
            limit: capped,
        },
    })
}


/// HKDF-SHA256 over the secret, the only derivation from a `ShellSecret`.
fn derive_frame_key(
    secret: &ShellSecret,
    sender: Role,
    ids: [&str; IDENTITY_COUNT],
    derive_fault: DeriveFault,
) -> Result<Zeroizing<[u8; FRAME_KEY_BYTES]>, FrameError> {
    let [tenant, agent, session_id] = ids;
    check_shell_identities(tenant, agent, session_id)?;
    let mut key = Zeroizing::new([u8::MIN; FRAME_KEY_BYTES]);
    derive_fault(sender)
        .and_then(|()| {
            expand_okm(
                shell_secret_bytes(secret),
                &frame_info(sender, tenant, agent, session_id),
                key.as_mut_slice(),
            )
        })
        .map_err(|_| FrameError::Derive)?;
    Ok(key)
}


/// The next sequence this side will seal.
pub fn send_next(state: &SendState) -> u64 {
    state.next
}


/// The next sequence this side will accept.
pub fn receive_next(state: &ReceiveState) -> u64 {
    state.next
}


/// Whether this side sent its end.
pub fn send_ended(state: &SendState) -> bool {
    state.ended
}


/// Whether a valid end closed the receiving direction.
pub fn receive_ended(state: &ReceiveState) -> bool {
    state.ended
}


/// The frame limit of the sending direction.
pub fn frame_limit(state: &SendState) -> u64 {
    state.limit
}


/// The nonce is four zero bytes then the sequence, big endian.
fn frame_nonce(sequence: u64) -> Nonce {
    let mut bytes = [u8::MIN; NONCE_PREFIX_BYTES + SEQUENCE_BYTES];
    bytes
        .iter_mut()
        .skip(NONCE_PREFIX_BYTES)
        .zip(sequence.to_be_bytes())
        .for_each(|(target, source)| *target = source);
    Nonce::from(bytes)
}


/// The associated data is the direction byte then the sequence, big endian.
fn frame_aad(sender: Role, sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(KIND_BYTES + SEQUENCE_BYTES);
    aad.push(direction_byte(sender));
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}


/// The cipher of one direction.
fn frame_cipher(key: &[u8; FRAME_KEY_BYTES]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&Key::from(*key))
}


/// Kind byte then payload, checked for this direction; the buffer is wiped on drop.
fn outgoing_plaintext(state: &SendState, outgoing: &Outgoing) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut plain = Zeroizing::new(Vec::with_capacity(MAX_SHELL_FRAME_BYTES));
    match outgoing {
        Outgoing::Data(bytes) if (1..=MAX_SHELL_DATA_BYTES).contains(&bytes.len()) => {
            plain.push(KIND_DATA);
            plain.extend_from_slice(bytes);
            Ok(plain)
        }
        Outgoing::Data(_) => Err(FrameError::DataSize),
        Outgoing::End { reason } => {
            plain.push(KIND_END);
            plain.push(*reason);
            plain.extend_from_slice(&state.next.to_be_bytes());
            plain.extend_from_slice(&state.data_bytes.to_be_bytes());
            Ok(plain)
        }
        Outgoing::Resize { .. } if state.sender != Role::Platform => Err(FrameError::WrongDirection),
        Outgoing::Resize { cols, rows } if valid_dimension(*cols) && valid_dimension(*rows) => {
            plain.push(KIND_RESIZE);
            plain.extend_from_slice(&cols.to_be_bytes());
            plain.extend_from_slice(&rows.to_be_bytes());
            Ok(plain)
        }
        Outgoing::Resize { .. } => Err(FrameError::Resize),
        Outgoing::Tick => {
            plain.push(KIND_TICK);
            Ok(plain)
        }
    }
}


/// A terminal side is 1 to `MAX_TERMINAL_DIMENSION`.
fn valid_dimension(value: u16) -> bool {
    (1..=MAX_TERMINAL_DIMENSION).contains(&value)
}


/// Seals one frame: `sequence || ciphertext`; the counter moves only after the seal succeeded, and nothing is sealed after an end.
pub fn seal(state: &mut SendState, outgoing: &Outgoing) -> Result<Vec<u8>, FrameError> {
    if state.ended {
        Err(FrameError::Ended)
    } else if state.next >= state.limit {
        Err(FrameError::Exhausted)
    } else {
        let mut body = outgoing_plaintext(state, outgoing)?;
        let sequence = state.next;
        let tag = (state.seal)()
            .and_then(|()| encrypt_body(state, body.as_mut_slice()))
            .map_err(|_| FrameError::Seal)?;
        let mut frame = Vec::with_capacity(SEQUENCE_BYTES + body.len() + TAG_BYTES);
        frame.extend_from_slice(&sequence.to_be_bytes());
        frame.extend_from_slice(&body);
        frame.extend_from_slice(&tag);
        state.next = state.next.saturating_add(1);
        match outgoing {
            Outgoing::Data(bytes) => state.data_bytes = state.data_bytes.saturating_add(bytes.len() as u64),
            Outgoing::End { .. } => state.ended = true,
            Outgoing::Resize { .. } | Outgoing::Tick => {}
        }
        Ok(frame)
    }
}


/// The production encryption: nonce and associated data come from the state's own counter.
fn encrypt_body(state: &SendState, body: &mut [u8]) -> Result<Tag, AeadError> {
    frame_cipher(&state.key).encrypt_inout_detached(&frame_nonce(state.next), &frame_aad(state.sender, state.next), body.into())
}


/// Opens the next frame of a direction: the size is checked before any decryption, then the exact next sequence, then the tag.
pub fn open(state: &mut ReceiveState, frame: &[u8]) -> Result<Message, FrameError> {
    if frame.len() > MAX_SHELL_FRAME_BYTES {
        Err(FrameError::TooLarge)
    } else if state.ended {
        Err(FrameError::Ended)
    } else if state.next >= state.limit {
        Err(FrameError::Exhausted)
    } else {
        let (sequence_bytes, sealed) = frame.split_first_chunk::<SEQUENCE_BYTES>().ok_or(FrameError::Open)?;
        let sequence = u64::from_be_bytes(*sequence_bytes);
        if sequence != state.next {
            Err(FrameError::Sequence)
        } else {
            let (ciphertext, tag_bytes) = sealed.split_last_chunk::<TAG_BYTES>().ok_or(FrameError::Open)?;
            let mut body = Zeroizing::new(ciphertext.to_vec());
            frame_cipher(&state.key)
                .decrypt_inout_detached(
                    &frame_nonce(sequence),
                    &frame_aad(state.sender, sequence),
                    body.as_mut_slice().into(),
                    &Tag::from(*tag_bytes),
                )
                .map_err(|_| FrameError::Open)?;
            let message = parse_message(state, &body)?;
            state.next = state.next.saturating_add(1);
            match &message {
                Message::Data(bytes) => state.data_bytes = state.data_bytes.saturating_add(bytes.len() as u64),
                Message::End { .. } => state.ended = true,
                Message::Resize { .. } | Message::Tick => {}
            }
            Ok(message)
        }
    }
}


/// Decodes an authenticated body; every shape error is `Open`, and the end's counts must equal this side's own.
fn parse_message(state: &ReceiveState, body: &[u8]) -> Result<Message, FrameError> {
    let (kind, payload) = body.split_first().ok_or(FrameError::Open)?;
    match *kind {
        KIND_DATA if (1..=MAX_SHELL_DATA_BYTES).contains(&payload.len()) => Ok(Message::Data(Zeroizing::new(payload.to_vec()))),
        KIND_END => {
            let (reason, after_reason) = payload.split_first().ok_or(FrameError::Open)?;
            let (frames, after_frames) = after_reason.split_first_chunk::<COUNT_BYTES>().ok_or(FrameError::Open)?;
            let (bytes, tail) = after_frames.split_first_chunk::<COUNT_BYTES>().ok_or(FrameError::Open)?;
            let (frames_count, bytes_count) = (u64::from_be_bytes(*frames), u64::from_be_bytes(*bytes));
            if !tail.is_empty() {
                Err(FrameError::Open)
            } else if frames_count != state.next || bytes_count != state.data_bytes {
                Err(FrameError::EndCounts)
            } else {
                Ok(Message::End {
                    reason: *reason,
                    frames: frames_count,
                    bytes: bytes_count,
                })
            }
        }
        KIND_RESIZE if state.sender == Role::Platform => {
            let (cols, after_cols) = payload.split_first_chunk::<DIMENSION_BYTES>().ok_or(FrameError::Open)?;
            let (rows, tail) = after_cols.split_first_chunk::<DIMENSION_BYTES>().ok_or(FrameError::Open)?;
            let (cols_value, rows_value) = (u16::from_be_bytes(*cols), u16::from_be_bytes(*rows));
            if tail.is_empty() && valid_dimension(cols_value) && valid_dimension(rows_value) {
                Ok(Message::Resize {
                    cols: cols_value,
                    rows: rows_value,
                })
            } else {
                Err(FrameError::Open)
            }
        }
        KIND_TICK if payload.is_empty() => Ok(Message::Tick),
        _ => Err(FrameError::Open),
    }
}
