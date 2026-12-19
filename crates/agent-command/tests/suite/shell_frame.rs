use crate::common::types::TestResult;
use agent_command::error::{ClaimError, FrameError};
use agent_command::shell_claim::{new_shell_secret, ShellSecret};
use agent_command::shell_frame::{
    derive_frame_key, derive_keys, derive_keys_with, expand_okm, open, open_channel, peer_of, seal, seal_with, Channel, FrameState, Message,
    Outgoing, Role, FRAME_LABEL, MAX_FRAMES_PER_KEY, MAX_SHELL_DATA_BYTES, MAX_SHELL_FRAME_BYTES, MAX_TERMINAL_DIMENSION,
};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Key, KeyInit, Nonce};
use hkdf::{Hkdf, InvalidLength};
use sha2_11::Sha256;


const TENANT: &str = "acme";


const AGENT: &str = "agent-1";


const SESSION: &str = "Sess.ion_1-abc";


const OTHER_SESSION: &str = "Sess.ion_2-abc";


const FILL: u8 = 0x42;


const OTHER_FILL: u8 = 0x43;


const SECRET_BYTES: usize = 32;


const TICK_FRAME_BYTES: usize = 25;


const SEQUENCE_PREFIX: usize = 8;


const KIND_DATA: u8 = 0;


const KIND_END: u8 = 1;


const KIND_RESIZE: u8 = 2;


const KIND_TICK: u8 = 3;


const KIND_UNKNOWN: u8 = 9;


const COLS: u16 = 80;


const ROWS: u16 = 24;


const REASON: u8 = 7;


const FRAME_COUNT: u64 = 3;


const SHORT_FRAME_LENGTHS: usize = 24;


const LONG_COUNT: u64 = 5;


const TWO: u64 = 2;


const THREE: u64 = 3;


const NONCE_PREFIX: usize = 4;


const OVERSIZED_OKM: usize = 8_161;


fn fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL);
    Ok(())
}


fn other_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(OTHER_FILL);
    Ok(())
}


fn secret() -> Result<ShellSecret, Box<dyn std::error::Error>> {
    Ok(new_shell_secret(fill)?)
}


fn pair() -> Result<(Channel, Channel), Box<dyn std::error::Error>> {
    let shared = secret()?;
    Ok((
        open_channel(&shared, Role::Agent, TENANT, AGENT, SESSION)?,
        open_channel(&shared, Role::Platform, TENANT, AGENT, SESSION)?,
    ))
}


fn forge(state: &FrameState, sequence: u64, body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut nonce_bytes = vec![u8::MIN; NONCE_PREFIX];
    nonce_bytes.extend_from_slice(&sequence.to_be_bytes());
    let mut aad = vec![if state.sender == Role::Agent { 0 } else { 1 }];
    aad.extend_from_slice(&sequence.to_be_bytes());
    let cipher = ChaCha20Poly1305::new(&Key::from(*state.key));
    let mut buffer = body.to_vec();
    let tag = cipher
        .encrypt_inout_detached(&Nonce::try_from(nonce_bytes.as_slice())?, &aad, buffer.as_mut_slice().into())
        .map_err(|_| FrameError::Seal)?;
    let mut frame = sequence.to_be_bytes().to_vec();
    frame.extend_from_slice(&buffer);
    frame.extend_from_slice(&tag);
    Ok(frame)
}


fn flip(frame: &[u8], offset: usize) -> Vec<u8> {
    let mut copy = frame.to_vec();
    if let Some(byte) = copy.get_mut(offset) {
        *byte ^= 1;
    }
    copy
}


fn next_open(state: &mut FrameState, frame: &[u8]) -> Option<FrameError> {
    open(state, frame).err()
}


#[test]
fn every_kind_round_trips_both_ways() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    let data = seal(&mut agent.send, &Outgoing::Data(b"ls\n"))?;
    assert!(open(&mut platform.receive, &data)? == Message::Data(zeroize::Zeroizing::new(b"ls\n".to_vec())));
    let tick = seal(&mut agent.send, &Outgoing::Tick)?;
    assert_eq!(tick.len(), TICK_FRAME_BYTES);
    assert!(open(&mut platform.receive, &tick)? == Message::Tick);
    let resize = seal(&mut platform.send, &Outgoing::Resize { cols: COLS, rows: ROWS })?;
    assert!(open(&mut agent.receive, &resize)? == Message::Resize { cols: COLS, rows: ROWS });
    let reply = seal(&mut platform.send, &Outgoing::Data(b"x"))?;
    assert!(open(&mut agent.receive, &reply)? == Message::Data(zeroize::Zeroizing::new(b"x".to_vec())));
    let end = seal(&mut agent.send, &Outgoing::End { reason: REASON })?;
    assert!(
        open(&mut platform.receive, &end)?
            == Message::End {
                reason: REASON,
                frames: TWO,
                bytes: THREE
            }
    );
    Ok(())
}


#[test]
fn the_sequence_counts_from_zero_and_accepts_only_the_next() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    let frames = (0..FRAME_COUNT)
        .map(|_| seal(&mut agent.send, &Outgoing::Tick))
        .collect::<Result<Vec<_>, _>>()?;
    let [first, second, third] = frames.as_slice() else {
        Err("three frames")?
    };
    assert_eq!(first.get(..SEQUENCE_PREFIX), Some([0u8; SEQUENCE_PREFIX].as_slice()));
    assert_eq!(next_open(&mut platform.receive, third), Some(FrameError::Sequence));
    assert_eq!(next_open(&mut platform.receive, second), Some(FrameError::Sequence));
    open(&mut platform.receive, first)?;
    assert_eq!(next_open(&mut platform.receive, first), Some(FrameError::Sequence));
    open(&mut platform.receive, second)?;
    open(&mut platform.receive, third)?;
    assert_eq!(platform.receive.next, FRAME_COUNT);
    Ok(())
}


#[test]
fn a_frame_fed_to_its_own_senders_receive_side_is_refused() -> TestResult {
    let (mut agent, _platform) = pair()?;
    let frame = seal(&mut agent.send, &Outgoing::Tick)?;
    assert_eq!(next_open(&mut agent.receive, &frame), Some(FrameError::Open));
    assert_eq!(agent.receive.next, 0);
    Ok(())
}


#[test]
fn a_flipped_bit_at_every_offset_is_refused_and_does_not_advance() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    let frame = seal(&mut agent.send, &Outgoing::Data(b"abc"))?;
    (0..frame.len()).try_for_each(|offset| {
        let expected = if offset < SEQUENCE_PREFIX {
            FrameError::Sequence
        } else {
            FrameError::Open
        };
        if next_open(&mut platform.receive, &flip(&frame, offset)) == Some(expected) && platform.receive.next == 0 {
            Ok(())
        } else {
            Err(format!("offset {offset}"))
        }
    })?;
    open(&mut platform.receive, &frame)?;
    Ok(())
}


#[test]
fn a_truncated_frame_is_refused() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    let frame = seal(&mut agent.send, &Outgoing::Tick)?;
    (0..SHORT_FRAME_LENGTHS).try_for_each(|length| {
        let cut = frame.iter().take(length).copied().collect::<Vec<u8>>();
        if open(&mut platform.receive, &cut).is_err() {
            Ok(())
        } else {
            Err(format!("length {length}"))
        }
    })?;
    let mut short_sequence = vec![u8::MIN; SEQUENCE_PREFIX];
    short_sequence.extend_from_slice(&[1]);
    assert_eq!(next_open(&mut platform.receive, &short_sequence), Some(FrameError::Open));
    Ok(())
}


#[test]
fn data_and_frame_sizes_are_bounded() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    let largest = vec![FILL; MAX_SHELL_DATA_BYTES];
    let frame = seal(&mut agent.send, &Outgoing::Data(&largest))?;
    assert_eq!(frame.len(), MAX_SHELL_FRAME_BYTES);
    assert!(open(&mut platform.receive, &frame)? == Message::Data(zeroize::Zeroizing::new(largest.clone())));
    let too_big = vec![FILL; MAX_SHELL_DATA_BYTES + 1];
    assert_eq!(seal(&mut agent.send, &Outgoing::Data(&too_big)).err(), Some(FrameError::DataSize));
    assert_eq!(seal(&mut agent.send, &Outgoing::Data(&[])).err(), Some(FrameError::DataSize));
    assert_eq!(agent.send.next, 1);
    let oversized = vec![FILL; MAX_SHELL_FRAME_BYTES + 1];
    assert_eq!(next_open(&mut platform.receive, &oversized), Some(FrameError::TooLarge));
    let forged_large = forge(&agent.send, 1, &[&[KIND_DATA][..], &too_big].concat());
    let forged = forged_large?;
    assert_eq!(forged.len(), MAX_SHELL_FRAME_BYTES + 1);
    assert_eq!(next_open(&mut platform.receive, &forged), Some(FrameError::TooLarge));
    Ok(())
}


#[test]
fn authenticated_data_with_no_payload_is_refused() -> TestResult {
    let (agent, mut platform) = pair()?;
    let frame = forge(&agent.send, 0, &[KIND_DATA])?;
    assert_eq!(next_open(&mut platform.receive, &frame), Some(FrameError::Open));
    Ok(())
}


#[test]
fn resize_is_platform_to_agent_and_bounded() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    assert_eq!(
        seal(&mut agent.send, &Outgoing::Resize { cols: COLS, rows: ROWS }).err(),
        Some(FrameError::WrongDirection)
    );
    assert_eq!(agent.send.next, 0);
    let bad = [
        (0, ROWS),
        (COLS, 0),
        (MAX_TERMINAL_DIMENSION + 1, ROWS),
        (COLS, MAX_TERMINAL_DIMENSION + 1),
    ];
    bad.iter().try_for_each(|(cols, rows)| {
        if seal(&mut platform.send, &Outgoing::Resize { cols: *cols, rows: *rows }).err() == Some(FrameError::Resize) {
            Ok(())
        } else {
            Err("resize accepted")
        }
    })?;
    let edge = seal(
        &mut platform.send,
        &Outgoing::Resize {
            cols: MAX_TERMINAL_DIMENSION,
            rows: 1,
        },
    )?;
    assert!(
        open(&mut agent.receive, &edge)?
            == Message::Resize {
                cols: MAX_TERMINAL_DIMENSION,
                rows: 1
            }
    );
    let from_agent = forge(&agent.send, 0, &[&[KIND_RESIZE][..], &COLS.to_be_bytes(), &ROWS.to_be_bytes()].concat())?;
    assert_eq!(next_open(&mut platform.receive, &from_agent), Some(FrameError::Open));
    Ok(())
}


#[test]
fn authenticated_malformed_resizes_are_refused() -> TestResult {
    let (mut agent, platform) = pair()?;
    let cols = COLS.to_be_bytes();
    let rows = ROWS.to_be_bytes();
    let zero = 0u16.to_be_bytes();
    let over = (MAX_TERMINAL_DIMENSION + 1).to_be_bytes();
    let bodies = [
        vec![KIND_RESIZE],
        [&[KIND_RESIZE][..], &cols].concat(),
        [&[KIND_RESIZE][..], &cols, &rows, &[1]].concat(),
        [&[KIND_RESIZE][..], &zero, &rows].concat(),
        [&[KIND_RESIZE][..], &cols, &zero].concat(),
        [&[KIND_RESIZE][..], &over, &rows].concat(),
        [&[KIND_RESIZE][..], &cols, &over].concat(),
    ];
    bodies.iter().try_for_each(|body| {
        let frame = forge(&platform.send, 0, body).map_err(|error| error.to_string())?;
        if next_open(&mut agent.receive, &frame) == Some(FrameError::Open) {
            Ok(())
        } else {
            Err("malformed resize accepted".to_owned())
        }
    })?;
    Ok(())
}


#[test]
fn malformed_ticks_ends_and_kinds_are_refused() -> TestResult {
    let (agent, mut platform) = pair()?;
    let counts = [&0u64.to_be_bytes()[..], &0u64.to_be_bytes()].concat();
    let bodies = [
        Vec::new(),
        vec![KIND_UNKNOWN],
        vec![KIND_TICK, 1],
        vec![KIND_END],
        vec![KIND_END, REASON, 1],
        [&[KIND_END, REASON][..], &0u64.to_be_bytes()].concat(),
        [&[KIND_END, REASON][..], &0u64.to_be_bytes(), &[1, 1, 1]].concat(),
        [&[KIND_END, REASON][..], &counts, &[1]].concat(),
    ];
    bodies.iter().try_for_each(|body| {
        let frame = forge(&agent.send, 0, body).map_err(|error| error.to_string())?;
        if next_open(&mut platform.receive, &frame) == Some(FrameError::Open) {
            Ok(())
        } else {
            Err("malformed body accepted".to_owned())
        }
    })?;
    assert_eq!(platform.receive.next, 0);
    Ok(())
}


#[test]
fn the_end_carries_authenticated_counts_and_closes_the_direction() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    let wrong_frames = forge(
        &agent.send,
        0,
        &[&[KIND_END, REASON][..], &LONG_COUNT.to_be_bytes(), &0u64.to_be_bytes()].concat(),
    )?;
    assert_eq!(next_open(&mut platform.receive, &wrong_frames), Some(FrameError::EndCounts));
    open(&mut platform.receive, &seal(&mut agent.send, &Outgoing::Data(b"ab"))?)?;
    let wrong_bytes = forge(
        &agent.send,
        1,
        &[&[KIND_END, REASON][..], &1u64.to_be_bytes(), &LONG_COUNT.to_be_bytes()].concat(),
    )?;
    assert_eq!(next_open(&mut platform.receive, &wrong_bytes), Some(FrameError::EndCounts));
    assert!(!platform.receive.ended);
    let end = seal(&mut agent.send, &Outgoing::End { reason: REASON })?;
    assert!(
        open(&mut platform.receive, &end)?
            == Message::End {
                reason: REASON,
                frames: 1,
                bytes: TWO
            }
    );
    assert_eq!(seal(&mut agent.send, &Outgoing::Tick).err(), Some(FrameError::Ended));
    let later = forge(&agent.send, TWO, &[KIND_TICK])?;
    assert_eq!(next_open(&mut platform.receive, &later), Some(FrameError::Ended));
    Ok(())
}


#[test]
fn the_frame_counter_stops_at_the_key_limit() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    agent.send.next = MAX_FRAMES_PER_KEY - 1;
    platform.receive.next = MAX_FRAMES_PER_KEY - 1;
    let last = seal(&mut agent.send, &Outgoing::Tick)?;
    open(&mut platform.receive, &last)?;
    assert_eq!(seal(&mut agent.send, &Outgoing::Tick).err(), Some(FrameError::Exhausted));
    let beyond = forge(&agent.send, MAX_FRAMES_PER_KEY, &[KIND_TICK])?;
    assert_eq!(next_open(&mut platform.receive, &beyond), Some(FrameError::Exhausted));
    assert_eq!(agent.send.next, MAX_FRAMES_PER_KEY);
    Ok(())
}


#[test]
fn the_wire_format_is_pinned_by_an_independent_cipher() -> TestResult {
    let (agent, mut platform) = pair()?;
    let sequence = 0;
    let frame = forge(&agent.send, sequence, &[KIND_DATA, FILL])?;
    assert!(open(&mut platform.receive, &frame)? == Message::Data(zeroize::Zeroizing::new(vec![FILL])));
    let second = forge(&agent.send, 1, &[KIND_DATA, FILL])?;
    assert_ne!(frame.get(SEQUENCE_PREFIX..), second.get(SEQUENCE_PREFIX..));
    Ok(())
}


#[test]
fn the_sequence_is_in_the_nonce_and_the_frames_differ() -> TestResult {
    let (mut agent, _platform) = pair()?;
    let first = seal(&mut agent.send, &Outgoing::Data(b"same"))?;
    let second = seal(&mut agent.send, &Outgoing::Data(b"same"))?;
    assert_ne!(first.get(SEQUENCE_PREFIX..), second.get(SEQUENCE_PREFIX..));
    Ok(())
}


#[test]
fn keys_match_an_independent_hkdf_and_differ_by_direction_and_session() -> TestResult {
    let shared = secret()?;
    let expected = |direction: u8, session: &str| -> Result<[u8; SECRET_BYTES], Box<dyn std::error::Error>> {
        let mut info = FRAME_LABEL.to_vec();
        info.push(direction);
        [TENANT, AGENT, session]
            .iter()
            .try_for_each(|field| -> Result<(), Box<dyn std::error::Error>> {
                info.extend_from_slice(&u16::try_from(field.len())?.to_be_bytes());
                info.extend_from_slice(field.as_bytes());
                Ok(())
            })?;
        let mut key = [u8::MIN; SECRET_BYTES];
        Hkdf::<Sha256>::new(None, &[FILL; SECRET_BYTES])
            .expand(&info, &mut key)
            .map_err(|_| FrameError::Seal)?;
        Ok(key)
    };
    let agent = derive_keys(&shared, Role::Agent, TENANT, AGENT, SESSION)?;
    let platform = derive_keys(&shared, Role::Platform, TENANT, AGENT, SESSION)?;
    assert_eq!(*agent.send, expected(0, SESSION)?);
    assert_eq!(*agent.receive, expected(1, SESSION)?);
    assert_eq!(*agent.send, *platform.receive);
    assert_eq!(*agent.receive, *platform.send);
    assert_ne!(*agent.send, *agent.receive);
    let other_session = derive_keys(&shared, Role::Agent, TENANT, AGENT, OTHER_SESSION)?;
    assert_ne!(*agent.send, *other_session.send);
    let other_tenant = derive_frame_key(&shared, Role::Agent, "beta", AGENT, SESSION)?;
    let other_agent = derive_frame_key(&shared, Role::Agent, TENANT, "agent-2", SESSION)?;
    assert_ne!(*agent.send, *other_tenant);
    assert_ne!(*agent.send, *other_agent);
    let other_secret = derive_keys(&new_shell_secret(other_fill)?, Role::Agent, TENANT, AGENT, SESSION)?;
    assert_ne!(*agent.send, *other_secret.send);
    assert_eq!(peer_of(Role::Agent), Role::Platform);
    assert_eq!(peer_of(Role::Platform), Role::Agent);
    Ok(())
}


#[test]
fn a_frame_of_one_session_does_not_open_in_another() -> TestResult {
    let shared = secret()?;
    let mut agent = open_channel(&shared, Role::Agent, TENANT, AGENT, SESSION)?;
    let mut other = open_channel(&shared, Role::Platform, TENANT, AGENT, OTHER_SESSION)?;
    let frame = seal(&mut agent.send, &Outgoing::Tick)?;
    assert_eq!(next_open(&mut other.receive, &frame), Some(FrameError::Open));
    Ok(())
}


#[test]
fn invalid_identities_derive_nothing() -> TestResult {
    let shared = secret()?;
    assert_eq!(
        derive_keys(&shared, Role::Agent, "", AGENT, SESSION).err(),
        Some(FrameError::Identity(ClaimError::Tenant))
    );
    assert_eq!(
        open_channel(&shared, Role::Agent, TENANT, AGENT, "bad/id").err(),
        Some(FrameError::Identity(ClaimError::SessionId))
    );
    Ok(())
}


fn failing_expand(_ikm: &[u8; SECRET_BYTES], info: &[u8], _okm: &mut [u8]) -> Result<(), InvalidLength> {
    if info.get(FRAME_LABEL.len()) == Some(&1) {
        Err(InvalidLength)
    } else {
        Ok(())
    }
}


fn failing_encrypt(_state: &FrameState, _sequence: u64, _body: &mut [u8]) -> Result<chacha20poly1305::Tag, chacha20poly1305::Error> {
    Err(chacha20poly1305::Error)
}


#[test]
fn a_failing_expansion_derives_nothing_for_either_direction() -> TestResult {
    let shared = secret()?;
    assert_eq!(
        derive_keys_with(&shared, Role::Agent, [TENANT, AGENT, SESSION], failing_expand).err(),
        Some(FrameError::Derive)
    );
    assert_eq!(
        derive_keys_with(&shared, Role::Platform, [TENANT, AGENT, SESSION], failing_expand).err(),
        Some(FrameError::Derive)
    );
    let mut oversized = vec![u8::MIN; OVERSIZED_OKM];
    assert!(expand_okm(&[FILL; SECRET_BYTES], b"info", &mut oversized).is_err());
    Ok(())
}


#[test]
fn a_failing_encryption_seals_nothing_and_keeps_the_counter() -> TestResult {
    let (mut agent, _platform) = pair()?;
    assert_eq!(seal_with(&mut agent.send, &Outgoing::Tick, failing_encrypt).err(), Some(FrameError::Seal));
    assert_eq!(agent.send.next, 0);
    assert!(!agent.send.ended);
    Ok(())
}
