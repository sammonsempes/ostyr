use crate::common::types::TestResult;
use agent_command::error::{ClaimError, FrameError};
use agent_command::shell_claim::{new_shell_secret, ShellSecret};
use agent_command::shell_frame::{
    frame_limit, open, open_channel, open_channel_limited, open_channel_with, receive_ended, receive_next, seal, send_ended, send_next, Channel,
    Faults, Message, Outgoing, ReceiveState, Role, FRAME_LABEL, IDENTITY_COUNT, MAX_FRAMES_PER_KEY, MAX_SHELL_DATA_BYTES, MAX_SHELL_FRAME_BYTES,
    MAX_TERMINAL_DIMENSION,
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


const KEY_LIMIT: u64 = 4_294_967_296;


const THREE: u64 = 3;


const NONCE_PREFIX: usize = 4;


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
    Ok((
        open_channel(secret()?, Role::Agent, TENANT, AGENT, SESSION)?,
        open_channel(secret()?, Role::Platform, TENANT, AGENT, SESSION)?,
    ))
}


fn expected_key(fill_byte: u8, direction: u8, ids: [&str; IDENTITY_COUNT]) -> Result<[u8; SECRET_BYTES], Box<dyn std::error::Error>> {
    let mut info = FRAME_LABEL.to_vec();
    info.push(direction);
    ids.iter().try_for_each(|field| -> Result<(), Box<dyn std::error::Error>> {
        info.extend_from_slice(&u16::try_from(field.len())?.to_be_bytes());
        info.extend_from_slice(field.as_bytes());
        Ok(())
    })?;
    let mut key = [u8::MIN; SECRET_BYTES];
    Hkdf::<Sha256>::new(None, &[fill_byte; SECRET_BYTES])
        .expand(&info, &mut key)
        .map_err(|_| FrameError::Seal)?;
    Ok(key)
}


fn forge_with(fill_byte: u8, ids: [&str; IDENTITY_COUNT], sender: Role, sequence: u64, body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut nonce_bytes = vec![u8::MIN; NONCE_PREFIX];
    nonce_bytes.extend_from_slice(&sequence.to_be_bytes());
    let direction = if sender == Role::Agent { 0 } else { 1 };
    let mut aad = vec![direction];
    aad.extend_from_slice(&sequence.to_be_bytes());
    let key = expected_key(fill_byte, direction, ids)?;
    let cipher = ChaCha20Poly1305::new(&Key::from(key));
    let mut buffer = body.to_vec();
    let tag = cipher
        .encrypt_inout_detached(&Nonce::try_from(nonce_bytes.as_slice())?, &aad, buffer.as_mut_slice().into())
        .map_err(|_| FrameError::Seal)?;
    let mut frame = sequence.to_be_bytes().to_vec();
    frame.extend_from_slice(&buffer);
    frame.extend_from_slice(&tag);
    Ok(frame)
}


fn forge(sender: Role, sequence: u64, body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    forge_with(FILL, [TENANT, AGENT, SESSION], sender, sequence, body)
}


fn flip(frame: &[u8], offset: usize) -> Vec<u8> {
    let mut copy = frame.to_vec();
    if let Some(byte) = copy.get_mut(offset) {
        *byte ^= 1;
    }
    copy
}


fn next_open(state: &mut ReceiveState, frame: &[u8]) -> Option<FrameError> {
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
    assert_eq!(receive_next(&platform.receive), FRAME_COUNT);
    Ok(())
}


#[test]
fn a_frame_fed_to_its_own_senders_receive_side_is_refused() -> TestResult {
    let (mut agent, _platform) = pair()?;
    let frame = seal(&mut agent.send, &Outgoing::Tick)?;
    assert_eq!(next_open(&mut agent.receive, &frame), Some(FrameError::Open));
    assert_eq!(receive_next(&agent.receive), 0);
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
        if next_open(&mut platform.receive, &flip(&frame, offset)) == Some(expected) && receive_next(&platform.receive) == 0 {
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
    assert_eq!(send_next(&agent.send), 1);
    let oversized = vec![FILL; MAX_SHELL_FRAME_BYTES + 1];
    assert_eq!(next_open(&mut platform.receive, &oversized), Some(FrameError::TooLarge));
    let forged_large = forge(Role::Agent, 1, &[&[KIND_DATA][..], &too_big].concat());
    let forged = forged_large?;
    assert_eq!(forged.len(), MAX_SHELL_FRAME_BYTES + 1);
    assert_eq!(next_open(&mut platform.receive, &forged), Some(FrameError::TooLarge));
    Ok(())
}


#[test]
fn authenticated_data_with_no_payload_is_refused() -> TestResult {
    let (_agent, mut platform) = pair()?;
    let frame = forge(Role::Agent, 0, &[KIND_DATA])?;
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
    assert_eq!(send_next(&agent.send), 0);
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
    let from_agent = forge(Role::Agent, 0, &[&[KIND_RESIZE][..], &COLS.to_be_bytes(), &ROWS.to_be_bytes()].concat())?;
    assert_eq!(next_open(&mut platform.receive, &from_agent), Some(FrameError::Open));
    Ok(())
}


#[test]
fn authenticated_malformed_resizes_are_refused() -> TestResult {
    let (mut agent, _platform) = pair()?;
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
        let frame = forge(Role::Platform, 0, body).map_err(|error| error.to_string())?;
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
    let (_agent, mut platform) = pair()?;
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
        let frame = forge(Role::Agent, 0, body).map_err(|error| error.to_string())?;
        if next_open(&mut platform.receive, &frame) == Some(FrameError::Open) {
            Ok(())
        } else {
            Err("malformed body accepted".to_owned())
        }
    })?;
    assert_eq!(receive_next(&platform.receive), 0);
    Ok(())
}


#[test]
fn the_end_carries_authenticated_counts_and_closes_the_direction() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    let wrong_frames = forge(
        Role::Agent,
        0,
        &[&[KIND_END, REASON][..], &LONG_COUNT.to_be_bytes(), &0u64.to_be_bytes()].concat(),
    )?;
    assert_eq!(next_open(&mut platform.receive, &wrong_frames), Some(FrameError::EndCounts));
    open(&mut platform.receive, &seal(&mut agent.send, &Outgoing::Data(b"ab"))?)?;
    let wrong_bytes = forge(
        Role::Agent,
        1,
        &[&[KIND_END, REASON][..], &1u64.to_be_bytes(), &LONG_COUNT.to_be_bytes()].concat(),
    )?;
    assert_eq!(next_open(&mut platform.receive, &wrong_bytes), Some(FrameError::EndCounts));
    assert!(!receive_ended(&platform.receive));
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
    let later = forge(Role::Agent, TWO, &[KIND_TICK])?;
    assert_eq!(next_open(&mut platform.receive, &later), Some(FrameError::Ended));
    Ok(())
}


#[test]
fn the_frame_counter_stops_at_the_injected_limit() -> TestResult {
    let ids = [TENANT, AGENT, SESSION];
    let mut agent = open_channel_limited(secret()?, Role::Agent, ids, TWO)?;
    let mut platform = open_channel_limited(secret()?, Role::Platform, ids, TWO)?;
    (0..TWO).try_for_each(|_| -> TestResult {
        let frame = seal(&mut agent.send, &Outgoing::Tick)?;
        open(&mut platform.receive, &frame)?;
        Ok(())
    })?;
    assert_eq!(seal(&mut agent.send, &Outgoing::Tick).err(), Some(FrameError::Exhausted));
    let beyond = forge(Role::Agent, TWO, &[KIND_TICK])?;
    assert_eq!(next_open(&mut platform.receive, &beyond), Some(FrameError::Exhausted));
    assert_eq!(send_next(&agent.send), TWO);
    assert_eq!(MAX_FRAMES_PER_KEY, KEY_LIMIT);
    Ok(())
}


#[test]
fn an_oversized_limit_is_clamped_to_the_maximum() -> TestResult {
    let ids = [TENANT, AGENT, SESSION];
    let channel = open_channel_limited(secret()?, Role::Agent, ids, u64::MAX)?;
    assert_eq!(frame_limit(&channel.send), MAX_FRAMES_PER_KEY);
    Ok(())
}


#[test]
fn both_directions_are_pinned_byte_for_byte_by_the_independent_cipher() -> TestResult {
    let (mut agent, mut platform) = pair()?;
    let from_platform = forge(Role::Platform, 0, &[KIND_TICK])?;
    assert_eq!(seal(&mut platform.send, &Outgoing::Tick)?, from_platform);
    assert!(open(&mut agent.receive, &from_platform)? == Message::Tick);
    let from_agent = forge(Role::Agent, 0, &[KIND_TICK])?;
    assert_eq!(seal(&mut agent.send, &Outgoing::Tick)?, from_agent);
    assert_ne!(from_agent, from_platform);
    Ok(())
}


#[test]
fn no_production_source_calls_the_injected_forms() -> TestResult {
    let output = std::process::Command::new("grep")
        .args(["-rl", "--include=*.rs", "shell_frame", concat!(env!("CARGO_MANIFEST_DIR"), "/..")])
        .output()?;
    let listing = String::from_utf8(output.stdout)?;
    let offenders = listing
        .lines()
        .filter(|path| path.contains("/src/") && !path.ends_with("/agent-command/src/shell_frame.rs"))
        .filter(|path| std::fs::read_to_string(path).is_ok_and(|text| ["open_channel_with", "Faults"].iter().any(|name| text.contains(name))))
        .collect::<Vec<_>>();
    assert!(!listing.is_empty());
    assert!(offenders.is_empty());
    Ok(())
}


#[test]
fn the_wire_format_is_pinned_by_an_independent_cipher() -> TestResult {
    let (_agent, mut platform) = pair()?;
    let sequence = 0;
    let frame = forge(Role::Agent, sequence, &[KIND_DATA, FILL])?;
    assert!(open(&mut platform.receive, &frame)? == Message::Data(zeroize::Zeroizing::new(vec![FILL])));
    let second = forge(Role::Agent, 1, &[KIND_DATA, FILL])?;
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
fn keys_match_an_independent_hkdf_and_differ_by_direction_session_tenant_agent_and_secret() -> TestResult {
    let tick = [KIND_TICK];
    let sealed = |role: Role, session: &str, tenant: &str, agent: &str, fill_fn: fn(&mut [u8]) -> Result<(), getrandom::Error>| {
        let mut channel = open_channel(new_shell_secret(fill_fn)?, role, tenant, agent, session)?;
        Ok::<Vec<u8>, Box<dyn std::error::Error>>(seal(&mut channel.send, &Outgoing::Tick)?)
    };
    let agent = sealed(Role::Agent, SESSION, TENANT, AGENT, fill)?;
    let platform = sealed(Role::Platform, SESSION, TENANT, AGENT, fill)?;
    assert_eq!(agent, forge_with(FILL, [TENANT, AGENT, SESSION], Role::Agent, 0, &tick)?);
    assert_eq!(platform, forge_with(FILL, [TENANT, AGENT, SESSION], Role::Platform, 0, &tick)?);
    assert_ne!(agent, platform);
    assert_ne!(agent, sealed(Role::Agent, OTHER_SESSION, TENANT, AGENT, fill)?);
    assert_ne!(agent, sealed(Role::Agent, SESSION, "beta", AGENT, fill)?);
    assert_ne!(agent, sealed(Role::Agent, SESSION, TENANT, "agent-2", fill)?);
    assert_ne!(agent, sealed(Role::Agent, SESSION, TENANT, AGENT, other_fill)?);
    assert_eq!(
        sealed(Role::Agent, SESSION, TENANT, AGENT, other_fill)?,
        forge_with(OTHER_FILL, [TENANT, AGENT, SESSION], Role::Agent, 0, &tick)?
    );
    Ok(())
}


#[test]
fn a_frame_of_one_session_does_not_open_in_another() -> TestResult {
    let mut agent = open_channel(secret()?, Role::Agent, TENANT, AGENT, SESSION)?;
    let mut other = open_channel(secret()?, Role::Platform, TENANT, AGENT, OTHER_SESSION)?;
    let frame = seal(&mut agent.send, &Outgoing::Tick)?;
    assert_eq!(next_open(&mut other.receive, &frame), Some(FrameError::Open));
    Ok(())
}


#[test]
fn invalid_identities_derive_nothing() -> TestResult {
    assert_eq!(
        open_channel(secret()?, Role::Agent, "", AGENT, SESSION).err(),
        Some(FrameError::Identity(ClaimError::Tenant))
    );
    assert_eq!(
        open_channel(secret()?, Role::Agent, TENANT, AGENT, "bad/id").err(),
        Some(FrameError::Identity(ClaimError::SessionId))
    );
    Ok(())
}


fn failing_derive(sender: Role) -> Result<(), InvalidLength> {
    if sender == Role::Platform {
        Err(InvalidLength)
    } else {
        Ok(())
    }
}


fn working_derive(_sender: Role) -> Result<(), InvalidLength> {
    Ok(())
}


fn failing_seal() -> Result<(), chacha20poly1305::Error> {
    Err(chacha20poly1305::Error)
}


fn working_seal() -> Result<(), chacha20poly1305::Error> {
    Ok(())
}


#[test]
fn a_failing_derivation_opens_no_channel_for_either_direction() -> TestResult {
    let ids = [TENANT, AGENT, SESSION];
    let faults = Faults {
        derive: failing_derive,
        seal: working_seal,
    };
    assert_eq!(
        open_channel_with(secret()?, Role::Agent, ids, MAX_FRAMES_PER_KEY, faults).err(),
        Some(FrameError::Derive)
    );
    assert_eq!(
        open_channel_with(secret()?, Role::Platform, ids, MAX_FRAMES_PER_KEY, faults).err(),
        Some(FrameError::Derive)
    );
    Ok(())
}


#[test]
fn a_failing_seal_emits_nothing_and_keeps_the_counter() -> TestResult {
    let ids = [TENANT, AGENT, SESSION];
    let mut agent = open_channel_with(
        secret()?,
        Role::Agent,
        ids,
        MAX_FRAMES_PER_KEY,
        Faults {
            derive: working_derive,
            seal: failing_seal,
        },
    )?;
    assert_eq!(seal(&mut agent.send, &Outgoing::Tick).err(), Some(FrameError::Seal));
    assert_eq!(send_next(&agent.send), 0);
    assert!(!send_ended(&agent.send));
    Ok(())
}
