use crate::common::types::TestResult;
use crate::common::{setup, signing_key, KEY_ID, NOW, RELAY_SEED, TENANT};
use data_encoding::HEXLOWER;
use remote_desktop::device::issue_device_token;
use remote_desktop::error::PairError;
use remote_desktop::model::{DeviceTarget, IssuedDevice, Role, ISSUE_LIFETIME_SECONDS, NONCE_LENGTH};
use remote_desktop::sign::{memory_signer, os_random};
use remote_desktop::token::verify_token;
use remote_desktop::types::{BoxError, KeyWindow, SessionId, SignerFn};
use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;


const DEVICE_PEER: &str = "device-01";


const SESSION: SessionId = [7; 16];


const LEAD: u64 = 10;


const TAIL: u64 = 1_000;


const WINDOW: KeyWindow = (NOW - LEAD, NOW + TAIL);


const MARKER: &str = "SECRETMARKER";


const PASSWORD_LENGTH: usize = 32;


fn counting_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer
        .iter_mut()
        .enumerate()
        .for_each(|(index, byte)| *byte = byte.wrapping_add(u8::try_from(index).unwrap_or(0)));
    Ok(())
}


fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn marker_signer() -> Box<SignerFn> {
    Box::new(|_message| Err(BoxError::from(MARKER)))
}


fn target<'a>(scope: &'a str, peer: &'a str) -> DeviceTarget<'a> {
    DeviceTarget {
        scope,
        session_id: SESSION,
        peer,
        session_until: NOW + ISSUE_LIFETIME_SECONDS,
    }
}


fn issue(window: KeyWindow, scope: &str, peer: &str) -> Result<IssuedDevice, PairError> {
    issue_device_token(
        &memory_signer(signing_key(RELAY_SEED)),
        KEY_ID,
        window,
        os_random,
        NOW,
        &target(scope, peer),
    )
}


fn refusal(result: Result<IssuedDevice, PairError>) -> Result<PairError, Box<dyn Error>> {
    Ok(result.err().ok_or("the token was issued")?)
}


fn chain_text(error: &PairError) -> String {
    let own = format!("{error} {error:?}");
    let causes = std::iter::successors(error.source(), |cause: &&dyn Error| (*cause).source()).map(|cause| format!("{cause} {cause:?}"));
    std::iter::once(own).chain(causes).collect::<Vec<_>>().join(" ")
}


#[test]
fn the_device_token_verifies_for_the_given_session_and_the_password_is_lower_hex() -> TestResult {
    let issued = issue(WINDOW, TENANT, DEVICE_PEER)?;
    let setup = setup()?;
    let claims = verify_token(&setup.verifier, &issued.device_token, Role::Device, DEVICE_PEER, TENANT, NOW)?;
    assert_eq!(claims.session_id, SESSION);
    assert_eq!(claims.expires_at, NOW + ISSUE_LIFETIME_SECONDS);
    assert_eq!(issued.expires_at, claims.expires_at);
    assert_eq!(issued.password.len(), PASSWORD_LENGTH);
    assert!(issued
        .password
        .iter()
        .copied()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    let other = issue(WINDOW, TENANT, DEVICE_PEER)?;
    assert_ne!(*issued.password, *other.password);
    Ok(())
}


#[test]
fn one_fill_gives_distinct_nonce_and_password_bytes() -> TestResult {
    let signer = memory_signer(signing_key(RELAY_SEED));
    let issued = issue_device_token(&signer, KEY_ID, WINDOW, counting_fill, NOW, &target(TENANT, DEVICE_PEER))?;
    let password_source: Vec<u8> = (NONCE_LENGTH..NONCE_LENGTH + NONCE_LENGTH)
        .filter_map(|index| u8::try_from(index).ok())
        .collect();
    assert_eq!(issued.password.as_slice(), HEXLOWER.encode(&password_source).as_bytes());
    let setup = setup()?;
    let claims = verify_token(&setup.verifier, &issued.device_token, Role::Device, DEVICE_PEER, TENANT, NOW)?;
    let nonce_source: Vec<u8> = (0..NONCE_LENGTH).filter_map(|index| u8::try_from(index).ok()).collect();
    assert_eq!(claims.nonce.as_slice(), nonce_source.as_slice());
    Ok(())
}


#[test]
fn hostile_inputs_are_refused_before_any_draw() -> TestResult {
    let cases = [
        ("-x", DEVICE_PEER, "the tenant is invalid"),
        (TENANT, "-12", "the device peer id is invalid"),
        (TENANT, "123456789", "the device peer id is invalid"),
        (TENANT, "", "the device peer id is invalid"),
    ];
    cases.iter().try_for_each(|(tenant, peer, expected)| -> TestResult {
        let result = issue_device_token(&marker_signer(), KEY_ID, WINDOW, failing_fill, NOW, &target(tenant, peer));
        assert_eq!(refusal(result)?.to_string(), *expected);
        Ok(())
    })?;
    Ok(())
}


#[test]
fn a_window_not_covering_the_lifetime_is_refused_before_any_draw() -> TestResult {
    let windows = [(NOW + 1, NOW + TAIL), (NOW - LEAD, NOW + ISSUE_LIFETIME_SECONDS - 1), (NOW - LEAD, NOW)];
    windows.iter().try_for_each(|window| -> TestResult {
        let result = issue_device_token(&marker_signer(), KEY_ID, *window, failing_fill, NOW, &target(TENANT, DEVICE_PEER));
        assert!(matches!(refusal(result)?, PairError::KeyNotCovering));
        Ok(())
    })?;
    assert!(issue((NOW, NOW + ISSUE_LIFETIME_SECONDS), TENANT, DEVICE_PEER).is_ok());
    Ok(())
}


#[test]
fn refusals_before_the_signer_carry_no_secret_and_a_signer_failure_returns_no_token() -> TestResult {
    let to = target(TENANT, DEVICE_PEER);
    let draw_failure = refusal(issue_device_token(&marker_signer(), KEY_ID, WINDOW, failing_fill, NOW, &to))?;
    assert!(matches!(draw_failure, PairError::Random(_)));
    let window_failure = refusal(issue_device_token(&marker_signer(), KEY_ID, (0, 0), os_random, NOW, &to))?;
    assert!(!chain_text(&draw_failure).contains(MARKER));
    assert!(!chain_text(&window_failure).contains(MARKER));
    let signer_failure = refusal(issue_device_token(&marker_signer(), KEY_ID, WINDOW, os_random, NOW, &to))?;
    assert!(matches!(signer_failure, PairError::Issue(_)));
    Ok(())
}


#[test]
fn a_bad_key_id_signs_nothing() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let signer: Box<SignerFn> = Box::new(move |_message| {
        counter.fetch_add(1, Ordering::SeqCst);
        Err(BoxError::from(MARKER))
    });
    let result = issue_device_token(&signer, "-bad", WINDOW, os_random, NOW, &target(TENANT, DEVICE_PEER));
    assert!(matches!(refusal(result)?, PairError::Issue(_)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_hostile_input_wins_over_a_non_covering_window_and_the_key_id_is_checked_before_the_draw() -> TestResult {
    let bad_window = (0, 0);
    let tenant = refusal(issue_device_token(
        &marker_signer(),
        KEY_ID,
        bad_window,
        failing_fill,
        NOW,
        &target("-x", DEVICE_PEER),
    ))?;
    assert!(matches!(tenant, PairError::Tenant));
    let peer = refusal(issue_device_token(
        &marker_signer(),
        KEY_ID,
        bad_window,
        failing_fill,
        NOW,
        &target(TENANT, "-12"),
    ))?;
    assert!(matches!(peer, PairError::Peer));
    let key_id = refusal(issue_device_token(
        &marker_signer(),
        "-bad",
        WINDOW,
        failing_fill,
        NOW,
        &target(TENANT, DEVICE_PEER),
    ))?;
    assert!(matches!(key_id, PairError::Issue(_)));
    let key_id_first = refusal(issue_device_token(
        &marker_signer(),
        "-bad",
        bad_window,
        failing_fill,
        NOW,
        &target(TENANT, DEVICE_PEER),
    ))?;
    assert!(matches!(key_id_first, PairError::Issue(_)));
    Ok(())
}
