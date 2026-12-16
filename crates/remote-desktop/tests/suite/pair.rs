use crate::common::types::TestResult;
use crate::common::{setup, signing_key, KEY_ID, NOW, PEER, RELAY_SEED, TENANT};
use remote_desktop::error::{PairError, TokenError};
use remote_desktop::model::{IssuedPair, Role, SessionSpan, ISSUE_LIFETIME_SECONDS};
use remote_desktop::pair::issue_pair;
use remote_desktop::sign::{memory_signer, os_random};
use remote_desktop::token::verify_token;
use remote_desktop::types::{BoxError, SignerFn};
use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;


const SESSION_SECONDS: u64 = 300;


fn span() -> SessionSpan {
    SessionSpan {
        now: NOW,
        session_seconds: SESSION_SECONDS,
    }
}


const SUBJECT: &str = "alice";


const SAME_BYTE: u8 = 9;


const LONG_TENANT: usize = 200;


const HOSTILE_CASES: usize = 9;


const SIGNER_CALLS: usize = 2;


const PART: usize = 16;


const SEGMENTS: usize = 3;


const SECOND_END: usize = 32;


const TOTAL: u8 = 48;


const MARKER: &str = "SECRETMARKER";


fn constant_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(SAME_BYTE);
    Ok(())
}


fn counting_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer
        .iter_mut()
        .enumerate()
        .for_each(|(index, byte)| *byte = u8::try_from(index).unwrap_or(0));
    Ok(())
}


fn segments_fill(buffer: &mut [u8], bytes: [u8; SEGMENTS]) -> Result<(), getrandom::Error> {
    buffer.chunks_mut(PART).zip(bytes).for_each(|(segment, byte)| segment.fill(byte));
    Ok(())
}


fn equal_nonces_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    segments_fill(buffer, [1, SAME_BYTE, SAME_BYTE])
}


fn session_equals_viewer_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    segments_fill(buffer, [SAME_BYTE, SAME_BYTE, 1])
}


fn session_equals_device_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    segments_fill(buffer, [SAME_BYTE, 1, SAME_BYTE])
}


fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn counting_signer(calls: Arc<AtomicUsize>, fail_from: usize) -> Box<SignerFn> {
    let inner = memory_signer(signing_key(RELAY_SEED));
    Box::new(move |message| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        if call >= fail_from {
            Err(BoxError::from(MARKER))
        } else {
            inner(message)
        }
    })
}


fn issue(subject: &str, tenant: &str, peer: &str) -> Result<IssuedPair, PairError> {
    issue_pair(&memory_signer(signing_key(RELAY_SEED)), KEY_ID, os_random, span(), tenant, subject, peer)
}


fn refusal_text(result: Result<IssuedPair, PairError>) -> Result<String, Box<dyn Error>> {
    Ok(result.err().ok_or("the pair was issued")?.to_string())
}


#[test]
fn both_halves_share_one_session_and_verify_at_their_roles() -> TestResult {
    let pair = issue(SUBJECT, TENANT, PEER)?;
    let setup = setup()?;
    let viewer = verify_token(&setup.verifier, &pair.viewer_token, Role::Viewer, PEER, TENANT, NOW)?;
    let device = verify_token(&setup.verifier, &pair.device_token, Role::Device, PEER, TENANT, NOW)?;
    assert_eq!(viewer.session_id, device.session_id);
    assert_eq!(viewer.session_id, pair.session_id);
    assert_ne!(viewer.nonce, device.nonce);
    assert_eq!(viewer.viewer_subject, SUBJECT);
    assert_eq!(device.viewer_subject, "");
    assert_eq!(viewer.session_until, NOW + SESSION_SECONDS);
    assert_eq!(device.session_until, NOW + SESSION_SECONDS);
    assert_eq!(viewer.not_before, NOW);
    assert_eq!(viewer.expires_at - viewer.not_before, ISSUE_LIFETIME_SECONDS);
    assert_eq!(device.expires_at, viewer.expires_at);
    assert_eq!(pair.expires_at, viewer.expires_at);
    Ok(())
}


#[test]
fn each_half_is_single_use_and_wrong_tenant_is_refused() -> TestResult {
    let pair = issue(SUBJECT, TENANT, PEER)?;
    let setup = setup()?;
    verify_token(&setup.verifier, &pair.viewer_token, Role::Viewer, PEER, TENANT, NOW)?;
    let replay = verify_token(&setup.verifier, &pair.viewer_token, Role::Viewer, PEER, TENANT, NOW)
        .err()
        .ok_or("accepted")?;
    assert!(matches!(replay, TokenError::Replayed));
    let other = verify_token(&setup.verifier, &pair.device_token, Role::Device, PEER, "other", NOW)
        .err()
        .ok_or("accepted")?;
    assert!(matches!(other, TokenError::WrongTenant));
    Ok(())
}


#[test]
fn two_pairs_never_share_a_session_or_a_token() -> TestResult {
    let first = issue(SUBJECT, TENANT, PEER)?;
    let second = issue(SUBJECT, TENANT, PEER)?;
    assert_ne!(first.session_id, second.session_id);
    assert_ne!(first.viewer_token, second.viewer_token);
    Ok(())
}


#[test]
fn hostile_inputs_are_refused_by_name_and_nothing_is_signed() -> TestResult {
    let long_tenant = "a".repeat(LONG_TENANT);
    let cases: [(&str, &str, &str, &str); HOSTILE_CASES] = [
        ("-x", SUBJECT, PEER, "the tenant is invalid"),
        (".a", SUBJECT, PEER, "the tenant is invalid"),
        ("\u{212A}", SUBJECT, PEER, "the tenant is invalid"),
        (long_tenant.as_str(), SUBJECT, PEER, "the tenant is invalid"),
        (TENANT, "-x", PEER, "the viewer subject is invalid"),
        (TENANT, "a\nb", PEER, "the viewer subject is invalid"),
        (TENANT, "", PEER, "the viewer subject is invalid"),
        (TENANT, SUBJECT, "-12", "the device peer id is invalid"),
        (TENANT, SUBJECT, "", "the device peer id is invalid"),
    ];
    cases.iter().try_for_each(|(tenant, subject, peer, expected)| -> TestResult {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = counting_signer(Arc::clone(&calls), usize::MAX);
        let text = refusal_text(issue_pair(&signer, KEY_ID, os_random, span(), tenant, subject, peer))?;
        assert_eq!(&text, expected);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        Ok(())
    })
}


#[test]
fn a_bad_key_id_signs_nothing() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = counting_signer(Arc::clone(&calls), usize::MAX);
    let result = issue_pair(&signer, "-bad", os_random, span(), TENANT, SUBJECT, PEER);
    assert!(matches!(result.err().ok_or("issued")?, PairError::Issue(_)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_signer_failing_on_either_call_returns_no_token() -> TestResult {
    let results = [0, 1].map(|fail_from| {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = counting_signer(Arc::clone(&calls), fail_from);
        (issue_pair(&signer, KEY_ID, os_random, span(), TENANT, SUBJECT, PEER), calls)
    });
    results.into_iter().try_for_each(|(result, calls)| -> TestResult {
        let error = result.err().ok_or("a token was returned")?;
        assert!(matches!(error, PairError::Issue(_)));
        assert!(calls.load(Ordering::SeqCst) >= 1);
        Ok(())
    })
}


#[test]
fn the_second_signer_failure_is_reported_after_the_first_signature() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = counting_signer(Arc::clone(&calls), 1);
    let result = issue_pair(&signer, KEY_ID, os_random, span(), TENANT, SUBJECT, PEER);
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), SIGNER_CALLS);
    Ok(())
}


#[test]
fn equal_nonces_are_refused_before_any_signature() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = counting_signer(Arc::clone(&calls), usize::MAX);
    let result = issue_pair(&signer, KEY_ID, constant_fill, span(), TENANT, SUBJECT, PEER);
    assert!(matches!(result.err().ok_or("issued")?, PairError::SameNonce));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn equal_nonces_with_a_different_session_are_refused_before_any_signature() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = counting_signer(Arc::clone(&calls), usize::MAX);
    let result = issue_pair(&signer, KEY_ID, equal_nonces_fill, span(), TENANT, SUBJECT, PEER);
    assert!(matches!(result.err().ok_or("issued")?, PairError::SameNonce));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_session_equal_to_one_nonce_is_issued_when_the_nonces_differ() -> TestResult {
    let signer = memory_signer(signing_key(RELAY_SEED));
    [session_equals_viewer_fill, session_equals_device_fill]
        .into_iter()
        .try_for_each(|fill| -> TestResult {
            let pair = issue_pair(&signer, KEY_ID, fill, span(), TENANT, SUBJECT, PEER)?;
            assert_ne!(pair.viewer_token, pair.device_token);
            Ok(())
        })
}


#[test]
fn a_failed_draw_is_refused_before_any_signature() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = counting_signer(Arc::clone(&calls), usize::MAX);
    let result = issue_pair(&signer, KEY_ID, failing_fill, span(), TENANT, SUBJECT, PEER);
    assert!(matches!(result.err().ok_or("issued")?, PairError::Random(_)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn no_error_text_carries_a_value_or_a_token() -> TestResult {
    let signer = counting_signer(Arc::new(AtomicUsize::new(0)), 1);
    let errors = [
        issue_pair(&signer, KEY_ID, os_random, span(), "-HOSTILE-TENANT", SUBJECT, PEER),
        issue_pair(&signer, KEY_ID, os_random, span(), TENANT, "-HOSTILE-SUBJECT", PEER),
        issue_pair(&signer, KEY_ID, os_random, span(), TENANT, SUBJECT, "HOSTILE-PEER-!"),
    ];
    errors.into_iter().try_for_each(|result| -> TestResult {
        let error = result.err().ok_or("issued")?;
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("HOSTILE"));
        assert!(error.source().is_none());
        Ok(())
    })
}


#[test]
fn the_session_and_both_nonces_come_from_one_buffer_split_in_order() -> TestResult {
    let signer = memory_signer(signing_key(RELAY_SEED));
    let pair = issue_pair(&signer, KEY_ID, counting_fill, span(), TENANT, SUBJECT, PEER)?;
    let setup = setup()?;
    let viewer = verify_token(&setup.verifier, &pair.viewer_token, Role::Viewer, PEER, TENANT, NOW)?;
    let device = verify_token(&setup.verifier, &pair.device_token, Role::Device, PEER, TENANT, NOW)?;
    let expected: Vec<u8> = (0..TOTAL).collect();
    assert_eq!(pair.session_id.as_slice(), expected.get(..PART).ok_or("short")?);
    assert_eq!(viewer.nonce.as_slice(), expected.get(PART..SECOND_END).ok_or("short")?);
    assert_eq!(device.nonce.as_slice(), expected.get(SECOND_END..usize::from(TOTAL)).ok_or("short")?);
    Ok(())
}
