use crate::harness::init_logging;
use crate::services::{counter, settings};
use crate::spool_refused::captured_log;
use crate::state::{envelope_source, make_audited_state, new_stored, recording_sink};
use crate::types::TestResult;
use agent_channel::desktop::{
    claim_desktop, claim_entry, consent_verdict, desktop_add, desktop_claim_deadline, desktop_has_pending, desktop_route, desktop_router,
    desktop_take, new_desktop_gate, request_identity, result_outcome, result_word,
};
use agent_channel::model::{
    ClaimRecord, ClaimResult, ConsentRule, ConsentVerdict, DesktopError, DesktopIssueError, DesktopSecrets, DesktopState, Identity,
    DESKTOP_CONSENT_SECONDS, DESKTOP_PATH, MAX_DESKTOP_CLAIM_BYTES, MAX_DESKTOP_GRANT_BYTES, MAX_DESKTOP_SESSIONS, MAX_DESKTOP_SESSIONS_PER_TENANT,
};
use agent_channel::proto::{DesktopClaim, DesktopConsent, DesktopGrant};
use agent_channel::services::channel_router;
use agent_channel::types::{AuditSink, DesktopIssuer, SharedDesktop, SharedState};
use agent_command::model::CLOCK_SKEW_SECONDS;
use axum::body::Body;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::{NewEntry, Outcome};
use http::Request;
use http_body_util::BodyExt;
use prost::Message;
use secrecy::SecretString;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tonic::{Code, Status};
use tower::ServiceExt;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const OTHER_SESSION: &str = "fedcba9876543210fedcba9876543210";


const TOKEN_MARKER: &str = "token-marker-7731";


const PASSWORD_MARKER: &str = "password-marker-4419";


const DEADLINE: u64 = 1_000;


const EXPIRES_AT: u64 = 5_000;


const BEFORE_DEADLINE: u64 = 999;


const AFTER_DEADLINE: u64 = 1_001;


const MAX_TOKEN: usize = 512;


const PASSWORD_LENGTH: usize = 32;


const PREFIX: usize = 5;


const PADDING: usize = 1_048_576;


const UNKNOWN_CONSENT: i32 = 99;


const FLOOD_LIMIT: u32 = 3;


const LONG_WINDOW_SECONDS: u64 = 3_600;


const ID_DIGITS: usize = 32;


const PINNED_CLAIM_BYTES: usize = 36;


const PINNED_GRANT_BYTES: usize = 549;


const ISSUED_TWICE: usize = 2;


const FILL: u8 = 0xff;


const NEGATIVE_CONSENT: i32 = -1;


const GRANTED: i32 = 1;


const REFUSED: i32 = 2;


const TENANTS: usize = 4;


#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuditMode {
    Record,
    FailFirst,
    FailAll,
}


#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IssueMode {
    Works,
    Fails,
}


pub struct Rig {
    pub state: SharedState,
    pub desktop: SharedDesktop,
    pub unix: Arc<AtomicU64>,
    pub issued: Arc<Mutex<Vec<(Identity, String)>>>,
    pub audited: Arc<Mutex<Vec<NewEntry>>>,
}


fn agent() -> Identity {
    Identity {
        tenant: "acme".to_owned(),
        agent_id: "agent-1".to_owned(),
    }
}


fn identity_of(tenant: &str, agent_id: &str) -> Identity {
    Identity {
        tenant: tenant.to_owned(),
        agent_id: agent_id.to_owned(),
    }
}


fn audit_sink(recorded: Arc<Mutex<Vec<NewEntry>>>, mode: AuditMode) -> AuditSink {
    let log = genesis_log(io::sink());
    Box::new(move |entry| {
        let mut held = recorded.lock().map_err(|_| AuditError::LogPoisoned)?;
        held.push(entry.clone());
        let failing = match mode {
            AuditMode::Record => false,
            AuditMode::FailAll => true,
            AuditMode::FailFirst => held.len() == 1,
        };
        if failing {
            Err(AuditError::LogPoisoned)
        } else {
            append(&log, entry)
        }
    })
}


fn issuer(calls: Arc<Mutex<Vec<(Identity, String)>>>, mode: IssueMode) -> DesktopIssuer {
    Box::new(move |identity, session| {
        calls.lock().map_err(|_| DesktopIssueError)?.push((identity.clone(), session.to_owned()));
        match mode {
            IssueMode::Works => Ok(DesktopSecrets {
                device_token: SecretString::from(TOKEN_MARKER.to_owned()),
                password: SecretString::from(PASSWORD_MARKER.to_owned()),
                expires_at: EXPIRES_AT,
            }),
            IssueMode::Fails => Err(DesktopIssueError),
        }
    })
}


fn rig_with(audit: AuditMode, issue: IssueMode, change: impl FnOnce(&mut agent_channel::model::ChannelSettings)) -> Rig {
    let unix = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&unix);
    let issued = Arc::new(Mutex::new(Vec::new()));
    let audited = Arc::new(Mutex::new(Vec::new()));
    let state = make_audited_state(
        settings(change),
        recording_sink(new_stored()),
        envelope_source(Vec::new()),
        audit_sink(Arc::clone(&audited), audit),
    );
    let desktop = Arc::new(DesktopState {
        gate: new_desktop_gate(Box::new(move || clock.load(Ordering::Relaxed))),
        issuer: issuer(Arc::clone(&issued), issue),
    });
    Rig {
        state,
        desktop,
        unix,
        issued,
        audited,
    }
}


fn rig() -> Rig {
    rig_with(AuditMode::Record, IssueMode::Works, |_settings| {})
}


fn order(rig: &Rig, identity: &Identity, session: &str, rule: ConsentRule) -> Result<(), DesktopError> {
    desktop_add(&rig.desktop.gate, &identity.tenant, &identity.agent_id, session, DEADLINE, rule)
}


fn claim_of(session: &str, consent: i32) -> DesktopClaim {
    DesktopClaim {
        session_id: session.to_owned(),
        consent,
    }
}


async fn claim(rig: &Rig, identity: &Identity, session: &str, consent: i32) -> Result<DesktopGrant, Status> {
    let mut request = tonic::Request::new(claim_of(session, consent));
    request.extensions_mut().insert(identity.clone());
    claim_desktop(Arc::clone(&rig.state), Arc::clone(&rig.desktop), request)
        .await
        .map(tonic::Response::into_inner)
}


fn granted() -> i32 {
    DesktopConsent::Granted as i32
}


fn code_of(outcome: &Result<DesktopGrant, Status>) -> Option<Code> {
    outcome.as_ref().err().map(Status::code)
}


fn calls(rig: &Rig) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(rig.issued.lock().map_err(|_| "poisoned")?.len())
}


fn parameter(entry: &NewEntry, key: &str) -> String {
    entry.parameters.get(key).cloned().unwrap_or_else(|| "missing".to_owned())
}


fn grpc_body(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend(u32::try_from(payload.len()).unwrap_or(u32::MAX).to_be_bytes());
    bytes.extend(payload);
    bytes
}


fn route_request(identity: Option<&Identity>, payload: &[u8]) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    let mut request = Request::builder()
        .method("POST")
        .uri(DESKTOP_PATH)
        .header("content-type", "application/grpc")
        .body(Body::from(grpc_body(payload)))?;
    if let Some(known) = identity {
        request.extensions_mut().insert(known.clone());
    }
    Ok(request)
}


async fn through_route(rig: &Rig, request: Request<Body>) -> Result<(Option<Code>, Option<DesktopGrant>), Box<dyn std::error::Error>> {
    let response = desktop_route(Arc::clone(&rig.state), Arc::clone(&rig.desktop), request).await?;
    let code = Status::from_header_map(response.headers()).map(|status| status.code());
    let bytes = response.into_body().collect().await?.to_bytes();
    let grant = bytes
        .get(PREFIX..)
        .filter(|payload| !payload.is_empty())
        .map(DesktopGrant::decode)
        .transpose()?;
    Ok((code, grant))
}


#[test]
fn the_largest_valid_messages_encode_to_the_pinned_lengths() -> TestResult {
    let claim = claim_of(SESSION, DesktopConsent::NotRequired as i32);
    assert_eq!(claim.encoded_len(), MAX_DESKTOP_CLAIM_BYTES);
    assert_eq!(MAX_DESKTOP_CLAIM_BYTES, PINNED_CLAIM_BYTES);
    let grant = DesktopGrant {
        device_token: "a".repeat(MAX_TOKEN),
        password: "b".repeat(PASSWORD_LENGTH),
    };
    assert_eq!(grant.encoded_len(), MAX_DESKTOP_GRANT_BYTES);
    assert_eq!(MAX_DESKTOP_GRANT_BYTES, PINNED_GRANT_BYTES);
    Ok(())
}


#[test]
fn the_claim_deadline_adds_the_skew_and_the_consent_time() -> TestResult {
    assert_eq!(
        desktop_claim_deadline(EXPIRES_AT),
        EXPIRES_AT + CLOCK_SKEW_SECONDS + DESKTOP_CONSENT_SECONDS
    );
    assert_eq!(desktop_claim_deadline(u64::MAX), u64::MAX);
    Ok(())
}


#[test]
fn the_gate_refuses_a_bad_id_and_a_duplicate_before_a_full_table() -> TestResult {
    let rig = rig();
    let identity = agent();
    for bad in [
        "",
        "ABCDEF0123456789abcdef0123456789",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "0123456789abcdef0123456789abcde\0",
    ] {
        assert_eq!(order(&rig, &identity, bad, ConsentRule::Required), Err(DesktopError::InvalidSessionId));
    }
    assert_eq!(order(&rig, &identity, SESSION, ConsentRule::Required), Ok(()));
    assert_eq!(order(&rig, &identity, SESSION, ConsentRule::NotRequired), Err(DesktopError::Duplicate));
    Ok(())
}


#[test]
fn the_gate_is_bounded_by_the_table_and_by_the_tenant() -> TestResult {
    let rig = rig();
    let mut next = usize::MIN;
    for tenant in 0..TENANTS {
        for _entry in 0..MAX_DESKTOP_SESSIONS_PER_TENANT {
            let id = format!("{next:0width$x}", width = ID_DIGITS);
            next += 1;
            assert_eq!(
                order(&rig, &identity_of(&format!("tenant{tenant}"), "agent-1"), &id, ConsentRule::Required),
                Ok(())
            );
        }
    }
    assert_eq!(next, MAX_DESKTOP_SESSIONS);
    let full = format!("{next:0width$x}", width = ID_DIGITS);
    assert_eq!(
        order(&rig, &identity_of("other", "agent-1"), &full, ConsentRule::Required),
        Err(DesktopError::Full)
    );
    let first = format!("{:0width$x}", 0, width = ID_DIGITS);
    assert_eq!(
        order(&rig, &identity_of("tenant0", "agent-1"), &first, ConsentRule::Required),
        Err(DesktopError::Duplicate)
    );
    let table = rig.desktop.gate.table.lock().map_err(|_| "poisoned")?.len();
    assert_eq!(table, MAX_DESKTOP_SESSIONS);
    Ok(())
}


#[test]
fn a_tenant_at_its_cap_is_refused_while_the_table_has_room() -> TestResult {
    let rig = rig();
    for entry in 0..MAX_DESKTOP_SESSIONS_PER_TENANT {
        let id = format!("{entry:0width$x}", width = ID_DIGITS);
        assert_eq!(order(&rig, &agent(), &id, ConsentRule::Required), Ok(()));
    }
    let next = format!("{MAX_DESKTOP_SESSIONS_PER_TENANT:0width$x}", width = ID_DIGITS);
    assert_eq!(
        order(&rig, &identity_of("acme", "agent-2"), &next, ConsentRule::Required),
        Err(DesktopError::TenantFull)
    );
    assert_eq!(order(&rig, &identity_of("beta", "agent-1"), &next, ConsentRule::Required), Ok(()));
    Ok(())
}


#[test]
fn expired_entries_are_pruned_when_adding_so_they_free_their_place() -> TestResult {
    let rig = rig();
    assert_eq!(order(&rig, &agent(), SESSION, ConsentRule::Required), Ok(()));
    rig.unix.store(AFTER_DEADLINE, Ordering::Relaxed);
    assert!(!desktop_has_pending(&rig.desktop.gate, &agent()));
    assert_eq!(order(&rig, &agent(), SESSION, ConsentRule::Required), Ok(()));
    assert_eq!(rig.desktop.gate.table.lock().map_err(|_| "poisoned")?.len(), 1);
    Ok(())
}


#[test]
fn pending_matches_the_whole_identity_and_the_deadline() -> TestResult {
    let rig = rig();
    assert_eq!(order(&rig, &agent(), SESSION, ConsentRule::Required), Ok(()));
    assert!(desktop_has_pending(&rig.desktop.gate, &agent()));
    assert!(!desktop_has_pending(&rig.desktop.gate, &identity_of("acme", "agent-2")));
    assert!(!desktop_has_pending(&rig.desktop.gate, &identity_of("beta", "agent-1")));
    rig.unix.store(DEADLINE, Ordering::Relaxed);
    assert!(desktop_has_pending(&rig.desktop.gate, &agent()));
    rig.unix.store(AFTER_DEADLINE, Ordering::Relaxed);
    assert!(!desktop_has_pending(&rig.desktop.gate, &agent()));
    Ok(())
}


#[test]
fn a_take_matches_identity_deadline_and_happens_once() -> TestResult {
    let rig = rig();
    assert_eq!(order(&rig, &agent(), SESSION, ConsentRule::NotRequired), Ok(()));
    assert!(desktop_take(&rig.desktop.gate, &identity_of("acme", "agent-2"), SESSION).is_none());
    assert!(desktop_take(&rig.desktop.gate, &identity_of("beta", "agent-1"), SESSION).is_none());
    assert!(desktop_take(&rig.desktop.gate, &agent(), OTHER_SESSION).is_none());
    rig.unix.store(BEFORE_DEADLINE, Ordering::Relaxed);
    let taken = desktop_take(&rig.desktop.gate, &agent(), SESSION);
    assert_eq!(taken.map(|entry| entry.consent_rule), Some(ConsentRule::NotRequired));
    assert!(desktop_take(&rig.desktop.gate, &agent(), SESSION).is_none());
    assert_eq!(order(&rig, &agent(), SESSION, ConsentRule::Required), Ok(()));
    rig.unix.store(AFTER_DEADLINE, Ordering::Relaxed);
    assert!(desktop_take(&rig.desktop.gate, &agent(), SESSION).is_none());
    Ok(())
}


#[test]
fn the_consent_rule_table_is_exact() -> TestResult {
    let cases = [
        (ConsentRule::Required, DesktopConsent::Granted, ConsentVerdict::Accepted),
        (ConsentRule::Required, DesktopConsent::Refused, ConsentVerdict::Refused),
        (ConsentRule::Required, DesktopConsent::TimedOut, ConsentVerdict::Missing),
        (ConsentRule::Required, DesktopConsent::NotRequired, ConsentVerdict::Missing),
        (ConsentRule::NotRequired, DesktopConsent::Granted, ConsentVerdict::Accepted),
        (ConsentRule::NotRequired, DesktopConsent::NotRequired, ConsentVerdict::Accepted),
        (ConsentRule::NotRequired, DesktopConsent::Refused, ConsentVerdict::Refused),
        (ConsentRule::NotRequired, DesktopConsent::TimedOut, ConsentVerdict::Missing),
    ];
    for (rule, consent, verdict) in cases {
        assert_eq!(consent_verdict(rule, consent), verdict);
    }
    Ok(())
}


#[test]
fn the_result_words_and_outcomes_are_fixed() -> TestResult {
    let words = [
        (ClaimResult::Issued, "issued", Outcome::Success),
        (ClaimResult::ConsentRefused, "consent_refused", Outcome::Denied),
        (ClaimResult::ConsentMissing, "consent_missing", Outcome::Denied),
        (ClaimResult::IssueFailed, "issue_failed", Outcome::Failure),
        (ClaimResult::AuditFailed, "audit_failed", Outcome::Failure),
    ];
    for (result, word, outcome) in words {
        assert_eq!(result_word(result), word);
        assert_eq!(result_outcome(result), outcome);
    }
    Ok(())
}


#[test]
fn the_claim_entry_names_tenant_agent_session_consent_result_and_expiry() -> TestResult {
    let identity = agent();
    let issued = claim_entry(&ClaimRecord {
        identity: &identity,
        session_id: SESSION,
        consent: GRANTED,
        result: ClaimResult::Issued,
        expires_at: Some(EXPIRES_AT),
    });
    assert_eq!(issued.action, "remote_desktop.claim");
    assert_eq!((issued.tenant.as_str(), issued.target.as_str()), ("acme", "agent-1"));
    assert_eq!(parameter(&issued, "session_id"), SESSION);
    assert_eq!(parameter(&issued, "consent"), GRANTED.to_string());
    assert_eq!(parameter(&issued, "result"), "issued");
    assert_eq!(parameter(&issued, "expires_at"), EXPIRES_AT.to_string());
    let refused = claim_entry(&ClaimRecord {
        identity: &identity,
        session_id: SESSION,
        consent: REFUSED,
        result: ClaimResult::ConsentRefused,
        expires_at: None,
    });
    assert_eq!(parameter(&refused, "expires_at"), "none");
    Ok(())
}


#[tokio::test]
async fn a_granted_claim_for_a_required_entry_is_issued_audited_and_counted() -> TestResult {
    init_logging()?;
    let rig = rig();
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let grant = claim(&rig, &agent(), SESSION, granted()).await?;
    assert_eq!((grant.device_token.as_str(), grant.password.as_str()), (TOKEN_MARKER, PASSWORD_MARKER));
    assert_eq!(rig.issued.lock().map_err(|_| "poisoned")?.as_slice(), &[(agent(), SESSION.to_owned())]);
    let entries = rig.audited.lock().map_err(|_| "poisoned")?;
    assert_eq!(entries.len(), 1);
    let entry = entries.first().ok_or("no record")?;
    assert_eq!(parameter(entry, "result"), "issued");
    assert_eq!(parameter(entry, "expires_at"), EXPIRES_AT.to_string());
    assert_eq!(parameter(entry, "session_id"), SESSION);
    assert_eq!(counter(&rig.state.counters.desktop_issued), 1);
    Ok(())
}


#[tokio::test]
async fn the_not_required_entry_accepts_granted_or_not_required_once_each() -> TestResult {
    init_logging()?;
    let rig = rig();
    order(&rig, &agent(), SESSION, ConsentRule::NotRequired)?;
    order(&rig, &agent(), OTHER_SESSION, ConsentRule::NotRequired)?;
    assert!(claim(&rig, &agent(), SESSION, DesktopConsent::NotRequired as i32).await.is_ok());
    assert!(claim(&rig, &agent(), OTHER_SESSION, granted()).await.is_ok());
    assert_eq!(calls(&rig)?, ISSUED_TWICE);
    Ok(())
}


#[tokio::test]
async fn consent_that_the_rule_does_not_accept_is_audited_spent_and_never_issued() -> TestResult {
    init_logging()?;
    let cases = [
        (ConsentRule::Required, DesktopConsent::NotRequired, "consent_missing"),
        (ConsentRule::Required, DesktopConsent::TimedOut, "consent_missing"),
        (ConsentRule::Required, DesktopConsent::Refused, "consent_refused"),
        (ConsentRule::NotRequired, DesktopConsent::Refused, "consent_refused"),
        (ConsentRule::NotRequired, DesktopConsent::TimedOut, "consent_missing"),
    ];
    for (rule, consent, word) in cases {
        let rig = rig();
        order(&rig, &agent(), SESSION, rule)?;
        let outcome = claim(&rig, &agent(), SESSION, consent as i32).await;
        assert_eq!(code_of(&outcome), Some(Code::FailedPrecondition));
        assert_eq!(
            outcome.err().map(|status| status.message().to_owned()),
            Some("desktop consent refused".to_owned())
        );
        assert_eq!(calls(&rig)?, 0);
        let results = rig
            .audited
            .lock()
            .map_err(|_| "poisoned")?
            .iter()
            .map(|entry| parameter(entry, "result"))
            .collect::<Vec<_>>();
        assert_eq!(results, vec![word.to_owned()]);
        assert_eq!(code_of(&claim(&rig, &agent(), SESSION, granted()).await), Some(Code::PermissionDenied));
        assert_eq!(counter(&rig.state.counters.desktop_consent_refused), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_consent_whose_audit_fails_is_still_refused() -> TestResult {
    init_logging()?;
    let rig = rig_with(AuditMode::FailAll, IssueMode::Works, |_settings| {});
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let outcome = claim(&rig, &agent(), SESSION, DesktopConsent::Refused as i32).await;
    assert_eq!(code_of(&outcome), Some(Code::FailedPrecondition));
    assert_eq!(calls(&rig)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_malformed_claim_is_refused_before_the_gate_and_keeps_the_entry() -> TestResult {
    init_logging()?;
    let rig = rig();
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let upper = SESSION.to_uppercase();
    let short = SESSION.get(1..).ok_or("short")?;
    let long = format!("{SESSION}0");
    let nul = format!("{}\0", short);
    let bad_ids = [upper.as_str(), short, long.as_str(), nul.as_str(), ""];
    let consents = [0, UNKNOWN_CONSENT, NEGATIVE_CONSENT];
    for id in bad_ids {
        let outcome = claim(&rig, &agent(), id, granted()).await;
        assert_eq!(code_of(&outcome), Some(Code::InvalidArgument));
        assert_eq!(
            outcome.err().map(|status| status.message().to_owned()),
            Some("malformed desktop claim".to_owned())
        );
    }
    for consent in consents {
        assert_eq!(code_of(&claim(&rig, &agent(), SESSION, consent).await), Some(Code::InvalidArgument));
    }
    assert_eq!(
        counter(&rig.state.counters.desktop_malformed),
        u64::try_from(bad_ids.len() + consents.len())?
    );
    assert!(desktop_has_pending(&rig.desktop.gate, &agent()));
    assert!(claim(&rig, &agent(), SESSION, granted()).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn unknown_foreign_expired_used_and_concurrent_claims_share_one_refusal() -> TestResult {
    init_logging()?;
    let rig = rig();
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let foreign_agent = claim(&rig, &identity_of("acme", "agent-2"), SESSION, granted()).await;
    let foreign_tenant = claim(&rig, &identity_of("beta", "agent-1"), SESSION, granted()).await;
    let unknown = claim(&rig, &agent(), OTHER_SESSION, granted()).await;
    assert_eq!(calls(&rig)?, 0);
    let one = agent();
    let (first, second) = tokio::join!(claim(&rig, &one, SESSION, granted()), claim(&rig, &one, SESSION, granted()));
    assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    let used = claim(&rig, &agent(), SESSION, granted()).await;
    order(&rig, &agent(), OTHER_SESSION, ConsentRule::Required)?;
    rig.unix.store(AFTER_DEADLINE, Ordering::Relaxed);
    let expired = claim(&rig, &agent(), OTHER_SESSION, granted()).await;
    let lost = [foreign_agent, foreign_tenant, unknown, used, expired];
    for outcome in &lost {
        assert_eq!(code_of(outcome), Some(Code::PermissionDenied));
        assert_eq!(
            outcome.as_ref().err().map(|status| status.message().to_owned()),
            Some("desktop session refused".to_owned())
        );
    }
    assert_eq!(counter(&rig.state.counters.desktop_gate_refused), u64::try_from(lost.len() + 1)?);
    assert_eq!(calls(&rig)?, 1);
    Ok(())
}


#[tokio::test]
async fn the_issuer_only_sees_ids_the_gate_released_for_that_identity() -> TestResult {
    init_logging()?;
    let rig = rig();
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    order(&rig, &identity_of("beta", "agent-9"), OTHER_SESSION, ConsentRule::Required)?;
    assert!(claim(&rig, &agent(), OTHER_SESSION, granted()).await.is_err());
    assert!(claim(&rig, &agent(), SESSION, granted()).await.is_ok());
    assert_eq!(rig.issued.lock().map_err(|_| "poisoned")?.as_slice(), &[(agent(), SESSION.to_owned())]);
    Ok(())
}


#[tokio::test]
async fn a_failing_issuer_is_audited_and_answers_a_fixed_unavailable() -> TestResult {
    init_logging()?;
    let rig = rig_with(AuditMode::Record, IssueMode::Fails, |_settings| {});
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let outcome = claim(&rig, &agent(), SESSION, granted()).await;
    let status = outcome.err().ok_or("issued")?;
    assert_eq!(status.code(), Code::Unavailable);
    assert_eq!(status.message(), "desktop credentials unavailable");
    assert!(std::error::Error::source(&status).is_none());
    let entries = rig.audited.lock().map_err(|_| "poisoned")?;
    assert_eq!(
        entries.iter().map(|entry| parameter(entry, "result")).collect::<Vec<_>>(),
        vec!["issue_failed".to_owned()]
    );
    assert_eq!(counter(&rig.state.counters.desktop_issue_failed), 1);
    Ok(())
}


#[tokio::test]
async fn a_failed_audit_before_the_reply_drops_the_secrets() -> TestResult {
    init_logging()?;
    let rig = rig_with(AuditMode::FailFirst, IssueMode::Works, |_settings| {});
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let outcome = claim(&rig, &agent(), SESSION, granted()).await;
    assert_eq!(code_of(&outcome), Some(Code::Unavailable));
    let entries = rig.audited.lock().map_err(|_| "poisoned")?;
    assert_eq!(
        entries.iter().map(|entry| parameter(entry, "result")).collect::<Vec<_>>(),
        vec!["issued".to_owned(), "audit_failed".to_owned()]
    );
    assert_eq!(counter(&rig.state.counters.desktop_audit_failed), 1);
    assert_eq!(counter(&rig.state.counters.desktop_issued), 0);
    Ok(())
}


#[tokio::test]
async fn a_second_failing_audit_write_is_only_logged() -> TestResult {
    init_logging()?;
    let rig = rig_with(AuditMode::FailAll, IssueMode::Works, |_settings| {});
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    assert_eq!(code_of(&claim(&rig, &agent(), SESSION, granted()).await), Some(Code::Unavailable));
    assert_eq!(rig.audited.lock().map_err(|_| "poisoned")?.len(), ISSUED_TWICE);
    Ok(())
}


#[tokio::test]
async fn no_secret_reaches_a_log_an_audit_record_a_status_or_a_debug_text() -> TestResult {
    let (captured, _guard) = captured_log();
    let mut texts = Vec::new();
    let mut records = Vec::new();
    for (audit, issue) in [
        (AuditMode::Record, IssueMode::Works),
        (AuditMode::FailAll, IssueMode::Works),
        (AuditMode::Record, IssueMode::Fails),
    ] {
        let rig = rig_with(audit, issue, |_settings| {});
        order(&rig, &agent(), SESSION, ConsentRule::Required)?;
        let outcome = claim(&rig, &agent(), SESSION, granted()).await;
        if let Err(status) = &outcome {
            texts.push(format!("{status:?} {status} {:?}", std::error::Error::source(status)));
        }
        records.push(format!("{:?}", rig.audited.lock().map_err(|_| "poisoned")?));
    }
    texts.push(format!(
        "{:?}",
        DesktopSecrets {
            device_token: SecretString::from(TOKEN_MARKER.to_owned()),
            password: SecretString::from(PASSWORD_MARKER.to_owned()),
            expires_at: EXPIRES_AT,
        }
    ));
    texts.push(String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?);
    let everything = texts.join("\n");
    assert!(!everything.contains("marker"));
    assert!(!everything.contains(SESSION));
    assert!(!records.join("\n").contains("marker"));
    assert!(records.join("\n").contains(SESSION));
    Ok(())
}


#[tokio::test]
async fn the_route_issues_a_grant_for_a_valid_claim() -> TestResult {
    init_logging()?;
    let rig = rig();
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let request = route_request(Some(&agent()), &claim_of(SESSION, granted()).encode_to_vec())?;
    let (code, grant) = through_route(&rig, request).await?;
    assert_eq!(code, None);
    let held = grant.ok_or("no grant")?;
    assert_eq!((held.device_token.as_str(), held.password.as_str()), (TOKEN_MARKER, PASSWORD_MARKER));
    Ok(())
}


#[tokio::test]
async fn a_padded_claim_without_an_entry_is_a_gate_refusal_not_a_size_refusal() -> TestResult {
    init_logging()?;
    let rig = rig();
    let mut payload = claim_of(SESSION, granted()).encode_to_vec();
    payload.extend(vec![FILL; PADDING]);
    let (code, _grant) = through_route(&rig, route_request(Some(&agent()), &payload)?).await?;
    assert_eq!(code, Some(Code::PermissionDenied));
    assert_eq!(counter(&rig.state.counters.desktop_unexpected), 1);
    assert_eq!(counter(&rig.state.counters.oversized), 0);
    assert_eq!(calls(&rig)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_padded_claim_with_an_entry_is_out_of_range_counted_and_keeps_the_entry() -> TestResult {
    init_logging()?;
    let rig = rig();
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let mut payload = claim_of(SESSION, granted()).encode_to_vec();
    payload.extend(vec![0; MAX_DESKTOP_CLAIM_BYTES]);
    let (code, _grant) = through_route(&rig, route_request(Some(&agent()), &payload)?).await?;
    assert_eq!(code, Some(Code::OutOfRange));
    assert_eq!(counter(&rig.state.counters.oversized), 1);
    assert!(desktop_has_pending(&rig.desktop.gate, &agent()));
    Ok(())
}


#[tokio::test]
async fn a_flood_without_an_entry_never_reaches_the_issuer_and_is_rate_limited() -> TestResult {
    init_logging()?;
    let rig = rig_with(AuditMode::Record, IssueMode::Works, |changed| {
        changed.max_requests_per_window = FLOOD_LIMIT;
        changed.rate_window_seconds = LONG_WINDOW_SECONDS;
    });
    let payload = claim_of(SESSION, granted()).encode_to_vec();
    let mut codes = Vec::new();
    for _attempt in 0..=FLOOD_LIMIT {
        let (code, _grant) = through_route(&rig, route_request(Some(&agent()), &payload)?).await?;
        codes.push(code);
    }
    let denied = usize::try_from(FLOOD_LIMIT)?;
    assert_eq!(codes.iter().filter(|code| **code == Some(Code::PermissionDenied)).count(), denied);
    assert_eq!(codes.last().copied().flatten(), Some(Code::ResourceExhausted));
    assert_eq!(calls(&rig)?, 0);
    assert_eq!(counter(&rig.state.counters.desktop_unexpected), u64::from(FLOOD_LIMIT));
    assert!(rig.audited.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_request_without_an_identity_is_unauthenticated() -> TestResult {
    init_logging()?;
    let rig = rig();
    let request = route_request(None, &claim_of(SESSION, granted()).encode_to_vec())?;
    assert_eq!(request_identity(&request).err().map(|status| status.code()), Some(Code::Unauthenticated));
    let (code, _grant) = through_route(&rig, request).await?;
    assert_eq!(code, Some(Code::Unauthenticated));
    Ok(())
}


#[tokio::test]
async fn the_desktop_router_serves_the_claim_and_the_channel_router_alone_does_not() -> TestResult {
    init_logging()?;
    let rig = rig();
    order(&rig, &agent(), SESSION, ConsentRule::Required)?;
    let payload = claim_of(SESSION, granted()).encode_to_vec();
    let plain = channel_router(Arc::clone(&rig.state))
        .oneshot(route_request(Some(&agent()), &payload)?)
        .await?;
    assert_eq!(plain.status(), http::StatusCode::NOT_FOUND);
    assert!(desktop_has_pending(&rig.desktop.gate, &agent()));
    let served = desktop_router(Arc::clone(&rig.state), Arc::clone(&rig.desktop))
        .oneshot(route_request(Some(&agent()), &payload)?)
        .await?;
    assert_eq!(served.status(), http::StatusCode::OK);
    assert!(!desktop_has_pending(&rig.desktop.gate, &agent()));
    Ok(())
}
