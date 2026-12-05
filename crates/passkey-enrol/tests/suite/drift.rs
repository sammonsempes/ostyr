use crate::start::runtime_on;
use crate::support::{drain, fixed_clock, pg_file, ENROL_PAT, ENROL_USER};
use crate::types::{Heard, Log, Seen};
use crate::zitadel::locked;
use core_api::types::ZitadelHttpFn;
use core_audit::error::AuditError;
use core_audit::model::Outcome;
use core_config::error::ConfigError;
use core_config::reload::current_config;
use openidconnect::http::{Request, Response, StatusCode};
use passkey_enrol::drift::{
    audit_logged, blocking_check, check_and_record, deliver, drift_alert, push_pending, record, run_ticker, tick, transition_of, CheckOutcome,
    Release, Transition, HEALTHY_WORD, NO_USER, RULE_ID,
};
use passkey_enrol::limits::{PENDING_ALERTS_MAX, SELFCHECK_SECONDS};
use passkey_enrol::selfcheck::{micros_of, new_selfcheck, CheckState, Checked, Identity, PendingAlert, Reason, Recorded, Verdict};
use passkey_enrol::serve::Runtime;
use passkey_enrol::types::SelfAuditFn;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use rcgen::SanType;
use std::error::Error;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const FUTURE: &str = "2099-01-01T00:00:00Z";


const OTHER_PAT: &str = "400000000000000008";


const TICKS: usize = 2;


const CALLS_PER_CHECK: usize = 3;


const TENANTS: usize = 2;


const MANY: usize = 5;


const SINCE: u64 = 7;


const LATER_SINCE: u64 = 8;


const NOW_MICROS: u64 = 9;


const LATER_NOW_MICROS: u64 = 99;


const OFFSET_SINCE: u64 = 2;


const HANG_SECONDS: u64 = 60;


const NO_TICK_MILLIS: u64 = 50;


const ACTION_UNREACHED: &str = "unreached";


const SQL_FAILURE: &str = "XX000";


fn real_clock() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}


/// Resolves at once, and only for the one-minute pause the ticker owes.
fn one_minute_wait(duration: Duration) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    if duration == Duration::from_secs(SELFCHECK_SECONDS) {
        Box::pin(async {})
    } else {
        Box::pin(std::future::pending())
    }
}


/// Never resolves: nothing the ticker does after its pause can happen.
fn endless_wait(_duration: Duration) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(std::future::pending())
}


pub struct Scenario {
    pub pats: Vec<u8>,
    pub keys: Vec<u8>,
    pub user: Vec<u8>,
    pub status: StatusCode,
}


fn healthy_scenario() -> Scenario {
    Scenario {
        pats: json_list(&[serde_json::json!({"id": ENROL_PAT, "userId": ENROL_USER, "expirationDate": FUTURE})]),
        keys: json_list(&[]),
        user: serde_json::json!({"user": {"userId": ENROL_USER, "machine": {"name": "enrol-client"}}})
            .to_string()
            .into_bytes(),
        status: StatusCode::OK,
    }
}


fn json_list(entries: &[serde_json::Value]) -> Vec<u8> {
    serde_json::json!({"result": entries}).to_string().into_bytes()
}


fn extra_token() -> Vec<u8> {
    json_list(&[
        serde_json::json!({"id": ENROL_PAT, "userId": ENROL_USER, "expirationDate": FUTURE}),
        serde_json::json!({"id": OTHER_PAT, "userId": ENROL_USER, "expirationDate": FUTURE}),
    ])
}


fn zitadel(log: &Log, scenario: &Arc<Mutex<Scenario>>) -> ZitadelHttpFn {
    let seen = Arc::clone(log);
    let current = Arc::clone(scenario);
    Box::new(move |request: Request<Vec<u8>>, _limits| {
        locked(&seen).push(Seen {
            method: request.method().to_string(),
            uri: request.uri().to_string(),
            authorization: None,
            body: request.body().clone(),
        });
        let state = locked(&current);
        let path = request.uri().path();
        let body = if path.ends_with("/pats/search") {
            state.pats.clone()
        } else if path.ends_with("/keys/search") {
            state.keys.clone()
        } else {
            state.user.clone()
        };
        let mut response = Response::new(body);
        *response.status_mut() = state.status;
        Ok(response)
    })
}


pub struct Rig {
    pub runtime: Arc<Runtime>,
    pub fake: Fake,
    pub log: Log,
    pub scenario: Arc<Mutex<Scenario>>,
    pub failing: Arc<AtomicUsize>,
    pub _dir: TempDir,
}


/// The alert store's insert answers one new row, or fails for the first `failing` inserts.
fn alert_handler(failing: Arc<AtomicUsize>) -> pg_fake::types::Handler {
    Arc::new(move |sql| {
        if sql == alerts::store::INSERT_SQL {
            let left = failing.load(Ordering::SeqCst);
            if left > 0 {
                failing.store(left - 1, Ordering::SeqCst);
                Reply::Error(SQL_FAILURE)
            } else {
                Reply::Rows(vec![vec!["1".to_owned()]])
            }
        } else {
            Reply::Done
        }
    })
}


async fn rig_with(clock: fn() -> time::OffsetDateTime) -> Result<Rig, Box<dyn Error>> {
    build(clock, None).await
}


async fn build(clock: fn() -> time::OffsetDateTime, port: Option<u16>) -> Result<Rig, Box<dyn Error>> {
    let failing = Arc::new(AtomicUsize::new(0));
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), "p", alert_handler(Arc::clone(&failing))).await?;
    let dir = tempdir()?;
    let pg = pg_file(dir.path(), port.unwrap_or(fake.port), &pki.ca_pem)?;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let (base, _entries) = runtime_on(dir.path(), &pg, |_settings| {}, &log)?;
    let scenario = Arc::new(Mutex::new(healthy_scenario()));
    let runtime = Arc::new(Runtime {
        enrol: Arc::clone(&base.enrol),
        pg: Arc::clone(&base.pg),
        http: zitadel(&log, &scenario),
        registry: passkey_enrol::registry::Registry::default(),
        admission: passkey_enrol::registry::new_admission(passkey_enrol::limits::ENROL_DB_PERMITS),
        finish: passkey_enrol::registry::new_finish_admission(passkey_enrol::limits::ENROL_FINISH_MAX),
        selfcheck: new_selfcheck(clock),
    });
    Ok(Rig {
        runtime,
        fake,
        log,
        scenario,
        failing,
        _dir: dir,
    })
}


async fn rig() -> Result<Rig, Box<dyn Error>> {
    rig_with(fixed_clock).await
}


fn hearing(heard: &Heard) -> impl Fn(&str, &str, Outcome) -> Result<(), AuditError> + Sync + '_ {
    |reason, user, outcome| {
        locked(heard).push((reason.to_owned(), user.to_owned(), outcome));
        Ok(())
    }
}


fn verdict_of_rig(rig: &Rig) -> Option<Verdict> {
    locked(&rig.runtime.selfcheck.state).last.as_ref().map(|checked| checked.verdict)
}


fn inserts(rig: &mut Rig) -> usize {
    drain(&mut rig.fake.statements)
        .iter()
        .filter(|statement| statement.as_str() == alerts::store::INSERT_SQL)
        .count()
}


fn pending_tenants(rig: &Rig) -> Vec<String> {
    locked(&rig.runtime.selfcheck.state)
        .pending
        .iter()
        .map(|alert| alert.tenant.clone())
        .collect()
}


#[test]
fn a_transition_is_a_flip_from_healthy_or_unknown_into_drift_and_back() -> Result<(), Box<dyn Error>> {
    let drift = Verdict::Drift(Reason::KeyPresent);
    let other = Verdict::Drift(Reason::ExtraToken);
    assert_eq!(transition_of(None, &drift), Transition::Entered(Reason::KeyPresent));
    assert_eq!(transition_of(Some(&Verdict::Healthy), &drift), Transition::Entered(Reason::KeyPresent));
    assert_eq!(transition_of(Some(&drift), &drift), Transition::Unchanged);
    assert_eq!(transition_of(Some(&drift), &other), Transition::Unchanged);
    assert_eq!(transition_of(Some(&drift), &Verdict::Healthy), Transition::Recovered);
    assert_eq!(transition_of(Some(&Verdict::Healthy), &Verdict::Healthy), Transition::Unchanged);
    assert_eq!(transition_of(None, &Verdict::Healthy), Transition::Unchanged);
    Ok(())
}


fn pending(tenant: &str, since: u64) -> PendingAlert {
    PendingAlert {
        tenant: tenant.to_owned(),
        reason: Reason::ExtraToken,
        since_micros: since,
        user_id: Some(ENROL_USER.to_owned()),
    }
}


#[test]
fn the_alert_names_the_reason_the_tenant_and_the_user_and_nothing_from_a_reply() -> Result<(), Box<dyn Error>> {
    let alert = drift_alert(&pending("acme", SINCE), NOW_MICROS);
    assert_eq!(alert.rule_id, RULE_ID);
    assert_eq!(alert.rule_id, "enrol.credential_drift");
    assert_eq!(alert.tenant, "acme");
    assert_eq!(alert.severity, alerts::model::Severity::High);
    assert_eq!(alert.rule_title, "Enrolment credential drift: extra_token");
    assert_eq!(alert.event_ids, ["reason:extra_token".to_owned(), format!("since:{SINCE}")]);
    assert_eq!(alert.event_time, SINCE.to_string());
    assert_eq!(alert.created_micros, NOW_MICROS);
    assert_eq!(alert.user_name.as_deref(), Some(ENROL_USER));
    assert_eq!(alert.host_name, None);
    assert_eq!(alert.summary.text, r#"{"reason":"extra_token"}"#);
    assert_eq!(alert.id, alerts::id::alert_id("acme", RULE_ID, &alert.event_ids));
    let later = drift_alert(&pending("acme", LATER_SINCE), NOW_MICROS);
    assert_ne!(alert.id, later.id);
    assert_ne!(alert.id, drift_alert(&pending("globex", SINCE), NOW_MICROS).id);
    assert_eq!(alert.id, drift_alert(&pending("acme", SINCE), LATER_NOW_MICROS).id);
    let anonymous = drift_alert(
        &PendingAlert {
            user_id: None,
            ..pending("acme", SINCE)
        },
        u64::MAX,
    );
    assert_eq!(anonymous.user_name, None);
    assert_eq!(anonymous.created_micros, alerts::store::MAX_CREATED_MICROS);
    Ok(())
}


#[test]
fn waiting_alerts_are_capped_and_the_oldest_are_dropped() -> Result<(), Box<dyn Error>> {
    let mut state = CheckState::default();
    push_pending(&mut state, vec![pending("acme", 1)]);
    assert_eq!(state.pending.len(), 1);
    let many: Vec<PendingAlert> = (0..=PENDING_ALERTS_MAX)
        .map(|index| pending("acme", u64::try_from(index).unwrap_or(0) + OFFSET_SINCE))
        .collect();
    push_pending(&mut state, many);
    assert_eq!(state.pending.len(), PENDING_ALERTS_MAX);
    assert_eq!(state.pending.first().map(|alert| alert.since_micros), Some(OFFSET_SINCE + 1));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_drift_stores_one_alert_per_tenant_once_audits_it_and_a_return_to_healthy_is_audited() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let heard: Heard = Arc::new(Mutex::new(Vec::new()));
    let audit = hearing(&heard);
    tick(&rig.runtime, blocking_check, &audit).await;
    assert_eq!(verdict_of_rig(&rig), Some(Verdict::Healthy));
    assert_eq!(inserts(&mut rig), 0);
    assert!(locked(&heard).is_empty());
    locked(&rig.scenario).pats = extra_token();
    tick(&rig.runtime, blocking_check, &audit).await;
    assert_eq!(verdict_of_rig(&rig), Some(Verdict::Drift(Reason::ExtraToken)));
    assert_eq!(inserts(&mut rig), TENANTS);
    assert!(pending_tenants(&rig).is_empty());
    assert_eq!(*locked(&heard), [("extra_token".to_owned(), ENROL_USER.to_owned(), Outcome::Failure)]);
    tick(&rig.runtime, blocking_check, &audit).await;
    tick(&rig.runtime, blocking_check, &audit).await;
    assert_eq!(inserts(&mut rig), 0);
    assert_eq!(locked(&heard).len(), 1);
    locked(&rig.scenario).keys = json_list(&[serde_json::json!({"id": "9", "userId": ENROL_USER})]);
    tick(&rig.runtime, blocking_check, &audit).await;
    assert_eq!(verdict_of_rig(&rig), Some(Verdict::Drift(Reason::KeyPresent)));
    assert_eq!(inserts(&mut rig), 0);
    *locked(&rig.scenario) = healthy_scenario();
    tick(&rig.runtime, blocking_check, &audit).await;
    assert_eq!(verdict_of_rig(&rig), Some(Verdict::Healthy));
    assert_eq!(
        locked(&heard).last(),
        Some(&(HEALTHY_WORD.to_owned(), ENROL_USER.to_owned(), Outcome::Success))
    );
    assert_eq!(inserts(&mut rig), 0);
    assert_eq!(locked(&rig.log).len(), CALLS_PER_CHECK * (MANY + 1));
    assert!(!rig.runtime.selfcheck.running.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn each_flip_into_drift_is_a_new_alert_with_its_own_id() -> Result<(), Box<dyn Error>> {
    let mut rig = rig_with(real_clock).await?;
    let heard: Heard = Arc::new(Mutex::new(Vec::new()));
    let audit = hearing(&heard);
    let mut ids = Vec::new();
    for flip in 0..TICKS {
        locked(&rig.scenario).pats = extra_token();
        tick(&rig.runtime, blocking_check, &audit).await;
        let since = locked(&rig.runtime.selfcheck.state)
            .last
            .as_ref()
            .map(|checked| checked.at_micros)
            .ok_or("no verdict")?;
        ids.push(drift_alert(&pending("acme", since), since).id);
        assert_eq!(inserts(&mut rig), TENANTS, "flip {flip}");
        *locked(&rig.scenario) = healthy_scenario();
        tick(&rig.runtime, blocking_check, &audit).await;
    }
    assert_eq!(ids.len(), TICKS);
    assert_ne!(ids.first(), ids.get(1));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_store_failure_keeps_that_tenant_pending_without_skipping_the_others_and_the_next_tick_retries_it() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let heard: Heard = Arc::new(Mutex::new(Vec::new()));
    let audit = hearing(&heard);
    locked(&rig.scenario).pats = extra_token();
    rig.failing.store(1, Ordering::SeqCst);
    tick(&rig.runtime, blocking_check, &audit).await;
    assert_eq!(inserts(&mut rig), TENANTS);
    assert_eq!(pending_tenants(&rig), ["acme"]);
    assert_eq!(rig.runtime.selfcheck.store_failures.load(Ordering::SeqCst), 1);
    tick(&rig.runtime, blocking_check, &audit).await;
    assert_eq!(inserts(&mut rig), 1);
    assert!(pending_tenants(&rig).is_empty());
    assert_eq!(rig.runtime.selfcheck.store_failures.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_database_that_cannot_be_reached_keeps_every_alert_without_a_retry_loop() -> Result<(), Box<dyn Error>> {
    let held = TcpListener::bind("127.0.0.1:0")?;
    let rig = build(fixed_clock, Some(held.local_addr()?.port())).await?;
    locked(&rig.runtime.selfcheck.state).pending = vec![pending("acme", 1), pending("globex", 1)];
    deliver(&rig.runtime).await;
    assert_eq!(pending_tenants(&rig), ["acme", "globex"]);
    assert_eq!(rig.runtime.selfcheck.store_failures.load(Ordering::SeqCst), TENANTS as u64);
    drop(held);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn nothing_waiting_makes_no_connection_and_a_tenant_the_grammar_refuses_is_dropped() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    deliver(&rig.runtime).await;
    assert!(drain(&mut rig.fake.statements).is_empty());
    locked(&rig.runtime.selfcheck.state).pending = vec![pending("-bad", 1), pending("acme", 1)];
    deliver(&rig.runtime).await;
    assert_eq!(inserts(&mut rig), 1);
    assert!(pending_tenants(&rig).is_empty());
    assert_eq!(rig.runtime.selfcheck.store_failures.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_alert_queued_while_the_store_was_busy_is_kept_behind_the_failed_ones() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    rig.failing.store(1, Ordering::SeqCst);
    locked(&rig.runtime.selfcheck.state).pending = vec![pending("acme", 1)];
    deliver(&rig.runtime).await;
    assert_eq!(pending_tenants(&rig), ["acme"]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_ids_file_that_cannot_be_read_is_unavailable_with_no_zitadel_call_and_an_alert_with_no_user() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let settings = current_config(&rig.runtime.enrol);
    fs::remove_file(&settings.recorded_ids_file)?;
    let heard: Heard = Arc::new(Mutex::new(Vec::new()));
    let audit = hearing(&heard);
    tick(&rig.runtime, blocking_check, &audit).await;
    assert_eq!(verdict_of_rig(&rig), Some(Verdict::Drift(Reason::Unavailable)));
    assert!(locked(&rig.log).is_empty());
    assert_eq!(inserts(&mut rig), TENANTS);
    assert_eq!(*locked(&heard), [("unavailable".to_owned(), NO_USER.to_owned(), Outcome::Failure)]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_zitadel_that_answers_500_is_unavailable() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    locked(&rig.scenario).status = StatusCode::INTERNAL_SERVER_ERROR;
    let heard: Heard = Arc::new(Mutex::new(Vec::new()));
    tick(&rig.runtime, blocking_check, &hearing(&heard)).await;
    assert_eq!(verdict_of_rig(&rig), Some(Verdict::Drift(Reason::Unavailable)));
    Ok(())
}


fn failing_check(_runtime: &Runtime) -> Result<CheckOutcome, ConfigError> {
    Err(passkey_enrol::settings::refused("settings", "refused"))
}


fn panicking_check(_runtime: &Runtime) -> Result<CheckOutcome, ConfigError> {
    std::panic::resume_unwind(Box::new(ACTION_UNREACHED))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_cannot_run_or_panics_leaves_the_verdict_alone_and_frees_the_tick() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let heard: Heard = Arc::new(Mutex::new(Vec::new()));
    let audit = hearing(&heard);
    check_and_record(&rig.runtime, failing_check, &audit).await;
    assert_eq!(verdict_of_rig(&rig), None);
    check_and_record(&rig.runtime, panicking_check, &audit).await;
    assert_eq!(verdict_of_rig(&rig), None);
    tick(&rig.runtime, panicking_check, &audit).await;
    assert!(!rig.runtime.selfcheck.running.load(Ordering::SeqCst));
    assert!(locked(&heard).is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_tick_that_finds_the_last_check_running_is_skipped_and_counted() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    rig.runtime.selfcheck.running.store(true, Ordering::SeqCst);
    let heard: Heard = Arc::new(Mutex::new(Vec::new()));
    tick(&rig.runtime, blocking_check, &hearing(&heard)).await;
    tick(&rig.runtime, blocking_check, &hearing(&heard)).await;
    assert_eq!(rig.runtime.selfcheck.skipped.load(Ordering::SeqCst), TENANTS as u64);
    assert!(locked(&rig.log).is_empty());
    assert!(rig.runtime.selfcheck.running.load(Ordering::SeqCst));
    assert_eq!(verdict_of_rig(&rig), None);
    Ok(())
}


#[test]
fn the_running_flag_is_cleared_when_the_guard_drops() -> Result<(), Box<dyn Error>> {
    let flag = AtomicBool::new(true);
    drop(Release(&flag));
    assert!(!flag.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_blocking_check_fails_when_the_settings_have_no_usable_origin() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let pg = pg_file(dir.path(), rig.fake.port, &pki.ca_pem)?;
    let (broken, _entries) = runtime_on(
        dir.path(),
        &pg,
        |settings| settings.zitadel_base_url = "http://insecure.example.test".to_owned(),
        &rig.log,
    )?;
    assert!(blocking_check(&broken).is_err());
    let good = blocking_check(&rig.runtime)?;
    assert_eq!(good.checked.verdict, Verdict::Healthy);
    assert_eq!(good.tenants, ["acme", "globex"]);
    Ok(())
}


fn outcome(verdict: Verdict, user: Option<&str>, tenants: &[&str]) -> CheckOutcome {
    CheckOutcome {
        checked: Checked {
            verdict,
            identity: Identity {
                recorded: user.map(|id| Recorded {
                    user_id: id.to_owned(),
                    pat_id: ENROL_PAT.to_owned(),
                }),
                origin: "https://zitadel.example.test".to_owned(),
                token_file: PathBuf::from("/run/secrets/token"),
            },
            at_micros: micros_of(fixed_clock()),
        },
        tenants: tenants.iter().map(|tenant| (*tenant).to_owned()).collect(),
    }
}


#[test]
fn recording_a_transition_queues_one_alert_per_tenant_and_a_failing_audit_never_blocks_the_verdict() -> Result<(), Box<dyn Error>> {
    let selfcheck = new_selfcheck(fixed_clock);
    let failing: SelfAuditFn = &|_reason, _user, _outcome| Err(AuditError::Io(std::io::Error::other("closed")));
    record(
        &selfcheck,
        outcome(Verdict::Drift(Reason::SecretPresent), Some(ENROL_USER), &["acme", "globex"]),
        failing,
    );
    let state = locked(&selfcheck.state);
    assert_eq!(state.pending.len(), TENANTS);
    assert!(state
        .pending
        .iter()
        .all(|alert| alert.reason == Reason::SecretPresent && alert.user_id.as_deref() == Some(ENROL_USER)));
    assert_eq!(
        state.last.as_ref().map(|checked| checked.verdict),
        Some(Verdict::Drift(Reason::SecretPresent))
    );
    drop(state);
    record(&selfcheck, outcome(Verdict::Healthy, Some(ENROL_USER), &["acme"]), failing);
    assert_eq!(locked(&selfcheck.state).pending.len(), TENANTS);
    audit_logged(Ok(()));
    audit_logged(Err(AuditError::Io(std::io::Error::other("closed"))));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_ticker_pauses_a_minute_before_each_of_its_rounds_and_stops_after_the_last() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let listener = core_api::server::new_listener();
    run_ticker(Arc::clone(&rig.runtime), listener, TICKS as u64, one_minute_wait).await;
    assert_eq!(locked(&rig.log).len(), CALLS_PER_CHECK * TICKS);
    assert_eq!(verdict_of_rig(&rig), Some(Verdict::Healthy));
    run_ticker(Arc::clone(&rig.runtime), core_api::server::new_listener(), 0, one_minute_wait).await;
    assert_eq!(locked(&rig.log).len(), CALLS_PER_CHECK * TICKS);
    let waiting = run_ticker(Arc::clone(&rig.runtime), core_api::server::new_listener(), TICKS as u64, endless_wait);
    assert!(tokio::time::timeout(Duration::from_millis(NO_TICK_MILLIS), waiting).await.is_err());
    assert_eq!(locked(&rig.log).len(), CALLS_PER_CHECK * TICKS);
    let wrong = run_ticker(Arc::clone(&rig.runtime), core_api::server::new_listener(), 1, no_pause_wait);
    assert!(tokio::time::timeout(Duration::from_millis(NO_TICK_MILLIS), wrong).await.is_err());
    Ok(())
}


/// Resolves at once for any pause but a minute, so a ticker that pauses for another time ticks and the test sees it.
fn no_pause_wait(duration: Duration) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    if duration == Duration::from_secs(SELFCHECK_SECONDS) {
        Box::pin(std::future::pending())
    } else {
        Box::pin(async {})
    }
}


#[tokio::test(flavor = "multi_thread")]
async fn the_audit_record_goes_to_the_module_log_once_it_is_open_and_never_before() -> Result<(), Box<dyn Error>> {
    let before = passkey_enrol::drift::state_audit(&core_api::server::new_listener(), "extra_token", ENROL_USER, Outcome::Failure);
    assert!(matches!(before, Err(AuditError::Io(_))));
    let dir = tempdir()?;
    let environment = crate::serve::env(dir.path()).await?;
    let running = crate::serve::start_with(environment.arguments.clone(), crate::finish::finish_builder).await?;
    let state = running.listener.state.get().ok_or("no state")?;
    passkey_enrol::drift::append_selfcheck(state, "key_present", ENROL_USER, Outcome::Failure)?;
    passkey_enrol::drift::state_audit(&running.listener, HEALTHY_WORD, ENROL_USER, Outcome::Success)?;
    let log = fs::read_to_string(dir.path().join("audit.log"))?;
    let lines: Vec<&str> = log.lines().filter(|line| line.contains("enrol.selfcheck")).collect();
    assert_eq!(lines.len(), TENANTS);
    assert!(lines
        .iter()
        .any(|line| line.contains("\"reason\":\"key_present\"") && line.contains("\"outcome\":\"failure\"")));
    assert!(lines
        .iter()
        .all(|line| line.contains(ENROL_USER) && line.contains("\"actor_id\":\"passkey-enrol\"")));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_self_check_waits_for_the_listener_checks_once_signals_and_then_ticks() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let dir = tempdir()?;
    let environment = crate::serve::env(dir.path()).await?;
    let running = crate::serve::start_with(environment.arguments.clone(), crate::finish::finish_builder).await?;
    let ready = Arc::new(tokio::sync::Notify::new());
    passkey_enrol::serve::start_selfcheck(
        Arc::clone(&rig.runtime),
        running.listener.clone(),
        TICKS as u64,
        one_minute_wait,
        Some(Arc::clone(&ready)),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(HANG_SECONDS), ready.notified()).await?;
    assert_eq!(locked(&rig.log).len(), CALLS_PER_CHECK * (TICKS + 1));
    passkey_enrol::serve::start_selfcheck(Arc::clone(&rig.runtime), running.listener.clone(), 0, one_minute_wait, None).await;
    assert_eq!(locked(&rig.log).len(), CALLS_PER_CHECK * (TICKS + TICKS));
    Ok(())
}


#[tokio::test]
async fn the_pause_resolves() -> Result<(), Box<dyn Error>> {
    passkey_enrol::serve::pause(Duration::ZERO).await;
    Ok(())
}
