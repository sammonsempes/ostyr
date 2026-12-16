use crate::api_fake::{api_execute, ApiFake};
use crate::api_fixture::{
    accounts, body_text, call, config_in, failing_append, knobs, login, now_seconds, seed_accounts, Knobs, NOBODY, OTHER_TENANT, REQUESTER,
    SECOND_REQUESTER, TENANT,
};
use crate::common::types::{Res, TestResult};
use crate::register_fake::Stored;
use agent_command::desktop_claim::Grant;
use axum::body::Body;
use axum::http::StatusCode;
use axum::Router;
use core_api::model::ApiIdentity;
use core_api::model::{ApiConfig, StateInputs};
use core_api::routes::build_router;
use core_api::state::{build_state, read_configured_key, read_configured_list};
use core_api::types::SharedState;
use core_auth::random::os_random;
use core_auth::rbac::{add_custom_roles, builtin_catalog, CustomRole};
use core_auth::store::update_store_file;
use remote_desktop::api::append_open;
use remote_desktop::api_credentials::{
    body_into, body_of, checked_id, count_attempt, credentials_outcome, hardened, rd_credentials_access, rd_credentials_document,
    rd_credentials_router, write_view, AUDIT_READ, AUDIT_REFUSED, CREDENTIALS_PATH, MAX_COUNTED_SESSIONS, MAX_CREDENTIAL_READS,
};
use remote_desktop::api_model::{new_read_counts, CredentialsBackend, CredentialsCaller, CredentialsView};
use remote_desktop::claim_model::{Credentials, Pair};
use remote_desktop::credentials::{new_credentials, put, stored_count, wipe_at};
use remote_desktop::register::LIVE_SKEW_SECONDS;
use remote_desktop::register_model::{ConsentRule, SessionRecord, StoredState};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Error, Write};
use std::sync::atomic::Ordering;
use std::sync::LazyLock;
use std::sync::{Arc, Mutex};
use tempfile::{tempdir, TempDir};
use tokio::sync::Barrier;
use tracing::Dispatch;
use zeroize::Zeroizing;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


fn logging() -> tracing::dispatcher::DefaultGuard {
    LazyLock::force(&ANCHOR);
    tracing::dispatcher::set_default(&Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()))
}


const MARKER: &str = "PW-MARKER-5d1c0e77aa";


const SESSION: usize = 7;


const SECOND: usize = 2;


const THIRD: usize = 3;


const FOURTH: usize = 4;


const FIFTH: usize = 5;


const SIXTH: usize = 6;


const FIELDS: usize = 3;


const BAD_IDS: usize = 5;


const NOT_FOUND_CODE: u16 = 404;


const OTHER_SESSION: usize = 8;


const UPPER_SESSION: usize = 0xabcdef;


const ASSET: &str = "host-7";


const PEER: &str = "peer-abcdef";


const LIFE: i64 = 600;


const FAR_FUTURE: i64 = 300_000_000_000;


const PAST: i64 = 1_000;


const THIRTY_ONE: usize = 31;


const THIRTY_THREE: usize = 33;


pub struct Rig {
    pub dir: TempDir,
    pub router: Router,
    pub state: SharedState,
    pub backend: CredentialsBackend,
    pub fake: Arc<ApiFake>,
    pub credentials: Arc<Credentials>,
    pub peers: Arc<Mutex<BTreeMap<String, String>>>,
}


pub struct Wiring {
    pub append: remote_shell::types::AppendFn,
    pub barrier: Option<Arc<Barrier>>,
}


fn session_id(number: usize) -> String {
    format!("{number:032x}")
}


fn record_of(number: usize, requester: &str, state: StoredState, live_until: i64) -> SessionRecord {
    SessionRecord {
        session_id: session_id(number),
        requester: requester.to_owned(),
        asset: ASSET.to_owned(),
        agent_id: "agent-7".to_owned(),
        state,
        consent_rule: ConsentRule::Required,
        consent: None,
        refusal: None,
        max_seconds: LIFE,
        opened_at: now_seconds() - LIFE,
        live_until,
        issued_at: None,
        closed_at: None,
    }
}


fn pair() -> Pair {
    Pair {
        grant: Grant {
            device_token: Zeroizing::new("DEVICE-TOKEN-MARKER".to_owned()),
            password: Zeroizing::new(MARKER.to_owned()),
        },
        wipe_at: wipe_at(u64::try_from(now_seconds()).unwrap_or(0) + LIFE.unsigned_abs()),
    }
}


fn rig_with(wiring: Wiring) -> Res<Rig> {
    let dir = tempdir()?;
    let config: ApiConfig = config_in(&dir, TENANT)?;
    seed_accounts(&config)?;
    let mut catalog = builtin_catalog();
    add_custom_roles(
        &mut catalog,
        vec![CustomRole {
            name: "desktop-requester".to_owned(),
            permissions: ["remote_desktop.open".to_owned()].into_iter().collect(),
        }],
    )?;
    let inputs = StateInputs {
        key: Arc::new(read_configured_key(&config)?),
        compromised: Arc::new(read_configured_list(&config)?.0),
        catalog: Arc::new(catalog),
        oidc: None,
    };
    let state: SharedState = Arc::new(build_state(&config, &inputs, rd_credentials_access(), vec![rd_credentials_document()])?);
    let fake: Arc<ApiFake> = Knobs { ..knobs() }.fake;
    let store_fake = Arc::clone(&fake);
    let barrier = wiring.barrier;
    let credentials = Arc::new(new_credentials());
    let peers = Arc::new(Mutex::new(BTreeMap::from([(ASSET.to_owned(), PEER.to_owned())])));
    let peer_map = Arc::clone(&peers);
    let backend = CredentialsBackend {
        store: Arc::new(move |scope, statement| {
            let held = barrier.clone();
            let inner = Arc::clone(&store_fake);
            Box::pin(async move {
                if let Some(both) = held {
                    both.wait().await;
                }
                api_execute(inner, scope, statement).await
            })
        }),
        credentials: Arc::clone(&credentials),
        reads: Arc::new(new_read_counts()),
        peer_of: Arc::new(move |_tenant, asset| peer_map.lock().ok().and_then(|held| held.get(asset).cloned())),
        append: wiring.append,
    };
    let router = build_router(Arc::clone(&state), rd_credentials_router(backend.clone()));
    Ok(Rig {
        dir,
        router,
        state,
        backend,
        fake,
        credentials,
        peers,
    })
}


fn rig() -> Res<Rig> {
    rig_with(Wiring {
        append: append_open,
        barrier: None,
    })
}


fn add_row(rig: &Rig, tenant: &str, record: SessionRecord) -> Res<()> {
    rig.fake.register.rows.lock().map_err(|_poisoned| "rows")?.push(Stored {
        tenant: tenant.to_owned(),
        record,
    });
    Ok(())
}


fn issued_row(rig: &Rig, number: usize, requester: &str) -> Res<()> {
    add_row(rig, TENANT, record_of(number, requester, StoredState::Issued, now_seconds() + LIFE))
}


fn store_pair(rig: &Rig, number: usize) -> Res<()> {
    put(&rig.credentials, TENANT, &session_id(number), pair(), u64::try_from(now_seconds())?)?;
    Ok(())
}


fn ready(rig: &Rig) -> Res<()> {
    issued_row(rig, SESSION, REQUESTER)?;
    store_pair(rig, SESSION)
}


pub struct Answer {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub text: String,
}


async fn read_as(rig: &Rig, user: &str, path: &str) -> Res<Answer> {
    let token = login(&rig.router, user).await?;
    send(rig, "GET", path, Some(&token)).await
}


async fn send(rig: &Rig, method: &str, path: &str, token: Option<&str>) -> Res<Answer> {
    let response = call(&rig.router, method, path, token, Body::empty()).await?;
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .filter(|(name, _value)| name.as_str() != "x-request-id")
        .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap_or("").to_owned()))
        .collect();
    Ok(Answer {
        status,
        headers,
        text: body_text(response).await?,
    })
}


fn path_of(id: &str) -> String {
    format!("/remote-desktop/sessions/{id}/credentials")
}


fn header<'a>(answer: &'a Answer, name: &str) -> Option<&'a str> {
    answer
        .headers
        .iter()
        .find(|(found, _value)| found == name)
        .map(|(_name, value)| value.as_str())
}


fn code_of(answer: &Answer) -> Res<String> {
    let json: Value = serde_json::from_str(&answer.text)?;
    Ok(json
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
        .ok_or("no code")?
        .to_owned())
}


fn audit_records(rig: &Rig, action: &str) -> Res<Vec<Value>> {
    let text = std::fs::read_to_string(rig.dir.path().join("audit.log"))?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    Ok(records
        .into_iter()
        .filter(|record| record.get("action") == Some(&json!(action)))
        .collect())
}


fn statements(rig: &Rig) -> usize {
    rig.fake.register.statements.load(Ordering::SeqCst)
}


fn no_leak(answer: &Answer) {
    assert!(!answer.text.contains(MARKER));
    assert!(!answer.text.contains("DEVICE-TOKEN-MARKER"));
    assert_eq!(header(answer, "cache-control"), Some("no-store"));
    assert_eq!(header(answer, "pragma"), Some("no-cache"));
    assert!(header(answer, "etag").is_none());
    assert!(header(answer, "set-cookie").is_none());
}


#[tokio::test]
async fn the_requester_reads_once_with_the_three_fields_and_no_store() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    let first = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(first.status, StatusCode::OK);
    let json: Value = serde_json::from_str(&first.text)?;
    assert_eq!(json.get("password"), Some(&json!(MARKER)));
    assert_eq!(json.get("peer"), Some(&json!(PEER)));
    assert!(json.get("expires_at").and_then(Value::as_str).is_some());
    assert_eq!(json.as_object().map(serde_json::Map::len), Some(FIELDS));
    assert!(!first.text.contains("DEVICE-TOKEN-MARKER"));
    assert_eq!(header(&first, "cache-control"), Some("no-store"));
    assert_eq!(header(&first, "pragma"), Some("no-cache"));
    assert_eq!(header(&first, "content-type"), Some("application/json"));
    assert!(header(&first, "etag").is_none());
    assert!(header(&first, "set-cookie").is_none());
    assert_eq!(stored_count(&rig.credentials), 0);
    let second = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(second.status, StatusCode::CONFLICT);
    assert_eq!(code_of(&second)?, "credentials_unavailable");
    no_leak(&second);
    Ok(())
}


#[tokio::test]
async fn a_non_requester_gets_the_absent_answer_byte_for_byte_and_the_pair_stays() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    let foreign = read_as(&rig, SECOND_REQUESTER, &path_of(&session_id(SESSION))).await?;
    let absent = read_as(&rig, SECOND_REQUESTER, &path_of(&session_id(OTHER_SESSION))).await?;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND);
    assert_eq!(
        (foreign.status, &foreign.headers, &foreign.text),
        (absent.status, &absent.headers, &absent.text)
    );
    no_leak(&foreign);
    assert_eq!(stored_count(&rig.credentials), 1);
    let owner = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(owner.status, StatusCode::OK);
    let refused = audit_records(&rig, AUDIT_REFUSED)?;
    assert_eq!(refused.len(), SECOND);
    assert!(refused
        .iter()
        .any(|record| record.get("parameters").and_then(|map| map.get("reason")) == Some(&json!("not_requester"))));
    Ok(())
}


#[tokio::test]
async fn another_tenants_session_is_the_absent_answer_even_with_a_tenant_query() -> TestResult {
    let rig = rig()?;
    add_row(
        &rig,
        OTHER_TENANT,
        record_of(SESSION, REQUESTER, StoredState::Issued, now_seconds() + LIFE),
    )?;
    put(
        &rig.credentials,
        OTHER_TENANT,
        &session_id(SESSION),
        pair(),
        u64::try_from(now_seconds())?,
    )?;
    let foreign = read_as(&rig, REQUESTER, &format!("{}?tenant={OTHER_TENANT}", path_of(&session_id(SESSION)))).await?;
    let absent = read_as(&rig, REQUESTER, &path_of(&session_id(OTHER_SESSION))).await?;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND);
    assert_eq!((&foreign.headers, &foreign.text), (&absent.headers, &absent.text));
    assert_eq!(stored_count(&rig.credentials), 1);
    Ok(())
}


#[tokio::test]
async fn a_malformed_id_is_the_absent_answer_and_calls_no_store() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    issued_row(&rig, UPPER_SESSION, REQUESTER)?;
    store_pair(&rig, UPPER_SESSION)?;
    let absent = read_as(&rig, REQUESTER, &path_of(&session_id(OTHER_SESSION))).await?;
    let before = statements(&rig);
    let bad = [
        format!("{UPPER_SESSION:032X}"),
        "%00".repeat(THIRTY_TWO),
        "a".repeat(THIRTY_ONE),
        "a".repeat(THIRTY_THREE),
        format!("{}%00", "a".repeat(THIRTY_ONE)),
    ];
    let token = login(&rig.router, REQUESTER).await?;
    let mut answers = Vec::new();
    for id in &bad {
        answers.push(send(&rig, "GET", &path_of(id), Some(&token)).await?);
    }
    assert_eq!(
        answers.iter().map(|answer| answer.status.as_u16()).collect::<Vec<_>>(),
        vec![NOT_FOUND_CODE; BAD_IDS]
    );
    assert!(answers
        .iter()
        .all(|answer| (&answer.headers, &answer.text) == (&absent.headers, &absent.text)));
    assert_eq!(statements(&rig), before);
    assert_eq!(stored_count(&rig.credentials), SECOND);
    Ok(())
}


const THIRTY_TWO: usize = 32;


#[tokio::test]
async fn a_row_that_is_not_live_and_issued_is_a_409_and_takes_nothing() -> TestResult {
    let rig = rig()?;
    let now = now_seconds();
    let rows = [
        (1, StoredState::Requested, now + LIFE),
        (SECOND, StoredState::Closed, now + LIFE),
        (THIRD, StoredState::Refused, now + LIFE),
        (FOURTH, StoredState::Issued, now - LIFE),
        (FIFTH, StoredState::Issued, now - LIFE_SKEW),
        (SIXTH, StoredState::Requested, now - LIFE),
    ];
    rows.iter().try_for_each(|(number, state, live)| -> Res<()> {
        add_row(&rig, TENANT, record_of(*number, REQUESTER, *state, *live))?;
        store_pair(&rig, *number)
    })?;
    let token = login(&rig.router, REQUESTER).await?;
    for (number, _state, _live) in &rows {
        let answer = send(&rig, "GET", &path_of(&session_id(*number)), Some(&token)).await?;
        assert_eq!(answer.status, StatusCode::CONFLICT);
        assert_eq!(code_of(&answer)?, "credentials_unavailable");
        no_leak(&answer);
    }
    assert_eq!(stored_count(&rig.credentials), rows.len());
    Ok(())
}


const LIFE_SKEW: i64 = LIVE_SKEW_SECONDS - 1;


#[tokio::test]
async fn a_row_at_the_edge_of_its_slot_reads_as_not_live() -> TestResult {
    let rig = rig()?;
    add_row(&rig, TENANT, record_of(1, REQUESTER, StoredState::Issued, now_seconds() - 1))?;
    store_pair(&rig, 1)?;
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(1))).await?;
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(stored_count(&rig.credentials), 1);
    Ok(())
}


#[tokio::test]
async fn the_permission_is_checked_on_every_request() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    let denied = read_as(&rig, NOBODY, &path_of(&session_id(SESSION))).await?;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert!(!denied.text.contains(MARKER));
    let token = login(&rig.router, REQUESTER).await?;
    update_store_file(&rig.dir.path().join("accounts.json"), os_random, |stored, _| {
        stored
            .get_mut(REQUESTER)
            .into_iter()
            .for_each(|account| account.roles = ["reader".to_owned()].into_iter().collect());
        Ok(())
    })?
    .saved?;
    let after = send(&rig, "GET", &path_of(&session_id(SESSION)), Some(&token)).await?;
    assert!(after.status == StatusCode::FORBIDDEN || after.status == StatusCode::UNAUTHORIZED);
    assert!(!after.text.contains(MARKER));
    assert_eq!(stored_count(&rig.credentials), 1);
    assert!(accounts().len() > 1);
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_loses_the_pair_and_releases_nothing() -> TestResult {
    let _log = logging();
    let rig = rig_with(Wiring {
        append: failing_append,
        barrier: None,
    })?;
    ready(&rig)?;
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(code_of(&answer)?, "audit_unavailable");
    no_leak(&answer);
    assert_eq!(stored_count(&rig.credentials), 0);
    let again = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(again.status, StatusCode::CONFLICT);
    Ok(())
}


#[tokio::test]
async fn the_read_is_audited_before_the_body_and_never_holds_a_secret() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(answer.status, StatusCode::OK);
    let records = audit_records(&rig, AUDIT_READ)?;
    assert_eq!(records.len(), 1);
    let record = records.first().ok_or("no record")?;
    assert_eq!(record.get("target"), Some(&json!(session_id(SESSION))));
    assert_eq!(record.get("outcome"), Some(&json!("success")));
    let log = std::fs::read_to_string(rig.dir.path().join("audit.log"))?;
    assert!(!log.contains(MARKER));
    assert!(!log.contains("DEVICE-TOKEN-MARKER"));
    Ok(())
}


#[tokio::test]
async fn two_concurrent_reads_release_the_password_to_exactly_one() -> TestResult {
    let rig = rig_with(Wiring {
        append: append_open,
        barrier: Some(Arc::new(Barrier::new(SECOND))),
    })?;
    ready(&rig)?;
    let first_token = login(&rig.router, REQUESTER).await?;
    let second_token = login(&rig.router, REQUESTER).await?;
    let path = path_of(&session_id(SESSION));
    let (first, second) = tokio::join!(
        send(&rig, "GET", &path, Some(&first_token)),
        send(&rig, "GET", &path, Some(&second_token))
    );
    let statuses = [first?.status, second?.status];
    assert_eq!(statuses.iter().filter(|status| **status == StatusCode::OK).count(), 1);
    assert_eq!(statuses.iter().filter(|status| **status == StatusCode::CONFLICT).count(), 1);
    Ok(())
}


#[tokio::test]
async fn the_fourth_attempt_is_a_counted_429_even_when_the_pair_is_there() -> TestResult {
    let rig = rig()?;
    issued_row(&rig, SESSION, REQUESTER)?;
    let token = login(&rig.router, REQUESTER).await?;
    let path = path_of(&session_id(SESSION));
    for _attempt in 0..MAX_CREDENTIAL_READS {
        assert_eq!(send(&rig, "GET", &path, Some(&token)).await?.status, StatusCode::CONFLICT);
    }
    store_pair(&rig, SESSION)?;
    let capped = send(&rig, "GET", &path, Some(&token)).await?;
    assert_eq!(capped.status, StatusCode::TOO_MANY_REQUESTS);
    no_leak(&capped);
    assert_eq!(stored_count(&rig.credentials), 1);
    Ok(())
}


#[tokio::test]
async fn the_read_cap_is_per_session_and_a_non_requester_does_not_spend_it() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    issued_row(&rig, OTHER_SESSION, REQUESTER)?;
    let other = login(&rig.router, SECOND_REQUESTER).await?;
    for _attempt in 0..=MAX_CREDENTIAL_READS {
        assert_eq!(
            send(&rig, "GET", &path_of(&session_id(SESSION)), Some(&other)).await?.status,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        read_as(&rig, REQUESTER, &path_of(&session_id(OTHER_SESSION))).await?.status,
        StatusCode::CONFLICT
    );
    assert_eq!(read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?.status, StatusCode::OK);
    Ok(())
}


#[test]
fn the_counter_forgets_at_the_slot_end_and_refuses_a_full_table() -> TestResult {
    let reads = new_read_counts();
    let key = |number: usize| (TENANT.to_owned(), session_id(number));
    (0..MAX_CREDENTIAL_READS).try_for_each(|_attempt| count_attempt(&reads, key(1), PAST, 1).map_err(|refusal| refusal.code))?;
    assert!(count_attempt(&reads, key(1), PAST, 1).is_err());
    assert!(count_attempt(&reads, key(1), PAST + LIFE, PAST).is_ok());
    let full = new_read_counts();
    (0..MAX_COUNTED_SESSIONS).try_for_each(|number| count_attempt(&full, key(number), FAR_FUTURE, 1).map_err(|refusal| refusal.code))?;
    assert!(count_attempt(&full, key(MAX_COUNTED_SESSIONS), FAR_FUTURE, 1).is_err());
    assert!(count_attempt(&full, key(1), FAR_FUTURE, 1).is_ok());
    Ok(())
}


#[tokio::test]
async fn only_get_reaches_the_route_and_nothing_else_takes_the_pair() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    let token = login(&rig.router, REQUESTER).await?;
    for method in ["HEAD", "POST", "PUT", "DELETE", "PATCH"] {
        let answer = send(&rig, method, &path_of(&session_id(SESSION)), Some(&token)).await?;
        assert_ne!(answer.status, StatusCode::OK, "{method}");
        assert!(!answer.text.contains(MARKER));
    }
    assert_eq!(stored_count(&rig.credentials), 1);
    let answer = send(
        &rig,
        "GET",
        &format!("{}?password=x&tenant={OTHER_TENANT}", path_of(&session_id(SESSION))),
        Some(&token),
    )
    .await?;
    assert_eq!(answer.status, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn an_asset_without_a_peer_is_a_409_that_keeps_the_pair() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    rig.peers.lock().map_err(|_poisoned| "peers")?.clear();
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(answer.status, StatusCode::CONFLICT);
    no_leak(&answer);
    assert_eq!(stored_count(&rig.credentials), 1);
    Ok(())
}


#[tokio::test]
async fn an_unwritable_expiry_is_a_500_that_keeps_the_pair() -> TestResult {
    let rig = rig()?;
    add_row(&rig, TENANT, record_of(SESSION, REQUESTER, StoredState::Issued, FAR_FUTURE))?;
    store_pair(&rig, SESSION)?;
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    no_leak(&answer);
    assert_eq!(stored_count(&rig.credentials), 1);
    Ok(())
}


#[tokio::test]
async fn a_pair_past_its_wipe_time_is_not_released() -> TestResult {
    let rig = rig()?;
    issued_row(&rig, SESSION, REQUESTER)?;
    rig.credentials
        .pairs
        .lock()
        .map_err(|_poisoned| "pairs")?
        .insert((TENANT.to_owned(), session_id(SESSION)), Pair { wipe_at: 1, ..pair() });
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(answer.status, StatusCode::CONFLICT);
    Ok(())
}


#[tokio::test]
async fn a_failing_store_is_a_fixed_503() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    *rig.fake.fail_on.lock().map_err(|_poisoned| "fail")? = Some((remote_desktop::register::GET_SQL, || {
        remote_shell::error::StoreError::Lease(alerts::error::StoreError::TenantMismatch)
    }));
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    no_leak(&answer);
    assert_eq!(stored_count(&rig.credentials), 1);
    Ok(())
}


#[tokio::test]
async fn a_hostile_row_is_a_fixed_500() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    *rig.fake.fail_on.lock().map_err(|_poisoned| "fail")? = Some((remote_desktop::register::GET_SQL, || remote_shell::error::StoreError::BadRow {
        column: "x",
    }));
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    no_leak(&answer);
    Ok(())
}


struct Failing;


impl Write for Failing {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(Error::other("sink down"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[test]
fn the_body_is_one_object_and_a_failing_sink_is_a_fixed_error() -> TestResult {
    let body = body_of((MARKER, PEER, "2030-01-01T00:00:00Z")).map_err(|refused| refused.reason)?;
    let json: Value = serde_json::from_slice(&body)?;
    assert_eq!(json, json!({"password": MARKER, "peer": PEER, "expires_at": "2030-01-01T00:00:00Z"}));
    assert!(body_into(Failing, (MARKER, PEER, "x")).is_err());
    assert!(write_view(
        Failing,
        &CredentialsView {
            password: MARKER,
            peer: PEER,
            expires_at: "x"
        }
    )
    .is_err());
    let refused = body_into(Failing, (MARKER, PEER, "x")).err().ok_or("no error")?;
    assert!(!format!("{refused:?}").contains(MARKER));
    Ok(())
}


#[test]
fn a_bad_path_is_refused_before_any_lookup() -> TestResult {
    use axum::extract::rejection::PathRejection;
    let missing: Result<axum::extract::Path<String>, PathRejection> = Err(PathRejection::MissingPathParams(Default::default()));
    assert!(checked_id(missing).is_err());
    Ok(())
}


#[test]
fn the_access_table_and_document_name_the_one_route() -> TestResult {
    let table = rd_credentials_access();
    assert_eq!(table.len(), 1);
    assert!(table.contains_key(&format!("GET {CREDENTIALS_PATH}")));
    let document = serde_json::to_string(&rd_credentials_document())?;
    assert!(document.contains("/remote-desktop/sessions/{id}/credentials"));
    Ok(())
}


#[test]
fn every_answer_is_hardened_by_the_route_itself_not_only_by_the_platform_layer() -> TestResult {
    let answer = hardened(axum::response::Response::new(Body::empty()));
    assert_eq!(
        answer.headers().get("cache-control").and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(answer.headers().get("pragma").and_then(|value| value.to_str().ok()), Some("no-cache"));
    assert!(answer.headers().get("etag").is_none());
    Ok(())
}


#[tokio::test]
async fn a_refusal_whose_audit_also_fails_still_answers() -> TestResult {
    let _log = logging();
    let rig = rig_with(Wiring {
        append: failing_append,
        barrier: None,
    })?;
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(OTHER_SESSION))).await?;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    no_leak(&answer);
    Ok(())
}


#[tokio::test]
async fn a_stored_row_outside_its_grammar_is_a_fixed_500() -> TestResult {
    let rig = rig()?;
    let mut record = record_of(SESSION, REQUESTER, StoredState::Issued, now_seconds() + LIFE);
    record.asset = "BAD ASSET".to_owned();
    add_row(&rig, TENANT, record)?;
    store_pair(&rig, SESSION)?;
    let answer = read_as(&rig, REQUESTER, &path_of(&session_id(SESSION))).await?;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    no_leak(&answer);
    assert_eq!(stored_count(&rig.credentials), 1);
    Ok(())
}


#[tokio::test]
async fn an_identity_outside_the_tenant_grammar_is_a_fixed_500_and_calls_no_store() -> TestResult {
    let rig = rig()?;
    ready(&rig)?;
    let caller = CredentialsCaller {
        app: Arc::clone(&rig.state),
        identity: Arc::new(ApiIdentity {
            module: "remote-desktop".to_owned(),
            tenant: "-bad".to_owned(),
            generation: 0,
        }),
        user: REQUESTER.to_owned(),
        request_id: "r".repeat(THIRTY_TWO),
        backend: rig.backend.clone(),
    };
    let before = statements(&rig);
    let refused = credentials_outcome(&caller, Ok(axum::extract::Path(session_id(SESSION))))
        .await
        .err()
        .ok_or("released")?;
    assert_eq!(refused.refusal.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(statements(&rig), before);
    assert_eq!(stored_count(&rig.credentials), 1);
    Ok(())
}
