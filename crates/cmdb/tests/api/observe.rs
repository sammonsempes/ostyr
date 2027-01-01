use crate::fixture::{fixture_with, Fixture, ADMINISTRATOR, ANALYST, OTHER_TENANT, READER, TENANT};
use crate::http::{body_json, login};
use crate::store_memory::{handle, lock, other_error, unique_violation, Db, Forced};
use crate::types::{Recorded, TestError, TestResult};
use alerts::error::StoreError as LeaseError;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode};
use axum::Router;
use cmdb::api::{
    coded, derived_target, is_json, observe_entry, observe_failure, observe_flow, request_id_of, request_refusal, written_parameters, ObserveInput,
    MAXIMAL_OBSERVATION_BODY, NO_REQUEST_ID, OBSERVATION_BODY_LIMIT, OBSERVE_ACTION, OBSERVE_AUDIT_KEYS,
};
use cmdb::api_model::{AuditStamp, CmdbBackend};
use cmdb::error::{CmdbError, RequestError, StoreError};
use cmdb::model::{Asset, AssetKind, Event, IdentityKey, Limits, Observation, Outcome as StoredOutcome, RefusedConflict, Stored};
use cmdb::observe::{
    apply_cut, attempt_bound, may_retry, observe_stored, observed_of, API_APPLY_DEADLINE, API_CONNECT_DEADLINE, API_READ_DEADLINE, API_SOURCE,
};
use cmdb::reconcile::{MAX_ATTRIBUTE_NAME_BYTES, MAX_OBSERVATION_ATTRIBUTES, MAX_VALUE_BYTES};
use cmdb::request::{parse_observation, MAX_REQUEST_KEYS};
use cmdb::store::{load_assets, read_cut, read_failure, reconcile_stored, APPLY_SQL};
use cmdb::stored::{AssetCounts, AssetSummary, SummaryList};
use cmdb::types::{RowFuture, TruthMap};
use core_api::model::{ApiError, ApiIdentity, Authenticated};
use core_api::routes::BODY_LIMIT_BYTES;
use core_api::state::DETACHED_DRAIN_SECONDS;
use core_audit::error::AuditError;
use core_audit::model::{NewEntry, Outcome as AuditOutcome};
use core_auth::model::Session;
use core_auth::session::hash_token;
use core_pg::error::PgError;
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::scope::{tenant_scope, TenantScope};
use secrecy::SecretString;
use serde_json::{json, Value};
use std::future::{pending, ready};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::time::{advance, sleep, timeout, Instant};
use tower::ServiceExt;


const SMALL_ATTRIBUTES: usize = 256;


const FLOOD_ENTRIES: usize = 1_500;


const FULL_TENANT: usize = 10_000;


const SLOW_APPLY: Duration = Duration::from_secs(30);


const FAST_ENOUGH_APPLY: Duration = Duration::from_secs(APPLY_CUT_SECONDS);


const APPLY_SECONDS: u64 = 10;


const APPLY_CUT_SECONDS: u64 = 25;


const ATTEMPT_SECONDS: u64 = 65;


const ENTRY_OVERHEAD: usize = 8;


const ENVELOPE: usize = 256;


const TWO: usize = 2;


const THREE: usize = 3;


const INVALID_UTF8: [u8; 2] = [0xff, 0xfe];


const HANG_GUARD: Duration = Duration::from_secs(1_000);


const ONE_MILLI: Duration = Duration::from_millis(1);


const RETRY_ATTEMPTS: usize = 3;


const FOUR_TIMES: usize = 4;


const SIX_BYTES: usize = 6;


const NINE_ENTRIES: usize = 9;


pub fn store_executor<'a>(db: &'a Db) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + Sync + 'a {
    move |scope, sql, params| -> RowFuture<'a> { Box::pin(ready(handle(db, &scope, sql, &params))) }
}


pub fn summary_of(asset: &Asset) -> AssetSummary {
    AssetSummary {
        id: asset.id.clone(),
        kind: "server".to_owned(),
        lifecycle: "in_service".to_owned(),
        version: 0,
        counts: AssetCounts {
            keys: 0,
            attributes: 0,
            open_conflicts: 0,
        },
    }
}


pub fn write_backend(db: &Arc<Db>) -> CmdbBackend {
    let list_db = Arc::clone(db);
    let observe_db = Arc::clone(db);
    CmdbBackend {
        list: Arc::new(move |scope, _page| {
            let held = Arc::clone(&list_db);
            Box::pin(async move {
                let snapshot = load_assets(&store_executor(&held), &scope, &Limits::default()).await?;
                Ok(SummaryList {
                    summaries: snapshot.assets.iter().map(summary_of).collect(),
                    next: None,
                })
            })
        }),
        get: Arc::new(|_scope, _id| Box::pin(async { Err(StoreError::BadId) })),
        observe: Arc::new(move |scope, observation| {
            let held = Arc::clone(&observe_db);
            Box::pin(async move {
                let exec = store_executor(&held);
                observe_stored(&exec, &exec, &scope, &observation, Instant::now()).await
            })
        }),
    }
}


pub struct Written {
    pub fx: Fixture,
    pub store: Arc<Db>,
}


pub fn written() -> Result<Written, TestError> {
    let store = Arc::new(Db::default());
    let backend_store = Arc::clone(&store);
    let fx = fixture_with(move |_db| write_backend(&backend_store))?;
    Ok(Written { fx, store })
}


pub async fn post_as(router: &Router, path: &str, token: Option<&str>, content_type: &str, body: Vec<u8>) -> Result<Response<Body>, TestError> {
    let mut builder = Request::builder().method("POST").uri(path).header("content-type", content_type);
    if let Some(value) = token {
        builder = builder.header("authorization", format!("Bearer {value}"));
    }
    let mut request = builder.body(Body::from(body))?;
    request.extensions_mut().insert(ConnectInfo(crate::http::source()));
    Ok(router.clone().oneshot(request).await?)
}


pub async fn post(router: &Router, token: &str, body: &Value) -> Result<Response<Body>, TestError> {
    post_as(
        router,
        "/assets/observations",
        Some(token),
        "application/json",
        body.to_string().into_bytes(),
    )
    .await
}


pub async fn post_text(router: &Router, token: &str, text: &str) -> Result<Response<Body>, TestError> {
    post_as(router, "/assets/observations", Some(token), "application/json", text.as_bytes().to_vec()).await
}


/// The administrator role needs an enrolled second factor to log in, which is not under test here: the session is planted.
pub fn admin_token(fx: &Fixture) -> Result<String, TestError> {
    let now = OffsetDateTime::now_utc();
    let token = "planted-administrator-token";
    fx.state.auth.lock().map_err(|_poisoned| "poisoned")?.sessions.insert(
        hash_token(token),
        Session {
            user: ADMINISTRATOR.to_owned(),
            created_at: now,
            last_seen: now,
            idp: None,
        },
    );
    Ok(token.to_owned())
}


pub fn serial(value: &str, attributes: &Value) -> Value {
    json!({"kind": "server", "keys": {"serial_number": value}, "attributes": attributes})
}


pub fn code_of(body: &Value) -> Option<&str> {
    body.get("error").and_then(|error| error.get("code")).and_then(Value::as_str)
}


pub fn stored_attribute(db: &Db, tenant: &str, asset: &str, name: &str) -> Option<(String, String)> {
    lock(&db.tenants)
        .get(tenant)
        .and_then(|found| found.attributes.get(&(asset.to_owned(), name.to_owned())).cloned())
}


pub fn asset_count(db: &Db, tenant: &str) -> usize {
    lock(&db.tenants).get(tenant).map_or(0, |found| found.assets.len())
}


pub fn identity() -> ApiIdentity {
    ApiIdentity {
        module: "cmdb".to_owned(),
        tenant: TENANT.to_owned(),
        generation: 1,
    }
}


pub fn session() -> Authenticated {
    Authenticated {
        user: ADMINISTRATOR.to_owned(),
        token: SecretString::from("token".to_owned()),
    }
}


pub fn stamp() -> AuditStamp<'static> {
    AuditStamp {
        request_id: "req-1",
        timestamp: crate::fixture::frozen_clock(),
    }
}


pub fn observation_of(value: &str) -> Observation {
    Observation {
        source: API_SOURCE.to_owned(),
        kind: AssetKind::Server,
        keys: [(IdentityKey::SerialNumber, value.to_owned())].into_iter().collect(),
        attributes: [("owner".to_owned(), "ann".to_owned())].into_iter().collect(),
    }
}


pub fn recording() -> (Recorded, impl Fn(NewEntry) -> Result<(), AuditError> + Sync) {
    let seen: Recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    (seen, move |entry| {
        sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(entry);
        Ok(())
    })
}


pub fn failing_audit(_entry: NewEntry) -> Result<(), AuditError> {
    Err(AuditError::LogPoisoned)
}


pub fn input<'a>(session: Option<&'a Authenticated>, json: bool, body: axum::body::Bytes) -> ObserveInput<'a> {
    ObserveInput {
        session,
        json,
        body,
        stamp: stamp(),
    }
}


pub fn valid_body() -> axum::body::Bytes {
    axum::body::Bytes::from(serial("SN-1", &json!({"owner": "ann"})).to_string())
}


pub fn backend_returning(error: fn() -> StoreError) -> CmdbBackend {
    CmdbBackend {
        list: Arc::new(|_scope, _page| Box::pin(async { Err(StoreError::BadId) })),
        get: Arc::new(|_scope, _id| Box::pin(async { Err(StoreError::BadId) })),
        observe: Arc::new(move |_scope, _observation| Box::pin(async move { Err(error()) })),
    }
}


pub fn uncertain() -> StoreError {
    StoreError::Pg(PgError::ClientDeadline { seconds: APPLY_SECONDS })
}


pub fn timed_out() -> StoreError {
    read_cut(API_READ_DEADLINE)
}


pub fn the_asset() -> Asset {
    Asset {
        id: "serial_number:SN-1".to_owned(),
        kind: AssetKind::Server,
        lifecycle: cmdb::model::Lifecycle::InService,
        keys: [(IdentityKey::SerialNumber, "SN-1".to_owned())].into_iter().collect(),
        attributes: Default::default(),
    }
}


#[tokio::test]
async fn an_administrator_creates_updates_and_the_audit_records_each_write() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    let created = post(&rig.fx.router, &token, &serial("SN-9", &json!({"owner": "ann"}))).await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let answer = body_json(created).await?;
    assert_eq!(
        answer,
        json!({"asset": "serial_number:SN-9", "created": true, "conflicts_written": 0, "conflicts_refused": 0, "conflicts_duplicate": 0})
    );
    let same = post(&rig.fx.router, &token, &serial("SN-9", &json!({"owner": "ann"}))).await?;
    assert_eq!(same.status(), StatusCode::OK);
    assert_eq!(body_json(same).await?.get("created"), Some(&json!(false)));
    let changed = post(&rig.fx.router, &token, &serial("SN-9", &json!({"owner": "bob"}))).await?;
    assert_eq!(changed.status(), StatusCode::OK);
    assert_eq!(body_json(changed).await?.get("conflicts_written"), Some(&json!(0)));
    assert_eq!(
        stored_attribute(&rig.store, TENANT, "serial_number:SN-9", "owner"),
        Some(("bob".to_owned(), "api".to_owned()))
    );
    let log = std::fs::read_to_string(rig.fx._dir.path().join("audit.log"))?;
    let lines: Vec<&str> = log.lines().filter(|line| line.contains(OBSERVE_ACTION)).collect();
    assert_eq!(lines.len(), THREE, "{log}");
    let first = lines.first().ok_or("no record")?;
    assert!(
        first.contains("serial_number:SN-9") && first.contains(ADMINISTRATOR) && first.contains("\"created\":\"true\""),
        "{first}"
    );
    Ok(())
}


#[tokio::test]
async fn another_sources_value_makes_a_counted_conflict_and_is_kept() -> TestResult {
    let rig = written()?;
    let scope = tenant_scope(TENANT)?;
    let mut seed = observation_of("SN-5");
    seed.source = "agent".to_owned();
    let exec = store_executor(&rig.store);
    reconcile_stored(&exec, &scope, &seed, &TruthMap::new(), &Limits::default()).await?;
    let token = admin_token(&rig.fx)?;
    let response = post(&rig.fx.router, &token, &serial("SN-5", &json!({"owner": "bob"}))).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let answer = body_json(response).await?;
    assert_eq!(answer.get("conflicts_written"), Some(&json!(1)));
    assert_eq!(
        stored_attribute(&rig.store, TENANT, "serial_number:SN-5", "owner"),
        Some(("ann".to_owned(), "agent".to_owned()))
    );
    assert_eq!(lock(&rig.store.tenants).get(TENANT).map(|found| found.conflicts.len()), Some(1));
    Ok(())
}


#[tokio::test]
async fn only_the_administrator_writes() -> TestResult {
    let rig = written()?;
    let body = serial("SN-1", &json!({}));
    for user in [READER, ANALYST] {
        let token = login(&rig.fx.router, user).await?;
        assert_eq!(post(&rig.fx.router, &token, &body).await?.status(), StatusCode::FORBIDDEN, "{user}");
    }
    let anonymous = post_as(
        &rig.fx.router,
        "/assets/observations",
        None,
        "application/json",
        body.to_string().into_bytes(),
    )
    .await?;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(asset_count(&rig.store, TENANT), 0);
    let admin = admin_token(&rig.fx)?;
    assert_eq!(post(&rig.fx.router, &admin, &body).await?.status(), StatusCode::CREATED);
    Ok(())
}


#[tokio::test]
async fn a_forged_source_tenant_or_lifecycle_in_the_body_is_a_400_and_the_source_is_api() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    for field in ["source", "tenant", "lifecycle", "id", "version"] {
        let mut body = serial("SN-2", &json!({"owner": "ann"}));
        body.as_object_mut().ok_or("not an object")?.insert(field.to_owned(), json!("declared"));
        let response = post(&rig.fx.router, &token, &body).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
    }
    assert_eq!(asset_count(&rig.store, TENANT), 0);
    let mut builder = Request::builder()
        .method("POST")
        .uri("/assets/observations")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"));
    for header in ["x-source", "x-tenant", "x-forwarded-tenant"] {
        builder = builder.header(header, "virt-inventory:x");
    }
    let mut request = builder.body(Body::from(serial("SN-2", &json!({"owner": "ann"})).to_string()))?;
    request.extensions_mut().insert(ConnectInfo(crate::http::source()));
    assert_eq!(rig.fx.router.clone().oneshot(request).await?.status(), StatusCode::CREATED);
    assert_eq!(
        stored_attribute(&rig.store, TENANT, "serial_number:SN-2", "owner"),
        Some(("ann".to_owned(), API_SOURCE.to_owned()))
    );
    assert_eq!(asset_count(&rig.store, "virt-inventory:x"), 0);
    Ok(())
}


#[tokio::test]
async fn a_query_string_a_foreign_media_type_and_a_broken_body_are_refused() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    let body = serial("SN-3", &json!({})).to_string().into_bytes();
    for path in ["/assets/observations?tenant=globex", "/assets/observations?"] {
        let response = post_as(&rig.fx.router, path, Some(&token), "application/json", body.clone()).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    let text = post_as(&rig.fx.router, "/assets/observations", Some(&token), "text/plain", body.clone()).await?;
    assert_eq!(text.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    for broken in [
        b"{".to_vec(),
        b"[]".to_vec(),
        b"null".to_vec(),
        INVALID_UTF8.to_vec(),
        b"{\"kind\":\"server\",\"keys\":{}} x".to_vec(),
        Vec::new(),
    ] {
        let response = post_as(&rig.fx.router, "/assets/observations", Some(&token), "application/json", broken).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(code_of(&body_json(response).await?), Some("bad_request"));
    }
    let charset = post_as(
        &rig.fx.router,
        "/assets/observations",
        Some(&token),
        "Application/JSON; charset=utf-8",
        body,
    )
    .await?;
    assert_eq!(charset.status(), StatusCode::CREATED);
    assert_eq!(asset_count(&rig.store, TENANT), 1);
    Ok(())
}


#[tokio::test]
async fn cloud_id_mac_and_empty_keys_are_refused_with_their_own_codes() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    let cases = [
        (
            json!({"kind": "server", "keys": {"cloud_id": "proxmox:c/vm/100"}}),
            "cloud_id_not_accepted",
        ),
        (
            json!({"kind": "server", "keys": {"serial_number": "SN-1", "cloud_id": "k8s:c:pod:1"}}),
            "cloud_id_not_accepted",
        ),
        (json!({"kind": "server", "keys": {"mac": "aa:bb:cc:dd:ee"}}), "mac_invalid"),
        (
            json!({"kind": "server", "keys": {"name": "web", "mac": "01-00-5E-00-00-01"}}),
            "mac_invalid",
        ),
        (json!({"kind": "server", "keys": {}}), "invalid_observation"),
        (json!({"kind": "server", "keys": {"name": ""}}), "invalid_observation"),
        (serial("SN-1", &json!({"": "x"})), "invalid_observation"),
    ];
    for (body, code) in cases {
        let response = post(&rig.fx.router, &token, &body).await?;
        let status = response.status();
        let answer = body_json(response).await?;
        assert_eq!((status, code_of(&answer)), (StatusCode::BAD_REQUEST, Some(code)), "{body}");
    }
    assert_eq!(asset_count(&rig.store, TENANT), 0);
    Ok(())
}


#[tokio::test]
async fn reserved_attribute_names_and_hostile_text_are_refused_without_echo() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    let hostile = [
        json!({"kind": "server", "keys": {"serial_number": "SN-\u{1b}[31m"}}),
        json!({"kind": "server", "keys": {"serial_number": "SN-\u{202e}1"}}),
        json!({"kind": "server", "keys": {"name": "\u{3164}"}}),
        json!({"kind": "server", "keys": {"name": " lead"}}),
        json!({"kind": "server", "keys": {"name": "dou  ble"}}),
        json!({"kind": "server", "keys": {"name": "a\u{a0}b"}}),
        serial("SN-1", &json!({"key:serial_number": "x"})),
        serial("SN-1", &json!({" KEY:x": "x"})),
        serial("SN-1", &json!({"owner": "an\u{1b}[0m"})),
        serial("SN-1", &json!({"ow\u{202e}ner": "ann"})),
        serial("SN-1", &json!({"owner": "x".repeat(MAX_VALUE_BYTES + 1)})),
        serial("SN-1", &json!({"o".repeat(MAX_ATTRIBUTE_NAME_BYTES + 1): "x"})),
        json!({"kind": "server", "keys": {"serial_number": "k".repeat(MAX_VALUE_BYTES + 1)}}),
    ];
    for body in hostile {
        let response = post(&rig.fx.router, &token, &body).await?;
        let status = response.status();
        let text = serde_json::to_string(&body_json(response).await?)?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            text.contains("invalid_observation") && !text.contains('\u{1b}') && !text.contains('\u{202e}') && !text.contains('\u{3164}'),
            "{text}"
        );
        assert!(!text.contains("SN-") && !text.contains("lead") && !text.contains("ble"), "{text}");
    }
    assert_eq!(asset_count(&rig.store, TENANT), 0);
    Ok(())
}


#[tokio::test]
async fn attributes_are_counted_before_the_map_and_duplicates_never_win() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    let entry = |index: usize| format!("\"a{index}\":\"v\"");
    let many = |count: usize| (0..count).map(entry).collect::<Vec<String>>().join(",");
    let wrap = |inner: &str| format!("{{\"kind\":\"server\",\"keys\":{{\"serial_number\":\"SN-4\"}},\"attributes\":{{{inner}}}}}");
    let at_cap = post_text(&rig.fx.router, &token, &wrap(&many(SMALL_ATTRIBUTES))).await?;
    assert_eq!(at_cap.status(), StatusCode::CREATED);
    let over = post_text(&rig.fx.router, &token, &wrap(&many(SMALL_ATTRIBUTES + 1))).await?;
    assert_eq!(over.status(), StatusCode::BAD_REQUEST);
    assert_eq!(code_of(&body_json(over).await?), Some("invalid_observation"));
    let flood = "\"a\":\"b\",".repeat(FLOOD_ENTRIES);
    let flooded = post_text(&rig.fx.router, &token, &wrap(flood.trim_end_matches(','))).await?;
    assert_eq!(flooded.status(), StatusCode::BAD_REQUEST);
    for duplicate in [
        wrap("\"owner\":\"ann\",\"owner\":\"bob\""),
        wrap("\"owner\":\"ann\",\"\\u006fwner\":\"bob\""),
        "{\"kind\":\"server\",\"keys\":{\"serial_number\":\"SN-4\",\"serial_number\":\"SN-6\"}}".to_owned(),
    ] {
        let response = post_text(&rig.fx.router, &token, &duplicate).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{duplicate}");
        assert_eq!(code_of(&body_json(response).await?), Some("invalid_observation"));
    }
    assert_eq!(stored_attribute(&rig.store, TENANT, "serial_number:SN-4", "owner"), None);
    Ok(())
}


#[test]
fn the_parser_names_each_refusal_apart() -> TestResult {
    let flood = "\"a\":\"b\",".repeat(FLOOD_ENTRIES);
    let flood_body = format!(
        "{{\"kind\":\"server\",\"keys\":{{\"name\":\"n\"}},\"attributes\":{{{}}}}}",
        flood.trim_end_matches(',')
    );
    assert_eq!(parse_observation(flood_body.as_bytes()), Err(RequestError::TooManyAttributes));
    let dup = "{\"kind\":\"server\",\"keys\":{\"name\":\"n\"},\"attributes\":{\"a\":\"1\",\"a\":\"2\"}}";
    assert_eq!(parse_observation(dup.as_bytes()), Err(RequestError::DuplicateAttribute));
    let keys = "{\"kind\":\"server\",\"keys\":{\"name\":\"n\",\"name\":\"m\"}}";
    assert_eq!(parse_observation(keys.as_bytes()), Err(RequestError::DuplicateKey));
    let five = "{\"kind\":\"server\",\"keys\":{\"name\":\"n\",\"name\":\"m\",\"name\":\"o\",\"name\":\"p\",\"name\":\"q\"}}";
    assert_eq!(parse_observation(five.as_bytes()), Err(RequestError::TooManyKeys));
    assert_eq!(MAX_REQUEST_KEYS, FOUR_TIMES);
    let number = "{\"kind\":\"server\",\"keys\":{\"name\":\"n\"},\"attributes\":{\"a\":1}}";
    assert_eq!(parse_observation(number.as_bytes()), Err(RequestError::Malformed));
    let list = "{\"kind\":\"server\",\"keys\":[],\"attributes\":{}}";
    assert_eq!(parse_observation(list.as_bytes()), Err(RequestError::Malformed));
    let kind = "{\"kind\":\"toaster\",\"keys\":{\"name\":\"n\"}}";
    assert_eq!(parse_observation(kind.as_bytes()), Err(RequestError::Malformed));
    let escape = "{\"kind\":\"server\",\"keys\":{\"name\":\"n\\u001b\"}}";
    assert_eq!(
        parse_observation(escape.as_bytes()),
        Err(RequestError::Refused(CmdbError::ControlCharacter { field: "keys" }))
    );
    let empty_name = "{\"kind\":\"server\",\"keys\":{\"name\":\"n\"},\"attributes\":{\"\":\"x\"}}";
    assert_eq!(
        parse_observation(empty_name.as_bytes()),
        Err(RequestError::Refused(CmdbError::EmptyField { field: "attribute name" }))
    );
    let empty_key = "{\"kind\":\"server\",\"keys\":{\"name\":\"\"}}";
    assert_eq!(
        parse_observation(empty_key.as_bytes()),
        Err(RequestError::Refused(CmdbError::EmptyField { field: "keys" }))
    );
    let fine = parse_observation(b"{\"kind\":\"server\",\"keys\":{\"name\":\"n\"}}")?;
    assert_eq!((fine.source.as_str(), fine.attributes.len()), (API_SOURCE, 0));
    Ok(())
}


#[test]
fn every_refusal_text_is_fixed_and_the_response_codes_match() -> TestResult {
    let refusals = [
        (RequestError::Malformed, StatusCode::BAD_REQUEST),
        (RequestError::NoKey, StatusCode::BAD_REQUEST),
        (RequestError::TooManyKeys, StatusCode::BAD_REQUEST),
        (RequestError::DuplicateKey, StatusCode::BAD_REQUEST),
        (RequestError::DuplicateAttribute, StatusCode::BAD_REQUEST),
        (RequestError::TooManyAttributes, StatusCode::BAD_REQUEST),
        (RequestError::CloudId, StatusCode::BAD_REQUEST),
        (RequestError::Refused(CmdbError::EmptyField { field: "x" }), StatusCode::BAD_REQUEST),
        (RequestError::Refused(CmdbError::MacForm { field: "x" }), StatusCode::BAD_REQUEST),
    ];
    assert_eq!(refusals.len(), NINE_ENTRIES);
    refusals.iter().for_each(|(error, status)| {
        assert_eq!(request_refusal(error).status(), *status);
        assert!(!error.to_string().is_empty());
    });
    Ok(())
}


#[test]
fn the_body_limit_is_the_smaller_of_the_maximal_body_and_the_core_api_limit() -> TestResult {
    let entry = (MAX_ATTRIBUTE_NAME_BYTES + MAX_VALUE_BYTES) * SIX_BYTES + ENTRY_OVERHEAD;
    let keys = MAX_REQUEST_KEYS * (MAX_VALUE_BYTES * SIX_BYTES + ENTRY_OVERHEAD);
    let maximal = MAX_OBSERVATION_ATTRIBUTES * entry + keys + ENVELOPE;
    assert_eq!(MAXIMAL_OBSERVATION_BODY, maximal);
    assert_eq!(OBSERVATION_BODY_LIMIT, maximal.min(BODY_LIMIT_BYTES));
    assert_eq!(OBSERVATION_BODY_LIMIT, BODY_LIMIT_BYTES);
    Ok(())
}


#[tokio::test]
async fn a_body_at_the_limit_is_accepted_and_one_byte_over_is_a_413() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    let base = serial("SN-8", &json!({"owner": "ann"})).to_string();
    let padded = |total: usize| format!("{base}{}", " ".repeat(total - base.len()));
    let at = post_text(&rig.fx.router, &token, &padded(OBSERVATION_BODY_LIMIT)).await?;
    assert_eq!(at.status(), StatusCode::CREATED);
    let over = post_text(&rig.fx.router, &token, &padded(OBSERVATION_BODY_LIMIT + 1)).await?;
    assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}


#[tokio::test]
async fn the_tenant_is_the_identitys_and_one_write_never_shows_in_the_others_list() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    let analyst = login(&rig.fx.router, ANALYST).await?;
    let other = tenant_scope(OTHER_TENANT)?;
    let backend = write_backend(&rig.store);
    let made = (backend.observe)(other.clone(), observation_of("SN-1")).await?;
    assert!(made.created);
    assert_eq!(
        post(&rig.fx.router, &token, &serial("SN-1", &json!({}))).await?.status(),
        StatusCode::CREATED
    );
    assert_eq!((asset_count(&rig.store, TENANT), asset_count(&rig.store, OTHER_TENANT)), (1, 1));
    let listed = body_json(crate::http::get(&rig.fx.router, "/assets", Some(&analyst)).await?).await?;
    assert_eq!(listed.get("items").and_then(Value::as_array).map(Vec::len), Some(1));
    let theirs = (backend.list)(other, cmdb::stored::AssetPage { after: None, size: 1 }).await?;
    assert_eq!(theirs.summaries.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_tenant_at_its_asset_cap_is_a_409_cmdb_full_and_nothing_is_written() -> TestResult {
    let rig = written()?;
    {
        let mut tenants = lock(&rig.store.tenants);
        let tenant = tenants.entry(TENANT.to_owned()).or_default();
        (0..FULL_TENANT).for_each(|index| {
            tenant
                .assets
                .insert(format!("a{index}"), ("server".to_owned(), "in_service".to_owned(), 1));
        });
    }
    let token = admin_token(&rig.fx)?;
    let response = post(&rig.fx.router, &token, &serial("SN-1", &json!({}))).await?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let answer = serde_json::to_string(&body_json(response).await?)?;
    assert!(answer.contains("cmdb_full") && answer.contains("cmdb_assets"), "{answer}");
    assert_eq!(asset_count(&rig.store, TENANT), FULL_TENANT);
    Ok(())
}


#[tokio::test]
async fn a_derived_id_that_belongs_to_another_asset_is_a_409_id_collision() -> TestResult {
    let rig = written()?;
    lock(&rig.store.tenants)
        .entry(TENANT.to_owned())
        .or_default()
        .assets
        .insert("serial_number:SN-7".to_owned(), ("server".to_owned(), "in_service".to_owned(), 1));
    let token = admin_token(&rig.fx)?;
    let response = post(&rig.fx.router, &token, &serial("SN-7", &json!({}))).await?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(code_of(&body_json(response).await?), Some("id_collision"));
    Ok(())
}


#[tokio::test]
async fn a_stale_asset_after_every_attempt_is_a_409_conflict() -> TestResult {
    let rig = written()?;
    (0..RETRY_ATTEMPTS).for_each(|_| lock(&rig.store.forced).push_back(Forced::Stale));
    let token = admin_token(&rig.fx)?;
    let response = post(&rig.fx.router, &token, &serial("SN-1", &json!({}))).await?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(code_of(&body_json(response).await?), Some("conflict"));
    assert_eq!(asset_count(&rig.store, TENANT), 0);
    Ok(())
}


#[tokio::test]
async fn a_database_error_during_the_apply_is_the_generic_500_and_writes_nothing() -> TestResult {
    let rig = written()?;
    lock(&rig.store.forced).push_back(Forced::OtherError);
    let token = admin_token(&rig.fx)?;
    let response = post(&rig.fx.router, &token, &serial("SN-1", &json!({}))).await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(code_of(&body_json(response).await?), Some("internal_error"));
    assert_eq!(asset_count(&rig.store, TENANT), 0);
    Ok(())
}


#[tokio::test]
async fn a_busy_pool_a_database_error_and_a_missed_deadline_have_their_answers() -> TestResult {
    let cases: [(fn() -> StoreError, StatusCode); FOUR_TIMES] = [
        (|| StoreError::Lease(LeaseError::Busy), StatusCode::TOO_MANY_REQUESTS),
        (|| StoreError::Pg(other_error()), StatusCode::INTERNAL_SERVER_ERROR),
        (timed_out, StatusCode::SERVICE_UNAVAILABLE),
        (uncertain, StatusCode::SERVICE_UNAVAILABLE),
    ];
    for (error, status) in cases {
        let fx = fixture_with(|_db| backend_returning(error))?;
        let token = admin_token(&fx)?;
        let response = post(&fx.router, &token, &serial("SN-1", &json!({}))).await?;
        assert_eq!(response.status(), status);
    }
    Ok(())
}


pub fn status_of(error: &StoreError) -> Result<StatusCode, TestError> {
    observe_failure(error)
        .map(|response| response.status())
        .map_err(|refused| format!("{refused:?}").into())
}


#[test]
fn store_errors_map_to_fixed_answers() -> TestResult {
    let timeout = StoreError::Lease(LeaseError::Pg(PgError::ConnectTimeout { seconds: 1 }));
    assert_eq!(status_of(&timeout)?, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(status_of(&StoreError::VersionConflict)?, StatusCode::CONFLICT);
    assert_eq!(status_of(&StoreError::RetriesExhausted { attempts: 1 })?, StatusCode::CONFLICT);
    assert_eq!(status_of(&StoreError::CapReached { table: "cmdb_assets" })?, StatusCode::CONFLICT);
    assert_eq!(
        status_of(&StoreError::TooManyRows {
            table: "cmdb_assets",
            limit: FULL_TENANT
        })?,
        StatusCode::CONFLICT
    );
    assert_eq!(
        status_of(&StoreError::Cmdb(CmdbError::MacForm { field: "mac" }))?,
        StatusCode::BAD_REQUEST
    );
    let collision = StoreError::Cmdb(CmdbError::IdCollision { id: "x".to_owned() });
    assert_eq!(status_of(&collision)?, StatusCode::CONFLICT);
    let invalid = StoreError::Cmdb(CmdbError::NoIdentity {
        source_name: "api".to_owned(),
    });
    assert_eq!(status_of(&invalid)?, StatusCode::BAD_REQUEST);
    assert!(matches!(observe_failure(&StoreError::Pg(unique_violation())), Err(ApiError::Internal)));
    assert_eq!(coded(StatusCode::IM_A_TEAPOT, "c", "m").status(), StatusCode::IM_A_TEAPOT);
    Ok(())
}


#[tokio::test]
async fn the_flow_refuses_without_a_session_a_foreign_media_type_and_an_unusable_tenant() -> TestResult {
    let backend = write_backend(&Arc::new(Db::default()));
    let (_seen, audit) = recording();
    let anonymous = observe_flow(&identity(), &backend, input(None, true, valid_body()), &audit).await;
    assert!(matches!(anonymous, Err(ApiError::Internal)));
    let held = session();
    let text = observe_flow(&identity(), &backend, input(Some(&held), false, valid_body()), &audit).await;
    assert!(matches!(text, Err(ApiError::UnsupportedMediaType)));
    let bad_tenant = ApiIdentity {
        tenant: "bad tenant".to_owned(),
        ..identity()
    };
    let unusable = observe_flow(&bad_tenant, &backend, input(Some(&held), true, valid_body()), &audit).await;
    assert!(matches!(unusable, Err(ApiError::Internal)));
    Ok(())
}


#[tokio::test]
async fn a_failed_audit_append_after_the_commit_is_a_500() -> TestResult {
    let store = Arc::new(Db::default());
    let backend = write_backend(&store);
    let held = session();
    let answer = observe_flow(&identity(), &backend, input(Some(&held), true, valid_body()), &failing_audit).await;
    assert!(matches!(answer, Err(ApiError::Internal)));
    assert_eq!(asset_count(&store, TENANT), 1);
    Ok(())
}


#[tokio::test]
async fn an_unknown_apply_is_audited_as_unknown_and_answered_503() -> TestResult {
    let backend = backend_returning(uncertain);
    let held = session();
    let (seen, audit) = recording();
    let response = observe_flow(&identity(), &backend, input(Some(&held), true, valid_body()), &audit)
        .await
        .map_err(|refused| format!("{refused:?}"))?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    {
        let entries = seen.lock().map_err(|_poisoned| "poisoned")?;
        let entry = entries.first().ok_or("no record")?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entry.target, "serial_number:SN-1");
        assert_eq!(entry.outcome, AuditOutcome::Failure);
        assert_eq!(entry.parameters.get("result").map(String::as_str), Some("unknown"));
    }
    let failing = observe_flow(&identity(), &backend, input(Some(&held), true, valid_body()), &failing_audit).await;
    assert!(matches!(failing, Err(ApiError::Internal)));
    Ok(())
}


#[tokio::test]
async fn a_refused_write_writes_no_audit_record() -> TestResult {
    let backend = backend_returning(|| StoreError::VersionConflict);
    let held = session();
    let (seen, audit) = recording();
    let response = observe_flow(&identity(), &backend, input(Some(&held), true, valid_body()), &audit)
        .await
        .map_err(|refused| format!("{refused:?}"))?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(seen.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    let refused = observe_flow(&identity(), &backend, input(Some(&held), true, axum::body::Bytes::from("{}")), &audit)
        .await
        .map_err(|refused| format!("{refused:?}"))?;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert!(seen.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn the_audit_entry_names_the_actor_tenant_module_target_and_declared_keys() -> TestResult {
    let done = cmdb::stored::ObservedAsset {
        asset: "serial_number:SN-1".to_owned(),
        created: true,
        conflicts_written: 1,
        conflicts_refused: TWO,
        conflicts_duplicate: THREE,
    };
    let entry = observe_entry(
        &identity(),
        ADMINISTRATOR,
        &done.asset,
        stamp(),
        AuditOutcome::Success,
        written_parameters(&done),
    );
    assert_eq!(
        (entry.action.as_str(), entry.tenant.as_str(), entry.module.as_str()),
        (OBSERVE_ACTION, TENANT, "cmdb")
    );
    assert_eq!(
        (entry.actor.id.as_str(), entry.target.as_str(), entry.request_id.as_str()),
        (ADMINISTRATOR, "serial_number:SN-1", "req-1")
    );
    assert!(entry.parameters.keys().all(|key| OBSERVE_AUDIT_KEYS.contains(&key.as_str())));
    assert_eq!(entry.parameters.len(), FOUR_TIMES);
    assert_eq!(request_id_of(None), NO_REQUEST_ID);
    assert_eq!(derived_target(&observation_of("SN-1")), "serial_number:SN-1");
    let keyless = Observation {
        keys: Default::default(),
        ..observation_of("SN-1")
    };
    assert_eq!(derived_target(&keyless), "");
    let mut json_headers = axum::http::HeaderMap::new();
    assert!(!is_json(&json_headers));
    json_headers.insert("content-type", "application/json".parse()?);
    assert!(is_json(&json_headers));
    Ok(())
}


#[test]
fn the_time_bound_is_computed_from_the_consts_and_fits_the_detached_drain() -> TestResult {
    let drain = Duration::from_secs(DETACHED_DRAIN_SECONDS);
    assert_eq!(apply_cut(API_APPLY_DEADLINE), API_APPLY_DEADLINE * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN);
    assert_eq!(apply_cut(API_APPLY_DEADLINE), Duration::from_secs(APPLY_CUT_SECONDS));
    assert_eq!(attempt_bound(), API_READ_DEADLINE + apply_cut(API_APPLY_DEADLINE));
    assert_eq!(attempt_bound(), Duration::from_secs(ATTEMPT_SECONDS));
    assert!(API_CONNECT_DEADLINE + attempt_bound() <= drain, "one request must fit the drain");
    assert!(
        API_CONNECT_DEADLINE + attempt_bound() + attempt_bound() > drain,
        "a second attempt never fits from the start"
    );
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_retry_starts_only_while_a_whole_attempt_still_fits_the_drain() -> TestResult {
    let started = Instant::now();
    assert!(may_retry(started));
    advance(FAST_ENOUGH_APPLY).await;
    assert!(may_retry(started));
    advance(ONE_MILLI).await;
    assert!(!may_retry(started));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_read_that_never_ends_is_cut_at_the_read_deadline_and_writes_nothing() -> TestResult {
    let db = Db::default();
    let stuck = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'_> { Box::pin(pending()) };
    let writing = store_executor(&db);
    let scope = tenant_scope(TENANT)?;
    let started = Instant::now();
    let answer = timeout(HANG_GUARD, observe_stored(&stuck, &writing, &scope, &observation_of("SN-1"), started))
        .await
        .map_err(|_elapsed| "the read never ended and no deadline cut it")?;
    assert!(matches!(answer, Err(StoreError::Pg(PgError::StatementTimeout { .. }))), "{answer:?}");
    assert_eq!(started.elapsed(), API_READ_DEADLINE);
    assert_eq!(*lock(&db.apply_calls), 0);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_read_the_client_stopped_waiting_for_is_a_timeout_never_the_unknown_outcome() -> TestResult {
    let db = Db::default();
    let cut = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'_> {
        Box::pin(ready(Err(PgError::ClientDeadline { seconds: APPLY_SECONDS })))
    };
    let writing = store_executor(&db);
    let scope = tenant_scope(TENANT)?;
    let answer = observe_stored(&cut, &writing, &scope, &observation_of("SN-1"), Instant::now()).await;
    assert!(
        matches!(answer, Err(StoreError::Pg(PgError::StatementTimeout { seconds: APPLY_SECONDS }))),
        "{answer:?}"
    );
    assert!(matches!(read_failure(StoreError::BadId), StoreError::BadId));
    assert_eq!(*lock(&db.apply_calls), 0);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_apply_the_client_stopped_waiting_for_is_uncertain_and_uses_its_own_executor() -> TestResult {
    let db = Db::default();
    let reading = store_executor(&db);
    let deadline = |_scope: TenantScope, sql: &'static str, _params: Vec<String>| -> RowFuture<'_> {
        assert_eq!(sql, APPLY_SQL);
        Box::pin(ready(Err(PgError::ClientDeadline { seconds: APPLY_SECONDS })))
    };
    let scope = tenant_scope(TENANT)?;
    let answer = observe_stored(&reading, &deadline, &scope, &observation_of("SN-1"), Instant::now()).await;
    assert!(matches!(answer, Err(StoreError::Pg(PgError::ClientDeadline { .. }))), "{answer:?}");
    assert!(lock(&db.reads).iter().all(|(_tenant, sql)| sql != APPLY_SQL));
    Ok(())
}


pub fn sleepy<'a>(db: &'a Db, delay: Duration) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + Sync + 'a {
    move |scope, sql, params| -> RowFuture<'a> {
        Box::pin(async move {
            sleep(delay).await;
            handle(db, &scope, sql, &params)
        })
    }
}


#[tokio::test(start_paused = true)]
async fn fast_conflicts_retry_up_to_the_attempt_cap() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let db = Db::default();
    (0..RETRY_ATTEMPTS - 1).for_each(|_| lock(&db.forced).push_back(Forced::Stale));
    let exec = store_executor(&db);
    let done = observe_stored(&exec, &exec, &scope, &observation_of("SN-1"), Instant::now()).await?;
    assert!(done.created);
    assert_eq!(*lock(&db.apply_calls), RETRY_ATTEMPTS);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn conflicts_on_every_attempt_are_retries_exhausted() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let db = Db::default();
    (0..RETRY_ATTEMPTS).for_each(|_| lock(&db.forced).push_back(Forced::UniqueViolation));
    let exec = store_executor(&db);
    let lost = observe_stored(&exec, &exec, &scope, &observation_of("SN-1"), Instant::now()).await;
    assert!(matches!(lost, Err(StoreError::RetriesExhausted { attempts: RETRY_ATTEMPTS })), "{lost:?}");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_slow_first_attempt_leaves_no_time_for_another() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let db = Db::default();
    lock(&db.forced).push_back(Forced::Stale);
    let reading = store_executor(&db);
    let applying = sleepy(&db, SLOW_APPLY);
    let cut = observe_stored(&reading, &applying, &scope, &observation_of("SN-1"), Instant::now()).await;
    assert!(matches!(cut, Err(StoreError::RetriesExhausted { attempts: 1 })), "{cut:?}");
    assert_eq!(*lock(&db.apply_calls), 1);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_first_attempt_ending_exactly_at_the_edge_still_allows_the_second() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let db = Db::default();
    lock(&db.forced).push_back(Forced::Stale);
    let reading = store_executor(&db);
    let applying = sleepy(&db, FAST_ENOUGH_APPLY);
    let second = observe_stored(&reading, &applying, &scope, &observation_of("SN-1"), Instant::now()).await?;
    assert!(second.created);
    assert_eq!(*lock(&db.apply_calls), TWO);
    Ok(())
}


#[test]
fn the_answer_names_the_matched_asset_and_counts_every_conflict_list() -> TestResult {
    let observation = observation_of("SN-1");
    let stored = Stored {
        outcome: StoredOutcome {
            inventory: vec![the_asset()],
            conflicts: Vec::new(),
            events: vec![Event::Created {
                asset: "serial_number:SN-1".to_owned(),
            }],
        },
        refused_conflicts: vec![RefusedConflict {
            asset: "a".to_owned(),
            attribute: "b".to_owned(),
            observed_source: "api".to_owned(),
        }],
        duplicate_conflicts: Vec::new(),
    };
    let done = observed_of(&stored, &observation)?;
    assert_eq!(
        (done.asset.as_str(), done.created, done.conflicts_refused),
        ("serial_number:SN-1", true, 1)
    );
    let empty = Stored {
        outcome: StoredOutcome {
            inventory: Vec::new(),
            conflicts: Vec::new(),
            events: Vec::new(),
        },
        refused_conflicts: Vec::new(),
        duplicate_conflicts: Vec::new(),
    };
    assert!(matches!(observed_of(&empty, &observation), Err(StoreError::BadRow { .. })));
    Ok(())
}


#[tokio::test]
async fn a_tenant_above_its_asset_cap_is_a_409_cmdb_full_not_a_500() -> TestResult {
    let rig = written()?;
    {
        let mut tenants = lock(&rig.store.tenants);
        let tenant = tenants.entry(TENANT.to_owned()).or_default();
        (0..=FULL_TENANT).for_each(|index| {
            tenant
                .assets
                .insert(format!("a{index}"), ("server".to_owned(), "in_service".to_owned(), 1));
        });
    }
    let token = admin_token(&rig.fx)?;
    let response = post(&rig.fx.router, &token, &serial("SN-1", &json!({}))).await?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let answer = serde_json::to_string(&body_json(response).await?)?;
    assert!(answer.contains("cmdb_full") && answer.contains("cmdb_assets"), "{answer}");
    assert_eq!(asset_count(&rig.store, TENANT), FULL_TENANT + 1);
    Ok(())
}


#[tokio::test]
async fn every_mac_form_through_the_route_is_one_asset_and_a_bad_one_is_refused_alone() -> TestResult {
    let rig = written()?;
    let token = admin_token(&rig.fx)?;
    let mut statuses = Vec::new();
    for form in ["02:1a:2b:3c:4d:5e", "02-1A-2B-3C-4D-5E", "02-1A:2B-3C:4D-5E"] {
        let response = post(&rig.fx.router, &token, &json!({"kind": "server", "keys": {"mac": form}})).await?;
        statuses.push(response.status());
        let answer = body_json(response).await?;
        assert_eq!(answer.get("asset").and_then(Value::as_str), Some("mac:02-1A-2B-3C-4D-5E"));
    }
    assert_eq!(statuses, vec![StatusCode::CREATED, StatusCode::OK, StatusCode::OK]);
    assert_eq!(asset_count(&rig.store, TENANT), 1);
    let stored_keys: Vec<(String, String)> = lock(&rig.store.tenants).get(TENANT).ok_or("no tenant")?.keys.keys().cloned().collect();
    assert_eq!(stored_keys, vec![("mac".to_owned(), "02-1A-2B-3C-4D-5E".to_owned())]);
    let long = "A".repeat(MAX_VALUE_BYTES + 1);
    for bad in [
        "00-00-00-00-00-00",
        "FF-FF-FF-FF-FF-FF",
        "01-00-5E-00-00-01",
        "aabb.ccdd.eeff",
        "02-1A-2B-3C-4D",
        "02-1A-2B-3C-4D-5E-6F",
        long.as_str(),
    ] {
        let response = post(&rig.fx.router, &token, &json!({"kind": "server", "keys": {"mac": bad}})).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
        let text = serde_json::to_string(&body_json(response).await?)?;
        assert!(text.contains("mac_invalid") && !text.contains(bad), "{text}");
    }
    assert_eq!(asset_count(&rig.store, TENANT), 1);
    Ok(())
}
