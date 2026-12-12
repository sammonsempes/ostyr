#[path = "common/fake_store.rs"]
mod fake_store;
#[path = "common/types.rs"]
mod types;


use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Extension;
use core_api::model::{ApiIdentity, Requirement};
use core_api::routes::route_key;
use core_pg::scope::{tenant_of, TenantScope};
use data_encoding::HEXLOWER;
use fake_store::{answering, failing, fixture, scope, signed, store_with, trusted, Fixture, FIRST, NOW, SECOND, SECRET_KEY, STATUS_OK};
use sbom::api::{
    claim_tenant, clean_text, failure_parts, failure_response, parse_query, parse_version, refusal_of, sbom_access, sbom_backend, sbom_document,
    sbom_flow, sbom_router, signing_refusal, CUT_MARKER, MAX_DIFF_ITEMS, MAX_ITEM_VERSIONS, MAX_REPLY_BYTES, MAX_REPLY_TEXT_BYTES, MAX_SBOM_READS,
    SBOM_PATH,
};
use sbom::api_model::{Refusal, SbomBackend, SbomFailure, SbomQueryError};
use sbom::error::{DiffError, SbomError, SigningError, StoreError};
use sbom::model::{DiffReport, DocumentMeta, HttpResponse, Limits, SbomDiff, SideCounts, Store, StoreMethod, VersionChange, VersionSet};
use sbom::store::{diff_report, exchange, put_version};
use sbom::types::{BoxError, HttpFn, TrustedKeys};
use serde_json::Value;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::time::sleep;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;
use types::TestResult;
use url::Url;


const ACME: &str = "acme";


const GLOBEX: &str = "globex";


const INITECH: &str = "initech";


const GOOD: &str = "artefact=image-x&old=1&new=2";


const MARKER: &str = "SECRET-MARKER-5e1d";


const HANG_GUARD: Duration = Duration::from_secs(30);


const POLL_PAUSE: Duration = Duration::from_millis(10);


const POLL_CAP: usize = 3_000;


const BODY_LIMIT: usize = 8_388_608;


const MANY: usize = 100_000;


const CAP_ITEMS: usize = 600;


const ALL_ITEMS: usize = 1_800;


const LIST_COUNT: usize = 3;


const MANY_VERSIONS: usize = 20;


const MEBIBYTE: usize = 1_048_576;


const OVER_QUERY: usize = 248;


const ARTEFACT_OVER: usize = 65;


const ARTEFACT_MAX: usize = 64;


const ELEVEN_DIGITS: &str = "12345678901";


const TWO: usize = 2;


const FORTY_TWO: u64 = 42;


const VERSION_TWO: u64 = 2;


const TEN_DIGITS_MAX: u64 = 9_999_999_999;


const SMALL_LIMIT: usize = 8;


const SKIPPED_ONE: usize = 1;


const NOT_FOUND_STATUS: u16 = 404;


const SERVER_ERROR_STATUS: u16 = 500;


const TOO_LARGE_MAX: usize = 1;


const SEED_BYTES: usize = 32;


struct Reply {
    status: StatusCode,
    json: Value,
    text: String,
    retry: Option<String>,
}


fn counts() -> SideCounts {
    SideCounts {
        components: 1,
        skipped: 0,
        bad_purls: 0,
        unmapped: 0,
        extra_purls: 0,
    }
}


fn report_of(diff: SbomDiff) -> DiffReport {
    DiffReport {
        diff,
        old: counts(),
        new: counts(),
    }
}


fn probe_diff(
    store: &Store,
    scope: &TenantScope,
    old: &DocumentMeta,
    new: &DocumentMeta,
    _keys: &TrustedKeys,
    _now: u64,
    _limits: &Limits,
) -> Result<DiffReport, StoreError> {
    let key = format!("{}/{}/{}-{}", tenant_of(scope), old.artefact, old.version, new.version);
    exchange(store, StoreMethod::Get, &key, Vec::new(), 0)?;
    Ok(report_of(SbomDiff::default()))
}


fn many_added(
    _store: &Store,
    _scope: &TenantScope,
    _old: &DocumentMeta,
    _new: &DocumentMeta,
    _keys: &TrustedKeys,
    _now: u64,
    _limits: &Limits,
) -> Result<DiffReport, StoreError> {
    Ok(report_of(SbomDiff {
        added: (0..MANY)
            .map(|index| VersionSet {
                key: format!("cargo//k{index}"),
                versions: vec!["1".to_owned()],
            })
            .collect(),
        ..SbomDiff::default()
    }))
}


fn huge_version(
    _store: &Store,
    _scope: &TenantScope,
    _old: &DocumentMeta,
    _new: &DocumentMeta,
    _keys: &TrustedKeys,
    _now: u64,
    _limits: &Limits,
) -> Result<DiffReport, StoreError> {
    Ok(report_of(SbomDiff {
        added: vec![VersionSet {
            key: "cargo//big".to_owned(),
            versions: vec!["v".repeat(MEBIBYTE)],
        }],
        ..SbomDiff::default()
    }))
}


fn hostile_text(
    _store: &Store,
    _scope: &TenantScope,
    _old: &DocumentMeta,
    _new: &DocumentMeta,
    _keys: &TrustedKeys,
    _now: u64,
    _limits: &Limits,
) -> Result<DiffReport, StoreError> {
    Ok(report_of(SbomDiff {
        added: vec![VersionSet {
            key: "a\u{202e}b\u{1b}".to_owned(),
            versions: vec!["1\u{2028}".to_owned()],
        }],
        ..SbomDiff::default()
    }))
}


fn quotes(
    _store: &Store,
    _scope: &TenantScope,
    _old: &DocumentMeta,
    _new: &DocumentMeta,
    _keys: &TrustedKeys,
    _now: u64,
    _limits: &Limits,
) -> Result<DiffReport, StoreError> {
    let quote = "\"".repeat(MAX_REPLY_TEXT_BYTES);
    let set = VersionSet {
        key: quote.clone(),
        versions: vec![quote.clone(); MANY_VERSIONS],
    };
    let change = VersionChange {
        key: quote.clone(),
        old_versions: vec![quote.clone(); MANY_VERSIONS],
        new_versions: vec![quote; MANY_VERSIONS],
    };
    Ok(report_of(SbomDiff {
        added: vec![set.clone(); CAP_ITEMS],
        removed: vec![set; CAP_ITEMS],
        changed: vec![change; CAP_ITEMS],
    }))
}


fn panicking(
    _store: &Store,
    _scope: &TenantScope,
    _old: &DocumentMeta,
    _new: &DocumentMeta,
    _keys: &TrustedKeys,
    _now: u64,
    _limits: &Limits,
) -> Result<DiffReport, StoreError> {
    std::panic::resume_unwind(Box::new(MARKER))
}


fn now() -> u64 {
    NOW
}


fn backend_with(http: Box<HttpFn>, diff: sbom::types::DiffFn) -> Result<SbomBackend, Box<dyn std::error::Error>> {
    Ok(sbom_backend(
        Arc::new(store_with(http)?),
        Arc::new(trusted()),
        Limits::default(),
        now,
        diff,
    ))
}


fn recording(paths: Arc<Mutex<Vec<String>>>) -> Box<HttpFn> {
    Box::new(move |request| -> Result<HttpResponse, BoxError> {
        let path = Url::parse(&request.url)?.path().to_owned();
        paths.lock().map_err(|_| "poisoned")?.push(path);
        Ok(HttpResponse {
            status: STATUS_OK,
            body: Vec::new(),
        })
    })
}


struct Held {
    entered: Receiver<()>,
    release: Sender<()>,
}


fn held_http(paths: Arc<Mutex<Vec<String>>>) -> (Box<HttpFn>, Held) {
    let (entered_sender, entered) = channel::<()>();
    let (release, release_receiver) = channel::<()>();
    let gate = Mutex::new(release_receiver);
    let http: Box<HttpFn> = Box::new(move |request| -> Result<HttpResponse, BoxError> {
        let path = Url::parse(&request.url)?.path().to_owned();
        paths.lock().map_err(|_| "poisoned")?.push(path);
        entered_sender.send(())?;
        gate.lock().map_err(|_| "poisoned")?.recv_timeout(HANG_GUARD)?;
        Ok(HttpResponse {
            status: STATUS_OK,
            body: Vec::new(),
        })
    });
    (http, Held { entered, release })
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| {
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish());
    if let Err(error) = tracing::dispatcher::set_global_default(dispatch.clone()) {
        tracing::debug!(%error, "the anchor dispatcher was already set");
    }
    dispatch
});


struct Sink(Arc<Mutex<Vec<u8>>>);


impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn identity(tenant: &str) -> ApiIdentity {
    let _anchor = &*ANCHOR;
    ApiIdentity {
        module: "sbom".to_owned(),
        tenant: tenant.to_owned(),
        generation: 1,
    }
}


async fn reply_of(response: Response) -> Result<Reply, String> {
    let status = response.status();
    let retry = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), BODY_LIMIT).await.map_err(|error| error.to_string())?;
    Ok(Reply {
        status,
        json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        text: String::from_utf8_lossy(&bytes).into_owned(),
        retry,
    })
}


async fn call(backend: &SbomBackend, tenant: &str, raw: &str) -> Result<Reply, String> {
    let response = match sbom_flow(&identity(tenant), backend, Some(raw)).await {
        Ok(found) => found,
        Err(failure) => failure_response(&failure),
    };
    reply_of(response).await
}


fn code_of(reply: &Reply) -> Option<&str> {
    reply.json.pointer("/error/code").and_then(Value::as_str)
}


fn count_at(value: &Value, pointer: &str) -> usize {
    value.pointer(pointer).and_then(Value::as_array).map_or(0, Vec::len)
}


fn number_at(value: &Value, pointer: &str) -> u64 {
    value.pointer(pointer).and_then(Value::as_u64).unwrap_or(u64::MAX)
}


async fn settled(backend: &SbomBackend) -> Result<(), Box<dyn std::error::Error>> {
    let mut attempts = 0;
    let mut done = false;
    while !done && attempts < POLL_CAP {
        done = backend.permits.available_permits() == MAX_SBOM_READS && backend.tenants.lock().map_err(|_| "poisoned")?.is_empty();
        attempts += 1;
        if !done {
            sleep(POLL_PAUSE).await;
        }
    }
    assert!(done, "the permits and tenant slots were never released");
    Ok(())
}


fn paths_of(paths: &Arc<Mutex<Vec<String>>>) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(paths.lock().map_err(|_| "poisoned")?.clone())
}


#[tokio::test]
async fn every_refused_query_is_a_400_before_any_permit_or_io() -> TestResult {
    let paths = Arc::new(Mutex::new(Vec::new()));
    let backend = backend_with(recording(paths.clone()), probe_diff)?;
    let long_name = format!("artefact={}&old=1&new=2", "a".repeat(ARTEFACT_OVER));
    let over_query = format!("artefact={}&old=1&new=2", "a".repeat(OVER_QUERY));
    let eleven = format!("artefact=a&old={ELEVEN_DIGITS}&new=2");
    let refused = [
        "artefact=..&old=1&new=2",
        "artefact=a..b&old=1&new=2",
        "artefact=a/b&old=1&new=2",
        "artefact=a=b&old=1&new=2",
        "artefact=a b&old=1&new=2",
        "artefact=&old=1&new=2",
        long_name.as_str(),
        "artefact=-x&old=1&new=2",
        "artefact=.x&old=1&new=2",
        "artefact=a\u{3164}&old=1&new=2",
        "artefact=a\0b&old=1&new=2",
        "artefact=a%2Fb&old=1&new=2",
        "artefact=a+b&old=1&new=2",
        "artefact=a;b&old=1&new=2",
        "artefact=a&old=01&new=2",
        "artefact=a&old=0&new=2",
        "artefact=a&old=-1&new=2",
        "artefact=a&old=1e3&new=2",
        "artefact=a&old=1&new=0x2",
        eleven.as_str(),
        "artefact=a&old=2&new=2",
        "artefact=a&old=3&new=2",
        "artefact=a&artefact=b&old=1&new=2",
        "artefact=a&old=1&old=3&new=4",
        "artefact=a&old=1&new=2&new=3",
        over_query.as_str(),
        "artefact=a&old=1&new=2&tenant=b",
        "tenant=b&artefact=a&old=1&new=2",
        "artefact=a&old=1&&new=2",
        "artefact=a&old=1&new=2&",
        "artefact=a&old=1",
        "artefact=a&new=2",
        "old=1&new=2",
        "artefact&old=1&new=2",
        "",
    ];
    for raw in refused {
        let reply = call(&backend, ACME, raw).await?;
        assert_eq!((reply.status, code_of(&reply)), (StatusCode::BAD_REQUEST, Some("bad_request")), "{raw:?}");
    }
    assert!(paths_of(&paths)?.is_empty());
    assert_eq!(backend.permits.available_permits(), MAX_SBOM_READS);
    let none = sbom_flow(&identity(ACME), &backend, None).await;
    assert!(matches!(none, Err(SbomFailure::Query(_))));
    Ok(())
}


#[test]
fn the_query_errors_name_the_key_and_the_boundaries_are_exact() -> TestResult {
    assert_eq!(parse_query(Some("artefact=a&old=1&new=2"))?.old, 1);
    assert_eq!(parse_query(Some("new=4294967295&old=1&artefact=a"))?.new, u64::from(u32::MAX));
    assert_eq!(
        parse_query(Some(&format!("artefact={}&old=1&new=2", "a".repeat(ARTEFACT_MAX))))?
            .artefact
            .len(),
        ARTEFACT_MAX
    );
    assert_eq!(parse_query(Some("artefact=a.b_c-d&old=1&new=9999999999"))?.new, TEN_DIGITS_MAX);
    assert_eq!(parse_query(Some("artefact=a&old=1&new=2&new=3")), Err(SbomQueryError::Repeated("new")));
    assert_eq!(parse_version("", "old"), Err(SbomQueryError::Invalid("old")));
    assert_eq!(parse_version("42", "old"), Ok(FORTY_TWO));
    assert_eq!(parse_query(Some("artefact=a&old=1")), Err(SbomQueryError::Missing("new")));
    assert_eq!(parse_query(Some("artefact=a&new=2")), Err(SbomQueryError::Missing("old")));
    assert_eq!(parse_query(Some("old=1&new=2")), Err(SbomQueryError::Missing("artefact")));
    assert_eq!(parse_query(Some("artefact=a&old=2&new=1")), Err(SbomQueryError::Order));
    assert_eq!(parse_query(Some("artefact=a&old=1&new=2&x=1")), Err(SbomQueryError::UnknownKey));
    assert_eq!(parse_query(Some("artefact=a%2F&old=1&new=2")), Err(SbomQueryError::Shape));
    assert_eq!(parse_query(Some("artefact=&old=1&new=2")), Err(SbomQueryError::Pair));
    assert_eq!(parse_query(Some("artefact=..&old=1&new=2")), Err(SbomQueryError::Invalid("artefact")));
    assert_eq!(parse_query(Some("artefact=a&old=01&new=2")), Err(SbomQueryError::Invalid("old")));
    Ok(())
}


#[tokio::test]
async fn the_tenant_is_the_identitys_and_never_the_querys() -> TestResult {
    let paths = Arc::new(Mutex::new(Vec::new()));
    let backend = backend_with(recording(paths.clone()), probe_diff)?;
    assert_eq!(call(&backend, ACME, GOOD).await?.status, StatusCode::OK);
    assert_eq!(call(&backend, GLOBEX, GOOD).await?.status, StatusCode::OK);
    let refused = call(&backend, GLOBEX, "artefact=image-x&old=1&new=2&tenant=acme").await?;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let found = paths_of(&paths)?;
    assert_eq!(found.len(), TWO);
    assert!(found.first().is_some_and(|path| path.ends_with("/acme/image-x/1-2")), "{found:?}");
    assert!(found.get(1).is_some_and(|path| path.ends_with("/globex/image-x/1-2")), "{found:?}");
    let bad_tenant = call(&backend, "-x", GOOD).await?;
    assert_eq!(
        (bad_tenant.status, code_of(&bad_tenant)),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("internal_error"))
    );
    assert_eq!(paths_of(&paths)?.len(), TWO);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_pool_and_the_tenant_slot_are_held_for_the_whole_read() -> TestResult {
    let paths = Arc::new(Mutex::new(Vec::new()));
    let (http, held) = held_http(paths.clone());
    let backend = Arc::new(backend_with(http, probe_diff)?);
    let first_backend = backend.clone();
    let first = tokio::spawn(async move { call(&first_backend, ACME, GOOD).await });
    held.entered.recv_timeout(HANG_GUARD)?;
    let same_tenant = call(&backend, ACME, GOOD).await?;
    assert_eq!((same_tenant.status, code_of(&same_tenant)), (StatusCode::TOO_MANY_REQUESTS, Some("busy")));
    assert_eq!(same_tenant.retry.as_deref(), Some("1"));
    assert_eq!(backend.busy.load(Ordering::Relaxed), 1);
    let second_backend = backend.clone();
    let second = tokio::spawn(async move { call(&second_backend, GLOBEX, GOOD).await });
    held.entered.recv_timeout(HANG_GUARD)?;
    let third = call(&backend, INITECH, GOOD).await?;
    assert_eq!((third.status, code_of(&third)), (StatusCode::TOO_MANY_REQUESTS, Some("busy")));
    assert_eq!(backend.busy.load(Ordering::Relaxed), TWO as u64);
    assert_eq!(paths_of(&paths)?.len(), TWO);
    held.release.send(())?;
    held.release.send(())?;
    assert_eq!(first.await??.status, StatusCode::OK);
    assert_eq!(second.await??.status, StatusCode::OK);
    held.release.send(())?;
    assert_eq!(call(&backend, INITECH, GOOD).await?.status, StatusCode::OK);
    settled(&backend).await?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_request_dropped_mid_read_keeps_its_slots_until_the_read_ends() -> TestResult {
    let paths = Arc::new(Mutex::new(Vec::new()));
    let (http, held) = held_http(paths);
    let backend = Arc::new(backend_with(http, probe_diff)?);
    let running = backend.clone();
    let task = tokio::spawn(async move { call(&running, ACME, GOOD).await });
    held.entered.recv_timeout(HANG_GUARD)?;
    task.abort();
    assert!(task.await.is_err());
    assert_eq!(backend.permits.available_permits(), MAX_SBOM_READS - 1);
    assert_eq!(call(&backend, ACME, GOOD).await?.status, StatusCode::TOO_MANY_REQUESTS);
    held.release.send(())?;
    settled(&backend).await?;
    held.release.send(())?;
    assert_eq!(call(&backend, ACME, GOOD).await?.status, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_panicking_read_is_a_500_and_frees_its_slots() -> TestResult {
    let backend = backend_with(answering(STATUS_OK, Vec::new()), panicking)?;
    let reply = call(&backend, ACME, GOOD).await?;
    assert_eq!(
        (reply.status, code_of(&reply)),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("internal_error"))
    );
    assert!(!reply.text.contains(MARKER));
    settled(&backend).await?;
    Ok(())
}


#[test]
fn a_tenant_slot_is_claimed_once_and_released_on_drop() -> TestResult {
    let backend = backend_with(answering(STATUS_OK, Vec::new()), probe_diff)?;
    let guard = claim_tenant(&backend.tenants, ACME).ok_or("first claim")?;
    assert!(claim_tenant(&backend.tenants, ACME).is_none());
    assert!(claim_tenant(&backend.tenants, GLOBEX).is_some());
    drop(guard);
    assert!(claim_tenant(&backend.tenants, ACME).is_some());
    Ok(())
}


#[tokio::test]
async fn a_long_list_is_cut_at_the_item_cap_with_the_omitted_count() -> TestResult {
    let backend = backend_with(answering(STATUS_OK, Vec::new()), many_added)?;
    let reply = call(&backend, ACME, GOOD).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(count_at(&reply.json, "/added"), MAX_DIFF_ITEMS);
    assert_eq!(number_at(&reply.json, "/truncated/added"), (MANY - MAX_DIFF_ITEMS) as u64);
    assert_eq!(number_at(&reply.json, "/truncated/removed"), 0);
    assert_eq!(number_at(&reply.json, "/gaps/old/components"), 1);
    Ok(())
}


#[tokio::test]
async fn a_huge_version_is_cut_with_the_marker_and_hostile_text_is_replaced() -> TestResult {
    let backend = backend_with(answering(STATUS_OK, Vec::new()), huge_version)?;
    let reply = call(&backend, ACME, GOOD).await?;
    let version = reply.json.pointer("/added/0/versions/0").and_then(Value::as_str).ok_or("no version")?;
    assert_eq!(version.len(), MAX_REPLY_TEXT_BYTES + CUT_MARKER.len());
    assert!(version.starts_with(&"v".repeat(MAX_REPLY_TEXT_BYTES)) && version.ends_with(CUT_MARKER));
    assert_eq!(number_at(&reply.json, "/added/0/cut"), 1);
    let hostile = backend_with(answering(STATUS_OK, Vec::new()), hostile_text)?;
    let found = call(&hostile, ACME, GOOD).await?;
    assert_eq!(found.json.pointer("/added/0/key").and_then(Value::as_str), Some("a\u{fffd}b\u{fffd}"));
    assert_eq!(found.json.pointer("/added/0/versions/0").and_then(Value::as_str), Some("1\u{fffd}"));
    assert_eq!(number_at(&found.json, "/added/0/replaced"), TWO as u64 + 1);
    Ok(())
}


#[test]
fn the_text_cut_lands_on_a_character_boundary() -> TestResult {
    let wide = "\u{e9}".repeat(MAX_REPLY_TEXT_BYTES);
    let cut = clean_text(&wide);
    assert!(cut.cut && cut.text.ends_with(CUT_MARKER));
    assert_eq!(cut.text.len(), MAX_REPLY_TEXT_BYTES + CUT_MARKER.len());
    let exact = clean_text(&"x".repeat(MAX_REPLY_TEXT_BYTES));
    assert!(!exact.cut);
    assert_eq!(exact.text.len(), MAX_REPLY_TEXT_BYTES);
    assert_eq!(clean_text("").text, "");
    Ok(())
}


#[tokio::test]
async fn the_reply_never_passes_its_byte_cap_and_every_omitted_item_is_counted() -> TestResult {
    let backend = backend_with(answering(STATUS_OK, Vec::new()), quotes)?;
    let reply = call(&backend, ACME, GOOD).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.text.len() <= MAX_REPLY_BYTES, "{}", reply.text.len());
    let kept = count_at(&reply.json, "/added") + count_at(&reply.json, "/removed") + count_at(&reply.json, "/changed");
    let omitted = ["added", "removed", "changed"]
        .iter()
        .map(|list| number_at(&reply.json, &format!("/truncated/{list}")))
        .sum::<u64>();
    assert_eq!(kept as u64 + omitted, ALL_ITEMS as u64);
    assert!(kept < MAX_DIFF_ITEMS * LIST_COUNT);
    assert_eq!(
        number_at(&reply.json, "/added/0/omitted_versions"),
        (MANY_VERSIONS - MAX_ITEM_VERSIONS) as u64
    );
    assert_eq!(number_at(&reply.json, "/truncated/changed"), CAP_ITEMS as u64);
    Ok(())
}


fn put_documents(fix: &Fixture, tenant: &str, documents: &[(u64, &str)]) -> TestResult {
    let tenant_scope = scope(tenant)?;
    documents.iter().try_for_each(|(version, text)| -> TestResult {
        put_version(&fix.store, &tenant_scope, &signed(tenant, *version, text)?, &Limits::default())?;
        Ok(())
    })
}


fn store_backend(fix: Fixture) -> SbomBackend {
    sbom_backend(Arc::new(fix.store), Arc::new(trusted()), Limits::default(), now, diff_report)
}


const V2: &str = "{\"bomFormat\":\"CycloneDX\",\"components\":[{\"type\":\"library\",\"name\":\"a\",\"version\":\"2\",\"purl\":\"pkg:cargo/a@2\"},\
{\"type\":\"library\",\"name\":\"b\u{202e}\",\"version\":\"1\"},{\"type\":\"library\",\"name\":\"c\",\"version\":\"1\",\"purl\":\"pkg:cargo/c@1\"}]}";


#[tokio::test]
async fn a_real_store_gives_the_diff_and_the_gaps_of_both_documents() -> TestResult {
    let fix = fixture()?;
    put_documents(&fix, ACME, &[(1, FIRST), (VERSION_TWO, V2)])?;
    let reply = call(&store_backend(fix), ACME, GOOD).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(count_at(&reply.json, "/changed"), 1);
    assert_eq!(count_at(&reply.json, "/added"), 1);
    assert_eq!(number_at(&reply.json, "/gaps/new/skipped"), SKIPPED_ONE as u64);
    assert_eq!(number_at(&reply.json, "/gaps/old/skipped"), 0);
    assert_eq!(number_at(&reply.json, "/gaps/new/components"), TWO as u64);
    assert!(!reply.text.contains('\u{202e}'));
    assert_eq!(reply.json.pointer("/added/0/key").and_then(Value::as_str), Some("cargo/c"));
    Ok(())
}


#[tokio::test]
async fn a_missing_object_and_another_tenants_artefact_give_the_same_404() -> TestResult {
    let fix = fixture()?;
    put_documents(&fix, ACME, &[(1, FIRST), (VERSION_TWO, V2)])?;
    put_documents(&fix, GLOBEX, &[(1, FIRST), (VERSION_TWO, SECOND)])?;
    let calls = fix.calls.clone();
    let backend = store_backend(fix);
    let missing = call(&backend, ACME, "artefact=image-x&old=1&new=3").await?;
    let other_artefact = call(&backend, ACME, "artefact=nothing&old=1&new=2").await?;
    let other_tenant = call(&backend, GLOBEX, GOOD).await?;
    assert_eq!((missing.status, code_of(&missing)), (StatusCode::NOT_FOUND, Some("version_not_found")));
    assert_eq!(missing.text, other_artefact.text);
    let foreign = call(&backend, GLOBEX, "artefact=image-x&old=1&new=3").await?;
    assert_eq!(missing.text, foreign.text);
    assert_eq!(other_tenant.status, StatusCode::OK);
    assert_eq!(other_tenant.json.pointer("/changed/0/key").and_then(Value::as_str), Some("cargo/a"));
    assert!(calls.load(Ordering::SeqCst) > 0);
    Ok(())
}


fn object_path(fix: &Fixture, suffix: &str) -> Result<String, Box<dyn std::error::Error>> {
    let map = fix.objects.lock().map_err(|_| "poisoned")?;
    Ok(map.keys().find(|key| key.ends_with(suffix)).cloned().ok_or("no object")?)
}


#[tokio::test]
async fn a_tampered_replayed_or_unsigned_version_is_refused_without_a_diff() -> TestResult {
    let fix = fixture()?;
    put_documents(&fix, ACME, &[(1, FIRST), (VERSION_TWO, V2)])?;
    let document = object_path(&fix, "/2.cdx.json")?;
    let signature = object_path(&fix, "/2.cdx.json.sig")?;
    let first_signature = object_path(&fix, "/1.cdx.json.sig")?;
    let original = fix.objects.lock().map_err(|_| "poisoned")?.get(&document).cloned().ok_or("no document")?;
    let objects = fix.objects.clone();
    let backend = store_backend(fix);
    let untouched = call(&backend, ACME, GOOD).await?;
    assert_eq!(untouched.status, StatusCode::OK);
    let tamper = |bytes: Vec<u8>| -> TestResult {
        objects.lock().map_err(|_| "poisoned")?.insert(document.clone(), bytes);
        Ok(())
    };
    tamper(format!("{MARKER}{}", String::from_utf8_lossy(&original)).into_bytes())?;
    let tampered = call(&backend, ACME, GOOD).await?;
    assert_eq!(
        (tampered.status, code_of(&tampered)),
        (StatusCode::BAD_GATEWAY, Some("signature_refused"))
    );
    assert!(!tampered.text.contains(MARKER));
    tamper(original)?;
    let replay = objects
        .lock()
        .map_err(|_| "poisoned")?
        .get(&first_signature)
        .cloned()
        .ok_or("no signature")?;
    let kept = objects.lock().map_err(|_| "poisoned")?.insert(signature.clone(), replay);
    let replayed = call(&backend, ACME, GOOD).await?;
    assert_eq!(
        (replayed.status, code_of(&replayed)),
        (StatusCode::BAD_GATEWAY, Some("signature_refused"))
    );
    objects.lock().map_err(|_| "poisoned")?.remove(&signature);
    let unsigned = call(&backend, ACME, GOOD).await?;
    assert_eq!((unsigned.status, code_of(&unsigned)), (StatusCode::NOT_FOUND, Some("version_not_found")));
    assert!(kept.is_some());
    Ok(())
}


#[tokio::test]
async fn an_unusable_oversize_or_unreachable_store_has_its_own_fixed_answer() -> TestResult {
    let fix = fixture()?;
    put_documents(&fix, ACME, &[(1, FIRST), (VERSION_TWO, r#"{"nothing":1}"#)])?;
    let mut backend = store_backend(fix);
    let unusable = call(&backend, ACME, GOOD).await?;
    assert_eq!(
        (unusable.status, code_of(&unusable)),
        (StatusCode::BAD_GATEWAY, Some("document_unusable"))
    );
    backend.limits = Limits {
        max_bytes: SMALL_LIMIT,
        ..Limits::default()
    };
    let large = call(&backend, ACME, GOOD).await?;
    assert_eq!((large.status, code_of(&large)), (StatusCode::BAD_GATEWAY, Some("document_too_large")));
    let down = backend_with(failing(), diff_report)?;
    let unreachable = call(&down, ACME, GOOD).await?;
    assert_eq!(
        (unreachable.status, code_of(&unreachable)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("store_unavailable"))
    );
    assert_eq!(unreachable.retry.as_deref(), Some("1"));
    let broken = backend_with(answering(SERVER_ERROR_STATUS, Vec::new()), diff_report)?;
    assert_eq!(call(&broken, ACME, GOOD).await?.status, StatusCode::SERVICE_UNAVAILABLE);
    let absent = backend_with(answering(NOT_FOUND_STATUS, Vec::new()), diff_report)?;
    assert_eq!(call(&absent, ACME, GOOD).await?.status, StatusCode::NOT_FOUND);
    Ok(())
}


fn bad_text() -> Result<std::str::Utf8Error, Box<dyn std::error::Error>> {
    let bytes = vec![u8::MAX];
    Ok(std::str::from_utf8(&bytes).err().ok_or("valid")?)
}


fn store_errors() -> Result<Vec<(StoreError, Refusal)>, Box<dyn std::error::Error>> {
    let hex = HEXLOWER.decode(b"zz").err().ok_or("valid hex")?;
    let bucket = rusty_s3::Bucket::new("ftp://x".parse()?, rusty_s3::UrlStyle::Path, "b", "r")
        .err()
        .ok_or("valid bucket")?;
    Ok(vec![
        (StoreError::InvalidName("key id"), Refusal::SignatureRefused),
        (StoreError::InvalidName("artefact"), Refusal::Internal),
        (StoreError::OutsideScope, Refusal::Internal),
        (StoreError::Status(NOT_FOUND_STATUS), Refusal::NotFound),
        (StoreError::Status(SERVER_ERROR_STATUS), Refusal::Unavailable),
        (StoreError::Transport(BoxError::from(MARKER)), Refusal::Unavailable),
        (StoreError::TooLarge { max: TOO_LARGE_MAX }, Refusal::TooLarge),
        (StoreError::BadSignatureObject, Refusal::SignatureRefused),
        (StoreError::SignatureText(bad_text()?), Refusal::SignatureRefused),
        (StoreError::SignatureHex(hex), Refusal::SignatureRefused),
        (StoreError::Settings("x"), Refusal::Internal),
        (StoreError::Bucket(bucket), Refusal::Internal),
        (StoreError::BadCredential, Refusal::Internal),
        (StoreError::CaTooLarge, Refusal::Internal),
        (StoreError::Certificate(ureq::Error::HostNotFound), Refusal::Internal),
        (StoreError::File(io::Error::other(MARKER)), Refusal::Internal),
    ])
}


fn signing_errors() -> Result<Vec<(SigningError, Refusal)>, Box<dyn std::error::Error>> {
    let hex = HEXLOWER.decode(b"zz").err().ok_or("valid hex")?;
    let seed = <[u8; SEED_BYTES]>::try_from(&[u8::MIN; 1][..]).err().ok_or("valid seed")?;
    Ok(vec![
        (SigningError::TooLarge { max: TOO_LARGE_MAX }, Refusal::TooLarge),
        (SigningError::Signer(BoxError::from(MARKER)), Refusal::Internal),
        (SigningError::UnknownKey, Refusal::SignatureRefused),
        (SigningError::KeyRevoked, Refusal::SignatureRefused),
        (SigningError::KeyOutsideValidity, Refusal::SignatureRefused),
        (SigningError::BadSignature, Refusal::SignatureRefused),
        (
            SigningError::VersionNotIncreasing {
                previous: VERSION_TWO,
                next: 1,
            },
            Refusal::Internal,
        ),
        (SigningError::KeyIo(io::Error::other(MARKER)), Refusal::Internal),
        (
            SigningError::KeyFile(core_config::secret_file::SecretFileError::NotRegular { file: MARKER.to_owned() }),
            Refusal::Internal,
        ),
        (
            SigningError::KeyNotPrivate(core_audit::error::AuditError::Io(io::Error::other(MARKER))),
            Refusal::Internal,
        ),
        (SigningError::KeyTooLarge, Refusal::Internal),
        (SigningError::KeyNotRegular, Refusal::Internal),
        (SigningError::KeyWrongOwner, Refusal::Internal),
        (SigningError::KeyHex(hex), Refusal::Internal),
        (SigningError::KeyUnsupported, Refusal::Internal),
        (SigningError::KeyLength, Refusal::Internal),
        (SigningError::KeySeed(seed), Refusal::Internal),
        (SigningError::Sbom(SbomError::UnknownFormat), Refusal::Unusable),
        (SigningError::Diff(DiffError::TenantMismatch), Refusal::Internal),
    ])
}


#[test]
fn every_store_and_signing_error_maps_to_one_category_without_its_text() -> TestResult {
    store_errors()?.into_iter().for_each(|(error, expected)| {
        assert_eq!(refusal_of(&error), expected, "{error:?}");
    });
    signing_errors()?.into_iter().for_each(|(error, expected)| {
        assert_eq!(signing_refusal(&error), expected, "{error:?}");
    });
    let wrapped = StoreError::Signing(SigningError::BadSignature);
    assert_eq!(refusal_of(&wrapped), Refusal::SignatureRefused);
    let refusals = [
        Refusal::NotFound,
        Refusal::Unavailable,
        Refusal::SignatureRefused,
        Refusal::TooLarge,
        Refusal::Unusable,
        Refusal::Internal,
    ];
    let statuses = [
        StatusCode::NOT_FOUND,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::BAD_GATEWAY,
        StatusCode::BAD_GATEWAY,
        StatusCode::BAD_GATEWAY,
        StatusCode::INTERNAL_SERVER_ERROR,
    ];
    refusals.iter().zip(statuses).for_each(|(refusal, status)| {
        let parts = failure_parts(&SbomFailure::Store(*refusal));
        assert_eq!(parts.status, status);
        assert!(!format!("{parts:?}").contains(MARKER));
    });
    let busy = failure_parts(&SbomFailure::Busy);
    assert_eq!((busy.status, busy.retry), (StatusCode::TOO_MANY_REQUESTS, true));
    let query = failure_parts(&SbomFailure::Query(SbomQueryError::Invalid("old")));
    assert!(query.message.contains("old"));
    Ok(())
}


async fn logged_call(backend: &SbomBackend) -> Result<(Reply, String), Box<dyn std::error::Error>> {
    let _anchor = &*ANCHOR;
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writer = Arc::clone(&captured);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || Sink(Arc::clone(&writer)))
        .finish();
    let reply = call(backend, ACME, GOOD).with_subscriber(subscriber).await?;
    let logged = String::from_utf8_lossy(&captured.lock().map_err(|_| "poisoned")?).into_owned();
    Ok((reply, logged))
}


#[tokio::test]
async fn no_secret_presigned_query_or_document_text_reaches_a_reply_or_a_log() -> TestResult {
    let hidden: Box<HttpFn> = Box::new(|_request| Err(BoxError::from(format!("{MARKER} {SECRET_KEY} X-Amz-Signature=abc"))));
    let down = backend_with(hidden, diff_report)?;
    let (reply, logged) = logged_call(&down).await?;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    let fix = fixture()?;
    let marked = format!(r#"{{"bomFormat":"CycloneDX","components":[{{"type":"library","name":"{MARKER}","version":"1"}}]}}"#);
    put_documents(&fix, ACME, &[(1, FIRST), (VERSION_TWO, marked.as_str())])?;
    let signature = object_path(&fix, "/2.cdx.json.sig")?;
    let first_signature = object_path(&fix, "/1.cdx.json.sig")?;
    let replay = fix
        .objects
        .lock()
        .map_err(|_| "poisoned")?
        .get(&first_signature)
        .cloned()
        .ok_or("no signature")?;
    fix.objects.lock().map_err(|_| "poisoned")?.insert(signature, replay);
    let (refused, refused_log) = logged_call(&store_backend(fix)).await?;
    assert_eq!(refused.status, StatusCode::BAD_GATEWAY);
    let all = format!("{} {logged} {} {refused_log}", reply.text, refused.text);
    [MARKER, SECRET_KEY, "X-Amz-Signature", "amazonaws", "X-Amz-Credential"]
        .iter()
        .for_each(|needle| assert!(!all.contains(needle), "{needle} in {all}"));
    assert!(logged.contains("sbom diff failed") && logged.contains("unavailable"), "{logged}");
    assert!(refused_log.contains("signature"), "{refused_log}");
    Ok(())
}


#[tokio::test]
async fn the_router_serves_the_route_for_the_identity_it_is_given() -> TestResult {
    let paths = Arc::new(Mutex::new(Vec::new()));
    let backend = backend_with(recording(paths.clone()), probe_diff)?;
    let router = sbom_router::<()>(backend).layer(Extension(Arc::new(identity(ACME))));
    let request = Request::builder().uri(format!("{SBOM_PATH}?{GOOD}")).body(Body::empty())?;
    let reply = reply_of(router.clone().oneshot(request).await?).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json.pointer("/artefact").and_then(Value::as_str), Some("image-x"));
    let bare = Request::builder().uri(SBOM_PATH).body(Body::empty())?;
    assert_eq!(router.oneshot(bare).await?.status(), StatusCode::BAD_REQUEST);
    Ok(())
}


#[test]
fn the_access_table_and_the_document_are_pinned() -> TestResult {
    let table = sbom_access();
    let rule = table.get(&route_key("GET", SBOM_PATH)).ok_or("no rule")?;
    assert!(matches!(&rule.requirement, Requirement::Permission(name) if name == "cmdb.read"));
    assert!(rule.sensitive);
    assert_eq!(table.len(), 1);
    assert_eq!(SBOM_PATH, "/sbom/diff");
    let document = serde_json::to_value(sbom_document())?;
    let operation = document.pointer("/paths/~1sbom~1diff/get").ok_or("no operation")?;
    ["200", "400", "401", "403", "404", "429", "502", "503"]
        .iter()
        .for_each(|status| assert!(operation.pointer(&format!("/responses/{status}")).is_some(), "{status}"));
    let names: Vec<&str> = operation
        .get("parameters")
        .and_then(Value::as_array)
        .ok_or("no parameters")?
        .iter()
        .filter_map(|parameter| parameter.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, ["artefact", "old", "new"]);
    Ok(())
}
