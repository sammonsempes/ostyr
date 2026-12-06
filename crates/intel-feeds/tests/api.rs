#[path = "common/types.rs"]
mod types;


use axum::body::to_bytes;
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use core_api::model::{ApiIdentity, Requirement};
use core_api::routes::route_key;
use intel_feeds::api::{
    body_error, decode_cursor, encode_cursor, failure_parts, failure_response, intel_access, intel_document, ioc_backend, ioc_readers, iocs_flow,
    parse_kind, parse_limit, parse_query, take_once, type_of_hex, DEFAULT_IOC_LIMIT, IOC_PATH, MAX_IOC_QUERY_BYTES,
};
use intel_feeds::api_model::{IocBackend, IocFailure, IocItem, IocKeyset, IocPage, IocQueryError, IocRequest, IocSetupError, IocSkips};
use intel_feeds::export_config::{ExportConfigError, ExportReader};
use intel_feeds::export_page::{hex_encode, ALL_TYPES};
use intel_feeds::limits::{MAX_EXPORT_LIMIT, MAX_EXPORT_NEXT_BYTES, MAX_URL_BYTES};
use intel_feeds::model::IocType;
use intel_feeds::read::ReadError;
use serde_json::Value;
use siem_ingest::error::InsertClass;
use std::collections::BTreeMap;
use std::error::Error;
use std::io;
use std::io::Read;
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use time::macros::datetime;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;
use types::TestResult;


const READER_TIMEOUT_MS: u64 = 1_000;


const STRICT_RANK: u8 = 3;


const CONFIDENCE: u8 = 80;


const BAD_BYTES: [u8; 2] = [0xff, 0xfe];


const FIVE: usize = 5;


const TWO: usize = 2;


const TWO_REFUSALS: u64 = 2;


const MARKER: &str = "SECRET-MARKER-91ac";


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const BODY_LIMIT: usize = 1_048_576;


const PERMITS: usize = 2;


/// Hang guard on every wait in the permit tests, never a speed bound.
const HANG_GUARD: Duration = Duration::from_secs(30);


/// Polls of the permit count, each `POLL_PAUSE` apart.
const POLL_CAP: usize = 3_000;


const POLL_PAUSE: Duration = Duration::from_millis(10);


/// Value pairs that push the encoded cursor just over the byte cap while staying valid base64url.
const OVER_CURSOR_PAIRS: usize = 3_100;


const OVER_QUERY: usize = MAX_IOC_QUERY_BYTES + 1;


fn reader(user: &str) -> ExportReader {
    ExportReader {
        url: "http://127.0.0.1:1".to_owned(),
        user: user.to_owned(),
        password_file: "/nonexistent".into(),
        ca_file: None,
        database: "ostyr".to_owned(),
        table: "iocs".to_owned(),
        timeout_ms: READER_TIMEOUT_MS,
    }
}


fn echo_read(reader: &ExportReader, tenant: &str, _now: OffsetDateTime, request: &IocRequest) -> Result<IocPage, ReadError> {
    Ok(IocPage {
        items: vec![IocItem {
            ioc_type: request.kind.unwrap_or(IocType::Domain),
            value: format!("{tenant}.example"),
            tlp_rank: STRICT_RANK,
            confidence: CONFIDENCE,
            feed: Some(format!("{}-{}", reader.user, request.limit)),
            first_seen: NOW,
            last_seen: NOW,
            expires_at: NOW,
        }],
        skipped: IocSkips {
            not_utf8: 1,
            ..IocSkips::default()
        },
        next: Some(IocKeyset {
            ioc_type: IocType::Domain,
            value_hex: hex_encode(request.after.as_ref().map_or("none", |after| after.value_hex.as_str()).as_bytes()),
        }),
        more: true,
    })
}


fn failing_read(_reader: &ExportReader, _tenant: &str, _now: OffsetDateTime, _request: &IocRequest) -> Result<IocPage, ReadError> {
    Err(ReadError::Body(io::Error::other(MARKER)))
}


fn panicking_read(_reader: &ExportReader, _tenant: &str, _now: OffsetDateTime, _request: &IocRequest) -> Result<IocPage, ReadError> {
    std::panic::resume_unwind(Box::new(MARKER))
}


fn unwritable_read(_reader: &ExportReader, _tenant: &str, _now: OffsetDateTime, _request: &IocRequest) -> Result<IocPage, ReadError> {
    let late = NOW.to_offset(time::UtcOffset::from_hms(0, 0, 1).map_err(|_| ReadError::MalformedReply)?);
    Ok(IocPage {
        items: vec![IocItem {
            ioc_type: IocType::Domain,
            value: "a.example".to_owned(),
            tlp_rank: 0,
            confidence: 1,
            feed: None,
            first_seen: late,
            last_seen: NOW,
            expires_at: NOW,
        }],
        ..IocPage::default()
    })
}


fn backend_for(tenants: &[(&str, &str)], read: intel_feeds::types::IocReadFn, permits: usize) -> Result<IocBackend, IocSetupError> {
    let readers: BTreeMap<String, ExportReader> = tenants.iter().map(|(tenant, user)| ((*tenant).to_owned(), reader(user))).collect();
    ioc_backend(readers, &["loader"], read, permits)
}


fn identity(tenant: &str) -> ApiIdentity {
    ApiIdentity {
        module: "intel".to_owned(),
        tenant: tenant.to_owned(),
        generation: 1,
    }
}


async fn body_of(response: axum::response::Response) -> Result<(StatusCode, Value, String), Box<dyn std::error::Error>> {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), BODY_LIMIT).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), text))
}


async fn call(backend: &IocBackend, tenant: &str, raw: Option<&str>) -> Result<(StatusCode, Value, String), Box<dyn std::error::Error>> {
    let response = match iocs_flow(&identity(tenant), backend, raw).await {
        Ok(found) => found,
        Err(failure) => failure_response(&failure),
    };
    body_of(response).await
}


fn code_of(body: &Value) -> Option<&str> {
    body.get("error").and_then(|error| error.get("code")).and_then(Value::as_str)
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| {
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish());
    if let Err(error) = tracing::dispatcher::set_global_default(dispatch.clone()) {
        tracing::debug!(%error, "the anchor dispatcher was already set");
    }
    dispatch
});


#[test]
fn the_limit_is_digits_from_one_to_the_page_cap_and_defaults() -> TestResult {
    assert_eq!(parse_limit(None)?, DEFAULT_IOC_LIMIT);
    assert_eq!(parse_limit(Some("1"))?, 1);
    assert_eq!(parse_limit(Some("500"))?, MAX_EXPORT_LIMIT);
    [
        "",
        "0",
        "501",
        "-1",
        "+5",
        "1e2",
        " 5",
        "5 ",
        "99999999999999999999999",
        "\u{663}",
        "0x10",
        "1.0",
    ]
    .iter()
    .for_each(|text| assert_eq!(parse_limit(Some(text)), Err(IocQueryError::Limit), "{text:?}"));
    Ok(())
}


#[test]
fn the_kind_is_one_of_the_eight_type_labels() -> TestResult {
    ALL_TYPES.iter().for_each(|known| {
        assert_eq!(parse_kind(intel_feeds::export::type_label(*known)), Ok(*known));
    });
    ["", "Domain", "domain ", "ip", "mystery", "domain,url", "%64omain"]
        .iter()
        .for_each(|text| assert_eq!(parse_kind(text), Err(IocQueryError::Kind), "{text:?}"));
    assert_eq!(type_of_hex(&hex_encode(b"cidr")), Some(IocType::Cidr));
    Ok(())
}


#[test]
fn a_cursor_round_trips_and_carries_no_tenant() -> TestResult {
    let keyset = IocKeyset {
        ioc_type: IocType::Url,
        value_hex: hex_encode(b"foo://h/a\tb"),
    };
    let token = encode_cursor(&keyset);
    assert_eq!(decode_cursor(&token)?, keyset);
    assert_eq!(
        URL_SAFE_NO_PAD.decode(&token)?,
        format!("{}:{}", hex_encode(b"url"), hex_encode(b"foo://h/a\tb")).into_bytes()
    );
    assert_eq!(
        decode_cursor(&encode_cursor(&IocKeyset {
            ioc_type: IocType::Md5,
            value_hex: String::new()
        }))?
        .value_hex,
        ""
    );
    let longest = encode_cursor(&IocKeyset {
        ioc_type: IocType::Sha256,
        value_hex: hex_encode(&vec![b'a'; MAX_URL_BYTES]),
    });
    assert!(longest.len() <= MAX_EXPORT_NEXT_BYTES);
    decode_cursor(&longest)?;
    Ok(())
}


#[test]
fn every_bad_cursor_is_one_fixed_refusal() -> TestResult {
    let raw = |text: &str| URL_SAFE_NO_PAD.encode(text);
    let type_hex = hex_encode(b"domain");
    let charset = ["a b", "ab=", "a+b/", "a;id", "\u{e9}", "a\nb", "a%41"];
    charset
        .iter()
        .for_each(|token| assert_eq!(decode_cursor(token), Err(IocQueryError::CursorCharset), "{token:?}"));
    let bad = [
        "A".repeat(MAX_EXPORT_NEXT_BYTES + 1),
        "A".to_owned(),
        String::new(),
        raw("nocolon"),
        raw(&format!("{type_hex}:6")),
        raw(&format!("{type_hex}:6a")),
        raw(&format!("{type_hex}:zz")),
        raw(&format!("{type_hex}:61:62")),
        raw(&format!("{}:61", hex_encode(b"foo"))),
        raw(&format!("{}:61", hex_encode(b"Domain"))),
        raw("6:61"),
        raw(":61"),
        URL_SAFE_NO_PAD.encode(BAD_BYTES),
    ];
    bad.iter()
        .for_each(|token| assert_eq!(decode_cursor(token), Err(IocQueryError::Cursor), "{token:?}"));
    Ok(())
}


#[test]
fn the_query_is_bounded_before_decoding_and_only_three_keys_once_each() -> TestResult {
    assert_eq!(
        parse_query(None)?,
        IocRequest {
            limit: DEFAULT_IOC_LIMIT,
            kind: None,
            after: None
        }
    );
    assert_eq!(parse_query(Some(""))?.limit, DEFAULT_IOC_LIMIT);
    let token = encode_cursor(&IocKeyset {
        ioc_type: IocType::Domain,
        value_hex: hex_encode(b"a.example"),
    });
    let full = parse_query(Some(&format!("limit=5&cursor={token}&kind=domain")))?;
    assert_eq!((full.limit, full.kind), (FIVE, Some(IocType::Domain)));
    assert_eq!(full.after.map(|after| after.value_hex), Some(hex_encode(b"a.example")));
    let encoded = parse_query(Some("kind=%75rl&limit=%32"))?;
    assert_eq!((encoded.kind, encoded.limit), (Some(IocType::Url), TWO));
    let refused = [
        ("tenant=other", IocQueryError::Key),
        ("limit=5&tenant=other", IocQueryError::Key),
        ("LIMIT=5", IocQueryError::Key),
        ("limit", IocQueryError::Limit),
        ("limit=1&limit=2", IocQueryError::Repeated),
        ("kind=url&kind=url", IocQueryError::Repeated),
        ("cursor=a&cursor=a", IocQueryError::Repeated),
        ("limit=1&kind=url&cursor=x&limit=2", IocQueryError::Shape),
        ("&&&", IocQueryError::Shape),
        ("limit=0", IocQueryError::Limit),
        ("limit=-5", IocQueryError::Limit),
        ("limit=99999999999999999999", IocQueryError::Limit),
        ("kind=nope", IocQueryError::Kind),
        ("cursor=a%3Bid", IocQueryError::CursorCharset),
        ("cursor=a+b", IocQueryError::CursorCharset),
    ];
    refused
        .iter()
        .for_each(|(text, error)| assert_eq!(parse_query(Some(text)).err(), Some(*error), "{text}"));
    let huge = format!("cursor={}", "A".repeat(OVER_QUERY));
    assert_eq!(parse_query(Some(&huge)).err(), Some(IocQueryError::Shape));
    let token_too_long = format!("cursor={}", "A".repeat(MAX_EXPORT_NEXT_BYTES + 1));
    assert_eq!(parse_query(Some(&token_too_long)).err(), Some(IocQueryError::Cursor));
    let mut slot = None;
    take_once(&mut slot, "a")?;
    assert_eq!(slot.as_deref(), Some("a"));
    assert_eq!(take_once(&mut slot, "b"), Err(IocQueryError::Repeated));
    assert_eq!(slot.as_deref(), Some("a"));
    Ok(())
}


#[test]
fn the_readers_are_checked_at_start_by_tenant_name_and_never_the_loader() -> TestResult {
    let valid: BTreeMap<String, ExportReader> = [("acme".to_owned(), reader("reader_acme"))].into();
    assert_eq!(ioc_readers(valid, &["loader"])?.len(), 1);
    let bad_tenant: BTreeMap<String, ExportReader> = [("-x".to_owned(), reader("reader_x"))].into();
    let error = ioc_readers(bad_tenant, &[]).err().ok_or("no error")?;
    assert!(
        matches!(error, IocSetupError::Tenant(_)) && std::error::Error::source(&error).is_some(),
        "{error:?}"
    );
    let loader: BTreeMap<String, ExportReader> = [("acme".to_owned(), reader("loader"))].into();
    let refused = ioc_readers(loader, &["loader"]).err().ok_or("no error")?;
    assert!(matches!(refused, IocSetupError::Reader(ExportConfigError::ReaderIsLoader)), "{refused:?}");
    assert!(std::error::Error::source(&refused).is_some());
    let none: BTreeMap<String, ExportReader> = BTreeMap::new();
    assert!(ioc_readers(none, &[])?.is_empty());
    Ok(())
}


#[test]
fn the_access_table_asks_for_alerts_read_on_the_route() -> TestResult {
    let table = intel_access();
    let rule = table.get(&route_key("GET", IOC_PATH)).ok_or("no rule")?;
    assert!(matches!(&rule.requirement, Requirement::Permission(name) if name == "alerts.read"));
    assert!(!rule.sensitive);
    assert_eq!(table.len(), 1);
    Ok(())
}


const DOCUMENTED_PARAMETERS: usize = 3;


#[test]
fn the_document_describes_the_route_its_replies_and_its_schemas() -> TestResult {
    let document = serde_json::to_value(intel_document())?;
    let operation = document.pointer("/paths/~1intel~1iocs/get").ok_or("no operation")?;
    let responses = operation.get("responses").and_then(Value::as_object).ok_or("no responses")?;
    for status in ["200", "400", "401", "403", "404", "502", "503"] {
        assert!(responses.contains_key(status), "{status}");
    }
    let parameters = operation.get("parameters").and_then(Value::as_array).ok_or("no parameters")?;
    assert_eq!(parameters.len(), DOCUMENTED_PARAMETERS);
    for schema in ["IocPageView", "IocView", "IocSkips", "ErrorBody"] {
        assert!(document.pointer(&format!("/components/schemas/{schema}")).is_some(), "{schema}");
    }
    Ok(())
}


#[tokio::test]
async fn the_identity_tenant_alone_picks_the_reader_and_the_bound_tenant() -> TestResult {
    let backend = backend_for(&[("acme", "reader_acme"), ("globex", "reader_globex")], echo_read, PERMITS)?;
    let (status, body, _) = call(&backend, "acme", Some("limit=7&kind=url")).await?;
    assert_eq!(status, StatusCode::OK);
    let item = body.get("items").and_then(|items| items.get(0)).ok_or("no item")?;
    assert_eq!(item.get("value").and_then(Value::as_str), Some("acme.example"));
    assert_eq!(item.get("feed").and_then(Value::as_str), Some("reader_acme-7"));
    assert_eq!(item.get("type").and_then(Value::as_str), Some("url"));
    assert_eq!(item.get("tlp").and_then(Value::as_str), Some("amber_strict"));
    assert_eq!(item.get("confidence").and_then(Value::as_u64), Some(u64::from(CONFIDENCE)));
    assert_eq!(item.get("expires_at").and_then(Value::as_str), Some("2026-11-03T12:00:00Z"));
    assert_eq!(
        body.get("skipped").and_then(|skipped| skipped.get("not_utf8")).and_then(Value::as_u64),
        Some(1)
    );
    let other = call(&backend, "globex", None).await?.1;
    assert_eq!(other.pointer("/items/0/value").and_then(Value::as_str), Some("globex.example"));
    assert_eq!(other.pointer("/items/0/feed").and_then(Value::as_str), Some("reader_globex-100"));
    let hostile = call(&backend, "acme", Some("tenant=globex")).await?;
    assert_eq!(hostile.0, StatusCode::BAD_REQUEST);
    assert!(!hostile.2.contains("globex"));
    let both = call(&backend, "acme", Some("limit=1&tenant=globex&kind=url")).await?;
    assert_eq!(both.0, StatusCode::BAD_REQUEST);
    Ok(())
}


#[tokio::test]
async fn the_cursor_moves_the_position_and_never_the_tenant() -> TestResult {
    let backend = backend_for(&[("acme", "reader_acme"), ("globex", "reader_globex")], echo_read, PERMITS)?;
    let first = call(&backend, "acme", None).await?.1;
    let token = first.get("next_cursor").and_then(Value::as_str).ok_or("no cursor")?.to_owned();
    let second = call(&backend, "acme", Some(&format!("cursor={token}"))).await?.1;
    assert_eq!(second.pointer("/items/0/value").and_then(Value::as_str), Some("acme.example"));
    let decoded = decode_cursor(second.get("next_cursor").and_then(Value::as_str).ok_or("no cursor")?)?;
    assert_eq!(decoded.value_hex, hex_encode(hex_encode(b"none").as_bytes()));
    let forged = encode_cursor(&IocKeyset {
        ioc_type: IocType::Domain,
        value_hex: hex_encode(b"globex.example"),
    });
    let replay = call(&backend, "acme", Some(&format!("cursor={forged}"))).await?;
    assert_eq!(replay.0, StatusCode::OK);
    assert_eq!(replay.1.pointer("/items/0/value").and_then(Value::as_str), Some("acme.example"));
    Ok(())
}


#[tokio::test]
async fn a_tenant_without_a_reader_is_a_fixed_404_and_nothing_is_read() -> TestResult {
    let backend = backend_for(&[("globex", "reader_globex")], failing_read, PERMITS)?;
    let (status, body, text) = call(&backend, "acme", None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(code_of(&body), Some("intel_not_configured"));
    assert!(!text.contains("globex") && !text.contains(MARKER));
    assert_eq!(backend.permits.available_permits(), PERMITS);
    let (bad_status, bad_body, _) = call(&backend, "-x", None).await?;
    assert_eq!(
        (bad_status, code_of(&bad_body)),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("internal_error"))
    );
    let (query_status, query_body, _) = call(&backend, "acme", Some("kind=nope")).await?;
    assert_eq!((query_status, code_of(&query_body)), (StatusCode::BAD_REQUEST, Some("bad_request")));
    Ok(())
}


#[tokio::test]
async fn a_full_pool_is_a_fixed_counted_503_and_nothing_is_read() -> TestResult {
    let _anchor = &*ANCHOR;
    let backend = backend_for(&[("acme", "reader_acme")], echo_read, 0)?;
    let (status, body, _) = call(&backend, "acme", None).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::SERVICE_UNAVAILABLE, Some("intel_busy")));
    call(&backend, "acme", None).await?;
    assert_eq!(backend.busy.load(Ordering::Relaxed), TWO_REFUSALS);
    let held = backend_for(&[("acme", "reader_acme")], echo_read, 1)?;
    let permit = Arc::clone(&held.permits).try_acquire_owned()?;
    assert_eq!(call(&held, "acme", None).await?.0, StatusCode::SERVICE_UNAVAILABLE);
    drop(permit);
    assert_eq!(call(&held, "acme", None).await?.0, StatusCode::OK);
    assert_eq!(held.permits.available_permits(), 1);
    assert_eq!(held.busy.load(Ordering::Relaxed), 1);
    Ok(())
}


#[tokio::test]
async fn a_store_failure_is_a_fixed_body_and_frees_the_permit() -> TestResult {
    let backend = backend_for(&[("acme", "reader_acme")], failing_read, 1)?;
    let (status, body, text) = call(&backend, "acme", None).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::SERVICE_UNAVAILABLE, Some("intel_unavailable")));
    assert!(!text.contains(MARKER) && !text.contains("Body"));
    assert_eq!(backend.permits.available_permits(), 1);
    let panicking = backend_for(&[("acme", "reader_acme")], panicking_read, 1)?;
    let (join_status, join_body, join_text) = call(&panicking, "acme", None).await?;
    assert_eq!(
        (join_status, code_of(&join_body)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("intel_unavailable"))
    );
    assert!(!join_text.contains(MARKER));
    assert_eq!(panicking.permits.available_permits(), 1);
    let unwritable = backend_for(&[("acme", "reader_acme")], unwritable_read, 1)?;
    let (late_status, late_body, _) = call(&unwritable, "acme", None).await?;
    assert_eq!((late_status, code_of(&late_body)), (StatusCode::BAD_GATEWAY, Some("intel_malformed")));
    assert_eq!(unwritable.permits.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn the_failure_log_carries_the_category_only() -> TestResult {
    let _anchor = &*ANCHOR;
    let backend = backend_for(&[("acme", "reader_acme")], failing_read, 1)?;
    let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let writer = Arc::clone(&captured);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || Sink(Arc::clone(&writer)))
        .finish();
    call(&backend, "acme", None).with_subscriber(subscriber).await?;
    let logged = String::from_utf8_lossy(&captured.lock().map_err(|_| "poisoned")?).into_owned();
    assert!(logged.contains("store") && !logged.contains(MARKER), "{logged}");
    Ok(())
}


struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);


impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn every_failure_has_a_fixed_status_code_and_category() -> TestResult {
    let io_error = || io::Error::other(MARKER);
    let table: Vec<(IocFailure, StatusCode, &str, &str)> = vec![
        (IocFailure::Query(IocQueryError::Key), StatusCode::BAD_REQUEST, "bad_request", "query"),
        (IocFailure::Tenant, StatusCode::INTERNAL_SERVER_ERROR, "internal_error", "tenant"),
        (IocFailure::NotConfigured, StatusCode::NOT_FOUND, "intel_not_configured", "not_configured"),
        (IocFailure::Busy, StatusCode::SERVICE_UNAVAILABLE, "intel_busy", "busy"),
        (IocFailure::Join, StatusCode::SERVICE_UNAVAILABLE, "intel_unavailable", "task"),
        (
            IocFailure::Read(ReadError::ScanCapHit(1)),
            StatusCode::SERVICE_UNAVAILABLE,
            "intel_scan_cap",
            "scan_cap",
        ),
        (
            IocFailure::Read(ReadError::MalformedReply),
            StatusCode::BAD_GATEWAY,
            "intel_malformed",
            "malformed",
        ),
        (
            IocFailure::Read(ReadError::ExceptionInBody),
            StatusCode::BAD_GATEWAY,
            "intel_malformed",
            "malformed",
        ),
        (
            IocFailure::Read(ReadError::TooManyRows(1)),
            StatusCode::BAD_GATEWAY,
            "intel_malformed",
            "malformed",
        ),
        (
            IocFailure::Read(ReadError::TooManyBytes(1)),
            StatusCode::BAD_GATEWAY,
            "intel_malformed",
            "malformed",
        ),
        (
            IocFailure::Read(ReadError::Body(io_error())),
            StatusCode::SERVICE_UNAVAILABLE,
            "intel_unavailable",
            "store",
        ),
        (
            IocFailure::Read(ReadError::Refused(InsertClass::Timeout)),
            StatusCode::SERVICE_UNAVAILABLE,
            "intel_unavailable",
            "store",
        ),
        (
            IocFailure::Read(ReadError::ReaderProfileChanged(1)),
            StatusCode::SERVICE_UNAVAILABLE,
            "intel_unavailable",
            "store",
        ),
    ];
    table.iter().for_each(|(failure, status, code, category)| {
        let (found_status, found_code, message, found_category) = failure_parts(failure);
        assert_eq!((found_status, found_code, found_category), (*status, *code, *category), "{failure:?}");
        assert!(!message.contains(MARKER));
    });
    Ok(())
}


fn blocking_read(reader: &ExportReader, _tenant: &str, _now: OffsetDateTime, _request: &IocRequest) -> Result<IocPage, ReadError> {
    let address = reader.url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(address).map_err(ReadError::Body)?;
    stream.set_read_timeout(Some(HANG_GUARD)).map_err(ReadError::Body)?;
    let mut byte = [u8::MIN; 1];
    stream.read(&mut byte).map_err(ReadError::Body)?;
    Ok(IocPage::default())
}


#[tokio::test]
async fn the_slot_is_held_for_the_whole_read_even_when_the_route_future_is_aborted() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut held_reader = reader("reader_acme");
    held_reader.url = format!("http://{}", listener.local_addr()?);
    let readers = BTreeMap::from([("acme".to_owned(), held_reader)]);
    let backend = Arc::new(ioc_backend(readers, &["loader"], blocking_read, 1)?);
    assert_eq!(backend.permits.available_permits(), 1);
    let route = {
        let shared = Arc::clone(&backend);
        tokio::spawn(async move { iocs_flow(&identity("acme"), &shared, None).await.map(|_| ()) })
    };
    let (peer, _) = timeout(HANG_GUARD, listener.accept()).await??;
    assert_eq!(backend.permits.available_permits(), 0);
    route.abort();
    assert!(route.await.err().is_some_and(|error| error.is_cancelled()));
    assert_eq!(backend.permits.available_permits(), 0);
    drop(peer);
    for _ in 0..POLL_CAP {
        if backend.permits.available_permits() == 0 {
            sleep(POLL_PAUSE).await;
        }
    }
    assert_eq!(backend.permits.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn a_valid_base64_cursor_over_the_byte_cap_is_a_fixed_400() -> TestResult {
    let token = encode_cursor(&IocKeyset {
        ioc_type: IocType::Domain,
        value_hex: "41".repeat(OVER_CURSOR_PAIRS),
    });
    assert!(token.len() > MAX_EXPORT_NEXT_BYTES);
    assert_eq!(decode_cursor(&token), Err(IocQueryError::Cursor));
    let backend = backend_for(&[("acme", "reader_acme")], echo_read, 1)?;
    let (status, body, _) = call(&backend, "acme", Some(&format!("cursor={token}"))).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::BAD_REQUEST, Some("bad_request")));
    Ok(())
}


#[test]
fn a_body_error_keeps_its_kind_and_drops_the_inner_error() -> TestResult {
    let kept = match body_error(io::Error::other(MARKER)) {
        ReadError::Body(kept) => Ok(kept),
        other => Err(format!("{other:?}")),
    }?;
    assert_eq!(kept.kind(), io::ErrorKind::Other);
    assert!(kept.get_ref().is_none() && kept.source().is_none());
    assert!(!format!("{kept} {kept:?}").contains(MARKER));
    Ok(())
}
