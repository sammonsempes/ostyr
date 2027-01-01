use crate::api_fixture::{body_text, call, fixture, login, Fixture, NOBODY, OPEN_PATH, OTHER_TENANT, REQUESTER, SECOND_REQUESTER, TENANT};
use crate::common::types::{Res, TestResult};
use crate::register_fake::Stored;
use axum::body::Body;
use axum::http::StatusCode;
use remote_desktop::register_model::{ConsentRule, ConsentWord, RefusalReason, SessionRecord, StoredState};
use remote_shell::error::StoreError;
use serde_json::Value;
use std::sync::atomic::Ordering;


const SESSION_SECONDS: i64 = 3_600;


const BASE: i64 = 1_800_000_000;


const LONG_AGO: i64 = 1_000_000_000;


const FAR_FUTURE: i64 = 4_000_000_000;


const HUGE: i64 = 900_000_000_000;


const MARKER: &str = "SECRET-MARKER-7f3a";


const SECOND: u32 = 2;


const THIRD: u32 = 3;


const FOURTH: u32 = 4;


const FIFTH: u32 = 5;


const SIXTH: u32 = 6;


const NINTH: u32 = 9;


const SKIPPED_TWO: u64 = 2;


const LETTERED: u32 = 10;


const PAGES: usize = 3;


const PER_PAGE: usize = 2;


const ROW_KEY_COUNT: usize = 8;


const OVERLONG: usize = 200;


const ROW_KEYS: [&str; ROW_KEY_COUNT] = [
    "asset",
    "closed_at",
    "issued_at",
    "live_until",
    "opened_at",
    "requester",
    "session_id",
    "state",
];


fn sid(number: u32) -> String {
    format!("{number:032x}")
}


fn record(number: u32, requester: &str) -> SessionRecord {
    SessionRecord {
        session_id: sid(number),
        requester: requester.to_owned(),
        asset: format!("host-{number}"),
        agent_id: "agent-secret-1".to_owned(),
        state: StoredState::Refused,
        consent_rule: ConsentRule::Required,
        consent: Some(ConsentWord::Missing),
        refusal: Some(RefusalReason::Rejected),
        max_seconds: SESSION_SECONDS,
        opened_at: BASE + i64::from(number),
        live_until: FAR_FUTURE,
        issued_at: None,
        closed_at: None,
    }
}


fn put(fixture: &Fixture, tenant: &str, record: SessionRecord) -> Res<()> {
    fixture.knobs.fake.register.rows.lock().map_err(|_poisoned| "rows")?.push(Stored {
        tenant: tenant.to_owned(),
        record,
    });
    Ok(())
}


fn statements(fixture: &Fixture) -> usize {
    fixture.knobs.fake.register.statements.load(Ordering::SeqCst)
}


async fn list_full(fixture: &Fixture, user: &str, query: &str) -> Res<(StatusCode, String, Option<String>)> {
    let token = login(&fixture.router, user).await?;
    let path = format!("{OPEN_PATH}{query}");
    let response = call(&fixture.router, "GET", &path, Some(&token), Body::empty()).await?;
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    Ok((status, body_text(response).await?, cache))
}


async fn list_as(fixture: &Fixture, user: &str, query: &str) -> Res<(StatusCode, String)> {
    let (status, text, _cache) = list_full(fixture, user, query).await?;
    Ok((status, text))
}


fn rows_of(text: &str) -> Res<Vec<Value>> {
    let json: Value = serde_json::from_str(text)?;
    Ok(json.get("rows").and_then(Value::as_array).ok_or("no rows")?.clone())
}


fn ids_of(text: &str) -> Res<Vec<String>> {
    Ok(rows_of(text)?
        .iter()
        .filter_map(|row| row.get("session_id").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn code_in(text: &str) -> Res<String> {
    let json: Value = serde_json::from_str(text)?;
    Ok(json
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
        .ok_or("no code")?
        .to_owned())
}


fn seeded() -> Res<Fixture> {
    let fx = fixture()?;
    put(&fx, TENANT, record(1, REQUESTER))?;
    put(&fx, TENANT, record(SECOND, SECOND_REQUESTER))?;
    put(&fx, TENANT, record(THIRD, REQUESTER))?;
    put(&fx, OTHER_TENANT, record(FOURTH, REQUESTER))?;
    Ok(fx)
}


#[tokio::test]
async fn each_caller_lists_only_their_own_rows_of_their_tenant() -> TestResult {
    let fx = seeded()?;
    let (status, text, cache) = list_full(&fx, REQUESTER, "").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache.as_deref(), Some("no-store"));
    assert_eq!(ids_of(&text)?, vec![sid(THIRD), sid(1)]);
    let (other_status, other_text) = list_as(&fx, SECOND_REQUESTER, "").await?;
    assert_eq!((other_status, ids_of(&other_text)?), (StatusCode::OK, vec![sid(SECOND)]));
    Ok(())
}


#[tokio::test]
async fn a_row_holds_exactly_the_named_fields_and_no_secret_shaped_value() -> TestResult {
    let fx = seeded()?;
    let (_status, text) = list_as(&fx, REQUESTER, "").await?;
    let rows = rows_of(&text)?;
    let first = rows.first().and_then(Value::as_object).ok_or("no row")?;
    let mut keys: Vec<&str> = first.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ROW_KEYS);
    for forbidden in [
        "agent",
        "consent",
        "refusal",
        "max_seconds",
        "peer",
        "token",
        "password",
        "grant",
        "key_id",
    ] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
    assert_eq!(first.get("requester").and_then(Value::as_str), Some(REQUESTER));
    assert_eq!(first.get("state").and_then(Value::as_str), Some("refused"));
    let json: Value = serde_json::from_str(&text)?;
    assert_eq!(json.get("skipped").and_then(Value::as_u64), Some(0));
    assert_eq!(json.get("next_cursor"), Some(&Value::Null));
    Ok(())
}


#[tokio::test]
async fn the_state_word_is_the_derived_one_and_a_past_slot_reads_expired() -> TestResult {
    let fx = fixture()?;
    let mut stale = record(1, REQUESTER);
    stale.state = StoredState::Requested;
    stale.consent = None;
    stale.refusal = None;
    stale.live_until = LONG_AGO;
    put(&fx, TENANT, stale)?;
    let mut issued = record(SECOND, REQUESTER);
    issued.state = StoredState::Issued;
    issued.refusal = None;
    issued.issued_at = Some(BASE);
    put(&fx, TENANT, issued)?;
    let mut closed = record(THIRD, REQUESTER);
    closed.state = StoredState::Closed;
    closed.refusal = None;
    closed.issued_at = Some(BASE);
    closed.closed_at = Some(BASE + 1);
    put(&fx, TENANT, closed)?;
    let (_status, text) = list_as(&fx, REQUESTER, "").await?;
    let states: Vec<String> = rows_of(&text)?
        .iter()
        .filter_map(|row| row.get("state").and_then(Value::as_str).map(str::to_owned))
        .collect();
    assert_eq!(states, vec!["closed".to_owned(), "issued".to_owned(), "expired".to_owned()]);
    let first = rows_of(&text)?;
    assert_eq!(
        first.first().and_then(|row| row.get("issued_at")).and_then(Value::as_str),
        Some("2027-01-15T08:00:00Z")
    );
    assert_eq!(
        first.first().and_then(|row| row.get("closed_at")).and_then(Value::as_str),
        Some("2027-01-15T08:00:01Z")
    );
    Ok(())
}


#[tokio::test]
async fn an_unknown_key_is_a_fixed_400_before_any_statement() -> TestResult {
    let fx = seeded()?;
    let other = SECOND_REQUESTER;
    for query in [
        format!("?requester={other}"),
        format!("?tenant={OTHER_TENANT}"),
        "?state=issued".to_owned(),
        "?open=true".to_owned(),
        "?peer=x".to_owned(),
        format!("?asset=host-1&requester={other}"),
        "?limit=1&limit=2".to_owned(),
    ] {
        let (status, text) = list_as(&fx, REQUESTER, &query).await?;
        assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::BAD_REQUEST, "bad_request"), "{query}");
        assert!(!text.contains(other));
        assert!(!text.contains(OTHER_TENANT));
    }
    assert_eq!(statements(&fx), 0);
    Ok(())
}


#[tokio::test]
async fn a_bad_limit_is_a_400_and_the_maximum_is_served() -> TestResult {
    let fx = seeded()?;
    for query in [
        "?limit=0",
        "?limit=101",
        "?limit=200",
        "?limit=-1",
        "?limit=abc",
        "?limit=",
        "?limit=%2B1",
        "?limit=1.5",
        "?limit=%E0%A4%A",
    ] {
        let (status, text) = list_as(&fx, REQUESTER, query).await?;
        assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::BAD_REQUEST, "bad_request"), "{query}");
    }
    assert_eq!(statements(&fx), 0);
    assert_eq!(list_as(&fx, REQUESTER, "?limit=100").await?.0, StatusCode::OK);
    assert_eq!(list_as(&fx, REQUESTER, "?limit=1").await?.0, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_bad_cursor_is_bad_cursor_before_any_statement() -> TestResult {
    let fx = seeded()?;
    let overlong = format!("{BASE}.{}", "0".repeat(OVERLONG));
    for cursor in [
        format!("{BASE};id.{}", sid(1)),
        format!("{BASE}.$(id)"),
        format!("-1.{}", sid(1)),
        format!("0{BASE}.{}", sid(1)),
        format!("{BASE}.{}", sid(LETTERED).to_uppercase()),
        overlong,
        String::new(),
    ] {
        let encoded: String = cursor.bytes().map(|byte| format!("%{byte:02X}")).collect();
        let (status, text) = list_as(&fx, REQUESTER, &format!("?cursor={encoded}")).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{cursor}: {text}");
        assert_eq!(code_in(&text)?.as_str(), "bad_cursor", "{cursor}");
    }
    assert_eq!(statements(&fx), 0);
    Ok(())
}


#[tokio::test]
async fn a_bad_asset_filter_is_a_400_and_a_good_one_filters() -> TestResult {
    let fx = seeded()?;
    let (status, text) = list_as(&fx, REQUESTER, "?asset=-x").await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::BAD_REQUEST, "bad_request"));
    assert_eq!(statements(&fx), 0);
    let (good, filtered) = list_as(&fx, REQUESTER, "?asset=host-3").await?;
    assert_eq!((good, ids_of(&filtered)?), (StatusCode::OK, vec![sid(THIRD)]));
    let (_status, foreign) = list_as(&fx, REQUESTER, "?asset=host-2").await?;
    assert!(ids_of(&foreign)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn three_pages_walk_the_callers_rows_and_a_foreign_session_id_only_positions() -> TestResult {
    let fx = fixture()?;
    (1..=FIFTH).try_for_each(|number| put(&fx, TENANT, record(number, REQUESTER)))?;
    (SIXTH..=NINTH).try_for_each(|number| put(&fx, TENANT, record(number, SECOND_REQUESTER)))?;
    let mut seen: Vec<String> = Vec::new();
    let mut query = format!("?limit={PER_PAGE}");
    for _page in 0..PAGES {
        let (status, text) = list_as(&fx, REQUESTER, &query).await?;
        assert_eq!(status, StatusCode::OK);
        seen.extend(ids_of(&text)?);
        let json: Value = serde_json::from_str(&text)?;
        if let Some(next) = json.get("next_cursor").and_then(Value::as_str) {
            assert!(next
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.' || (b'a'..=b'f').contains(&byte)));
            query = format!("?limit={PER_PAGE}&cursor={next}");
        }
    }
    assert_eq!(seen, vec![sid(FIFTH), sid(FOURTH), sid(THIRD), sid(SECOND), sid(1)]);
    let foreign = format!("?cursor={}.{}", BASE + i64::from(NINTH), sid(NINTH));
    let positioned = list_as(&fx, REQUESTER, &foreign).await?.1;
    assert_eq!(ids_of(&positioned)?, vec![sid(FIFTH), sid(FOURTH), sid(THIRD), sid(SECOND), sid(1)]);
    let bounded = list_as(&fx, REQUESTER, &format!("?cursor={}.{}", BASE + i64::from(THIRD), sid(THIRD)))
        .await?
        .1;
    assert_eq!(ids_of(&bounded)?, vec![sid(SECOND), sid(1)]);
    Ok(())
}


#[tokio::test]
async fn a_caller_without_the_permission_is_a_403_and_a_missing_token_a_401() -> TestResult {
    let fx = seeded()?;
    let (status, _text) = list_as(&fx, NOBODY, "").await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let anonymous = call(&fx.router, "GET", OPEN_PATH, None, Body::empty()).await?;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(statements(&fx), 0);
    Ok(())
}


#[tokio::test]
async fn a_hostile_or_unwritable_row_is_skipped_and_counted_never_fatal() -> TestResult {
    let fx = fixture()?;
    put(&fx, TENANT, record(1, REQUESTER))?;
    let mut far = record(SECOND, REQUESTER);
    far.live_until = HUGE;
    put(&fx, TENANT, far)?;
    let mut hostile = record(THIRD, REQUESTER);
    hostile.asset = "-x".to_owned();
    put(&fx, TENANT, hostile)?;
    let (status, text) = list_as(&fx, REQUESTER, "").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&text)?, vec![sid(1)]);
    let json: Value = serde_json::from_str(&text)?;
    assert_eq!(json.get("skipped").and_then(Value::as_u64), Some(SKIPPED_TWO));
    Ok(())
}


#[tokio::test]
async fn a_store_failure_is_a_fixed_answer_without_its_cause() -> TestResult {
    let fx = seeded()?;
    *fx.knobs.fake.fail_on.lock().map_err(|_poisoned| "fail")? = Some((remote_desktop::register::LIST_OWN_SQL, || StoreError::Duplicate {
        session_id: MARKER.to_owned(),
    }));
    let (status, text) = list_as(&fx, REQUESTER, "").await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, "internal"));
    assert!(!text.contains(MARKER));
    *fx.knobs.fake.fail_on.lock().map_err(|_poisoned| "fail")? = Some((remote_desktop::register::LIST_OWN_SQL, || {
        StoreError::Lease(alerts::error::StoreError::Busy)
    }));
    let (busy, _text) = list_as(&fx, REQUESTER, "").await?;
    assert_eq!(busy, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[tokio::test]
async fn a_row_holding_a_negative_cursor_key_stops_the_page_with_a_fixed_500() -> TestResult {
    let fx = fixture()?;
    (1..=SECOND).try_for_each(|number| put(&fx, TENANT, record(number, REQUESTER)))?;
    [-1, -i64::from(SECOND)].into_iter().try_for_each(|opened| {
        let mut negative = record(THIRD, REQUESTER);
        negative.session_id = sid(if opened == -1 { THIRD } else { FOURTH });
        negative.opened_at = opened;
        put(&fx, TENANT, negative)
    })?;
    let (status, text) = list_as(&fx, REQUESTER, "?limit=3").await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, "internal"));
    assert!(!text.contains("opened_at"));
    Ok(())
}


#[tokio::test]
async fn the_list_and_the_open_share_one_path_and_the_document_names_both() -> TestResult {
    let document = serde_json::to_string(&remote_desktop::api::rd_document())?;
    assert!(document.contains("\"get\"") && document.contains("\"post\""));
    assert!(document.contains("SessionsView"));
    Ok(())
}
