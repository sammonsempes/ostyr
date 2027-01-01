use crate::fixture::{alert, fixture, store, ANALYST, BASE_TIME, OTHER_TENANT, TENANT};
use crate::http::{body_json, get, login};
use crate::memory::lock;
use crate::types::TestResult;
use alerts::api::{alerts_document, created_time};
use serde::Deserialize;
use serde_json::{json, Value};


const HITS: u64 = 3;


const ONE_SECOND_MICROS: u64 = 1_000_000;


const SEEN_MICROS: u64 = 1_800_000_000_000_000;


const OTHER_HITS: u64 = 9;


const EARLY_HITS: u64 = 2;


const LATE_HITS: u64 = 4;


const SECONDS_OFFSETS: [u64; 4] = [0, 1, 2, 3];


const FOLD_HITS: [Option<u64>; 4] = [Some(EARLY_HITS), None, Some(LATE_HITS), None];


#[derive(Deserialize)]
pub struct OldView {
    pub id: String,
    pub rule_id: String,
}


#[derive(Deserialize)]
pub struct OldPage {
    pub items: Vec<OldView>,
}


pub fn field<'a>(item: &'a Value, name: &str) -> Option<&'a Value> {
    item.get(name)
}


#[tokio::test]
async fn a_folded_alert_shows_its_count_and_last_seen_and_an_unfolded_one_shows_neither_key() -> TestResult {
    let fx = fixture()?;
    let folded = alert(TENANT, "r1", &["e1"], BASE_TIME);
    let plain = alert(TENANT, "r2", &["e2"], BASE_TIME + ONE_SECOND_MICROS);
    store(&fx.db, &[folded.clone(), plain.clone()]).await?;
    lock(&fx.db.folds).insert((TENANT.to_owned(), folded.id.clone()), (HITS, SEEN_MICROS));
    let token = login(&fx.router, ANALYST).await?;
    let page = body_json(get(&fx.router, "/alerts", Some(&token)).await?).await?;
    let items = page.get("items").and_then(Value::as_array).ok_or("no items")?;
    let (first, second) = (items.first().ok_or("empty")?, items.get(1).ok_or("one")?);
    assert_eq!(field(first, "id"), Some(&json!(plain.id)));
    assert!(field(first, "hit_count").is_none() && field(first, "last_seen").is_none());
    assert_eq!(field(second, "hit_count"), Some(&json!(HITS)));
    assert_eq!(field(second, "last_seen"), Some(&json!(created_time(SEEN_MICROS)?)));
    let detail = body_json(get(&fx.router, &format!("/alerts/{}", folded.id), Some(&token)).await?).await?;
    assert_eq!(field(&detail, "hit_count"), Some(&json!(HITS)));
    assert_eq!(field(&detail, "last_seen"), Some(&json!(created_time(SEEN_MICROS)?)));
    let bare = body_json(get(&fx.router, &format!("/alerts/{}", plain.id), Some(&token)).await?).await?;
    assert!(field(&bare, "hit_count").is_none() && field(&bare, "last_seen").is_none());
    assert!(!bare.to_string().contains("hit_count") && !bare.to_string().contains("last_seen"));
    Ok(())
}


#[tokio::test]
async fn another_tenants_fold_with_the_same_alert_id_is_never_shown() -> TestResult {
    let fx = fixture()?;
    let mine = alert(TENANT, "r1", &["e1"], BASE_TIME);
    store(&fx.db, std::slice::from_ref(&mine)).await?;
    lock(&fx.db.folds).insert((OTHER_TENANT.to_owned(), mine.id.clone()), (OTHER_HITS, SEEN_MICROS));
    let token = login(&fx.router, ANALYST).await?;
    let page = body_json(get(&fx.router, "/alerts", Some(&token)).await?).await?;
    assert!(!page.to_string().contains("hit_count"));
    let detail = body_json(get(&fx.router, &format!("/alerts/{}", mine.id), Some(&token)).await?).await?;
    assert!(!detail.to_string().contains("hit_count"));
    Ok(())
}


#[tokio::test]
async fn the_new_json_still_parses_into_a_struct_without_the_new_fields() -> TestResult {
    let fx = fixture()?;
    let folded = alert(TENANT, "r1", &["e1"], BASE_TIME);
    store(&fx.db, std::slice::from_ref(&folded)).await?;
    lock(&fx.db.folds).insert((TENANT.to_owned(), folded.id.clone()), (HITS, SEEN_MICROS));
    let token = login(&fx.router, ANALYST).await?;
    let response = get(&fx.router, "/alerts", Some(&token)).await?;
    let bytes = axum::body::to_bytes(response.into_body(), crate::http::BODY_READ_LIMIT).await?;
    let old: OldPage = serde_json::from_slice(&bytes)?;
    let first = old.items.first().ok_or("empty")?;
    assert_eq!((first.id.as_str(), first.rule_id.as_str()), (folded.id.as_str(), "r1"));
    Ok(())
}


#[tokio::test]
async fn the_cursor_pages_across_folded_and_unfolded_alerts_and_no_fold_leaks_past_a_page() -> TestResult {
    let fx = fixture()?;
    let alerts: Vec<_> = SECONDS_OFFSETS
        .iter()
        .map(|offset| alert(TENANT, &format!("r{offset}"), &["e"], BASE_TIME + offset * ONE_SECOND_MICROS))
        .collect();
    store(&fx.db, &alerts).await?;
    alerts
        .iter()
        .zip(FOLD_HITS)
        .filter_map(|(one, hits)| hits.map(|count| (one, count)))
        .for_each(|(one, count)| {
            lock(&fx.db.folds).insert((TENANT.to_owned(), one.id.clone()), (count, SEEN_MICROS));
        });
    let token = login(&fx.router, ANALYST).await?;
    let first = body_json(get(&fx.router, "/alerts?limit=2", Some(&token)).await?).await?;
    let cursor = first.get("next_cursor").and_then(Value::as_str).ok_or("no cursor")?.to_owned();
    let second = body_json(get(&fx.router, &format!("/alerts?limit=2&cursor={cursor}"), Some(&token)).await?).await?;
    let counts: Vec<Option<u64>> = [&first, &second]
        .iter()
        .flat_map(|page| page.get("items").and_then(Value::as_array).into_iter().flatten())
        .map(|item| item.get("hit_count").and_then(Value::as_u64))
        .collect();
    assert_eq!(counts, [None, Some(LATE_HITS), None, Some(EARLY_HITS)]);
    Ok(())
}


#[tokio::test]
async fn the_schema_names_both_new_fields_as_optional() -> TestResult {
    let document = serde_json::to_value(alerts_document())?;
    let view = document.pointer("/components/schemas/AlertView").ok_or("no AlertView")?;
    let properties = view.get("properties").ok_or("no properties")?;
    assert!(properties.get("hit_count").is_some() && properties.get("last_seen").is_some());
    let required = view.get("required").and_then(Value::as_array).ok_or("no required")?;
    assert!(required.iter().all(|name| name != "hit_count" && name != "last_seen"));
    Ok(())
}


#[tokio::test]
async fn a_last_seen_the_calendar_cannot_hold_is_the_generic_500() -> TestResult {
    let fx = fixture()?;
    let one = alert(TENANT, "r1", &["e1"], BASE_TIME);
    store(&fx.db, std::slice::from_ref(&one)).await?;
    lock(&fx.db.folds).insert((TENANT.to_owned(), one.id.clone()), (HITS, i64::MAX as u64));
    let token = login(&fx.router, ANALYST).await?;
    let response = get(&fx.router, &format!("/alerts/{}", one.id), Some(&token)).await?;
    assert_eq!(response.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}
