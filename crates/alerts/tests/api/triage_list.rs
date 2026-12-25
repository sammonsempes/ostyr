use crate::fixture::{alert, fixture, store, Fixture, ANALYST, BASE_TIME, OTHER_TENANT, READER, TENANT};
use crate::http::{body_json, call, get, login};
use crate::memory::lock;
use crate::types::{TestError, TestResult};
use alerts::api::alerts_document;
use alerts::model::Alert;
use axum::body::Body;
use axum::http::StatusCode;
use core_api::model::Limits;
use serde_json::{json, Value};
use std::sync::Arc;


const FIFTY: u64 = 50;


const WIDE_RATE: u32 = 1_000;


const STATES: [Option<&str>; 4] = [Some("acknowledged"), None, Some("closed"), Some("false_positive")];


const WRITTEN_VERSION: i64 = 1;


async fn triage(fx: &Fixture, token: &str, id: &str, body: &Value) -> TestResult {
    let response = call(
        &fx.router,
        "POST",
        &format!("/alerts/{id}/triage"),
        Some(token),
        Body::from(body.to_string()),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}


async fn read(fx: &Fixture, token: &str, path: &str) -> Result<Value, TestError> {
    body_json(get(&fx.router, path, Some(token)).await?).await
}


fn items(page: &Value) -> Result<&Vec<Value>, TestError> {
    Ok(page.get("items").and_then(Value::as_array).ok_or("no items")?)
}


#[tokio::test]
async fn the_list_and_the_detail_agree_on_every_field_for_fifty_alerts_of_each_state() -> TestResult {
    let fx = fixture()?;
    let limits = Limits {
        rate_max_requests: WIDE_RATE,
        ..**fx.state.limits.load()
    };
    fx.state.limits.store(Arc::new(limits));
    let batch: Vec<Alert> = (0..FIFTY)
        .map(|index| alert(TENANT, &format!("r{index}"), &["e"], BASE_TIME + index))
        .collect();
    store(&fx.db, &batch).await?;
    let token = login(&fx.router, ANALYST).await?;
    for (one, status) in batch.iter().zip(STATES.iter().cycle()) {
        if let Some(word) = status {
            let row = ((*word).to_owned(), "ana".to_owned(), "seen".to_owned(), BASE_TIME, WRITTEN_VERSION);
            lock(&fx.db.triage).insert((TENANT.to_owned(), one.id.clone()), row);
        }
    }
    let page = read(&fx, &token, "/alerts?limit=50").await?;
    assert_eq!(items(&page)?.len(), batch.len());
    for ((item, one), status) in items(&page)?.iter().rev().zip(&batch).zip(STATES.iter().cycle()) {
        assert_eq!(item.get("id"), Some(&json!(one.id)));
        assert_eq!(item.get("triage_status"), status.map(|word| json!(word)).as_ref());
        let mut detail = read(&fx, &token, &format!("/alerts/{}", one.id)).await?;
        let judged = detail.as_object_mut().and_then(|fields| fields.remove("triage")).ok_or("no triage")?;
        assert_eq!(judged.get("status"), item.get("triage_status"));
        assert_eq!(&detail, item);
    }
    Ok(())
}


#[tokio::test]
async fn a_state_changed_between_two_pages_moves_no_alert_and_the_next_read_shows_it() -> TestResult {
    let fx = fixture()?;
    let batch: Vec<Alert> = STATES
        .iter()
        .zip(0..)
        .map(|(_state, index)| alert(TENANT, &format!("r{index}"), &["e"], BASE_TIME + index))
        .collect();
    store(&fx.db, &batch).await?;
    let token = login(&fx.router, ANALYST).await?;
    let first = read(&fx, &token, "/alerts?limit=2").await?;
    let cursor = first.get("next_cursor").and_then(Value::as_str).ok_or("no cursor")?;
    for one in &batch {
        triage(&fx, &token, &one.id, &json!({"status": "closed"})).await?;
    }
    let second = read(&fx, &token, &format!("/alerts?limit=2&cursor={cursor}")).await?;
    let again = read(&fx, &token, "/alerts?limit=2").await?;
    let seen: Vec<Option<&Value>> = items(&first)?.iter().chain(items(&second)?).rev().map(|item| item.get("id")).collect();
    assert_eq!(
        seen,
        batch
            .iter()
            .map(|one| json!(one.id))
            .collect::<Vec<_>>()
            .iter()
            .map(Some)
            .collect::<Vec<_>>()
    );
    assert!(items(&first)?.iter().all(|item| item.get("triage_status").is_none()));
    assert!(items(&second)?
        .iter()
        .chain(items(&again)?)
        .all(|item| item.get("triage_status") == Some(&json!("closed"))));
    assert_eq!(again.get("next_cursor"), first.get("next_cursor"));
    Ok(())
}


#[tokio::test]
async fn a_reader_without_the_right_and_another_tenants_state_show_nothing() -> TestResult {
    let fx = fixture()?;
    let mine = alert(TENANT, "r1", &["e1"], BASE_TIME);
    store(&fx.db, std::slice::from_ref(&mine)).await?;
    let foreign = ("closed".to_owned(), "eve".to_owned(), String::new(), BASE_TIME, WRITTEN_VERSION);
    lock(&fx.db.triage).insert((OTHER_TENANT.to_owned(), mine.id.clone()), foreign);
    let token = login(&fx.router, ANALYST).await?;
    let page = read(&fx, &token, "/alerts").await?;
    assert_eq!(page.pointer("/items/0/id"), Some(&json!(mine.id)));
    assert!(!page.to_string().contains("triage_status"));
    triage(&fx, &token, &mine.id, &json!({"status": "acknowledged"})).await?;
    let reader = login(&fx.router, READER).await?;
    for (caller, status) in [(Some(reader.as_str()), StatusCode::FORBIDDEN), (None, StatusCode::UNAUTHORIZED)] {
        let refused = get(&fx.router, "/alerts", caller).await?;
        assert_eq!(refused.status(), status);
        assert!(!body_json(refused).await?.to_string().contains("acknowledged"));
    }
    Ok(())
}


#[test]
fn the_schema_names_the_state_as_optional() -> TestResult {
    let document = serde_json::to_value(alerts_document())?;
    let view = document.pointer("/components/schemas/AlertView").ok_or("no AlertView")?;
    assert!(view.pointer("/properties/triage_status").is_some());
    let required = view.get("required").and_then(Value::as_array).ok_or("no required")?;
    assert!(required.iter().all(|name| name != "triage_status"));
    Ok(())
}
