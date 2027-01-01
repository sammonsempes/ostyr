use crate::fixture::{alert, fixture, store, ANALYST, BASE_TIME, OTHER_TENANT, TENANT};
use crate::http::{body_json, get, login};
use crate::memory::lock;
use crate::types::TestResult;
use alerts::api::alerts_document;
use serde_json::{json, Value};


const HITS: u64 = 3;


const SEEN_MICROS: u64 = 1_800_000_000_000_000;


#[tokio::test]
async fn both_pages_and_the_single_read_show_the_agent_with_and_without_a_fold() -> TestResult {
    let fx = fixture()?;
    let folded = alert(TENANT, "r1", &["e1"], BASE_TIME);
    let plain = alert(TENANT, "r2", &["e2"], BASE_TIME + 1);
    store(&fx.db, &[folded.clone(), plain.clone()]).await?;
    lock(&fx.db.folds).insert((TENANT.to_owned(), folded.id.clone()), (HITS, SEEN_MICROS));
    lock(&fx.db.agents).insert((TENANT.to_owned(), folded.id.clone()), "pc01".to_owned());
    lock(&fx.db.agents).insert((TENANT.to_owned(), plain.id.clone()), "pc02".to_owned());
    let token = login(&fx.router, ANALYST).await?;
    let first = body_json(get(&fx.router, "/alerts?limit=1", Some(&token)).await?).await?;
    assert_eq!(first.pointer("/items/0/id"), Some(&json!(plain.id)));
    assert_eq!(first.pointer("/items/0/agent_id"), Some(&json!("pc02")));
    assert!(first.pointer("/items/0/hit_count").is_none());
    let cursor = first.get("next_cursor").and_then(Value::as_str).ok_or("no cursor")?;
    let next = body_json(get(&fx.router, &format!("/alerts?limit=1&cursor={cursor}"), Some(&token)).await?).await?;
    assert_eq!(next.pointer("/items/0/agent_id"), Some(&json!("pc01")));
    assert_eq!(next.pointer("/items/0/hit_count"), Some(&json!(HITS)));
    let detail = body_json(get(&fx.router, &format!("/alerts/{}", folded.id), Some(&token)).await?).await?;
    assert_eq!(
        (detail.get("agent_id"), detail.get("hit_count")),
        (Some(&json!("pc01")), Some(&json!(HITS)))
    );
    Ok(())
}


#[tokio::test]
async fn an_alert_without_an_agent_has_no_such_key_and_another_tenants_agent_is_never_shown() -> TestResult {
    let fx = fixture()?;
    let mine = alert(TENANT, "r1", &["e1"], BASE_TIME);
    store(&fx.db, std::slice::from_ref(&mine)).await?;
    lock(&fx.db.agents).insert((OTHER_TENANT.to_owned(), mine.id.clone()), "pc09".to_owned());
    let token = login(&fx.router, ANALYST).await?;
    let page = body_json(get(&fx.router, "/alerts", Some(&token)).await?).await?;
    assert_eq!(page.pointer("/items/0/id"), Some(&json!(mine.id)));
    assert!(page.pointer("/items/0/agent_id").is_none());
    let detail = body_json(get(&fx.router, &format!("/alerts/{}", mine.id), Some(&token)).await?).await?;
    assert_eq!(detail.get("id"), Some(&json!(mine.id)));
    assert!(detail.get("agent_id").is_none());
    Ok(())
}


#[test]
fn the_schema_names_the_agent_as_optional() -> TestResult {
    let document = serde_json::to_value(alerts_document())?;
    let view = document.pointer("/components/schemas/AlertView").ok_or("no AlertView")?;
    assert!(view.pointer("/properties/agent_id").is_some());
    let required = view.get("required").and_then(Value::as_array).ok_or("no required")?;
    assert!(required.iter().all(|name| name != "agent_id"));
    Ok(())
}
