use crate::case;
use crate::memory::{lock, Db, Forced};
use crate::types::TestResult;
use crate::{executor, force, know_alert, sent, stored_case, ALERT, NOW, OTHER_ALERT};
use cases::error::CaseStoreError;
use cases::model::{Case, Resolution};
use cases::store::{
    apply_case_action, list_links, open_or_attach, KeyedCase, APPLY_SQL, ATTACH_KEYED_SQL, INSERT_KEYED_SQL, MAX_ALERTS_PER_CASE, MAX_KEY_BYTES,
    MIGRATIONS,
};
use cases::stored::LinkPage;
use cases::transition::CaseAction;
use core_pg::scope::tenant_scope;


const KEY: &str = "hunt-entity:host:abc";


const ACTOR: &str = "hunt";


const PAGE: usize = 50;


const MIGRATION_COUNT: usize = 5;


const FOUR_STATEMENTS: usize = 4;


const ONE: i64 = 1;


const TWO: i64 = 2;


fn keyed<'a>(case: &'a Case, key: &'a str, alert_id: &'a str) -> KeyedCase<'a> {
    KeyedCase {
        case,
        key,
        alert_id,
        actor: ACTOR,
    }
}


fn no_case_row() -> Forced {
    Forced::Rows(vec![vec!["0".to_owned(), "1".to_owned(), "0".to_owned(), "0".to_owned(), "0".to_owned()]])
}


#[tokio::test]
async fn the_second_alert_joins_the_open_case_and_a_closed_case_opens_a_new_one() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    know_alert(&db, "acme", ALERT);
    know_alert(&db, "acme", OTHER_ALERT);
    let first = case("acme", "hunt-1", NOW);
    let second = case("acme", "hunt-2", NOW + ONE);
    assert!(open_or_attach(&exec, &scope, &keyed(&first, KEY, ALERT)).await?);
    assert!(!open_or_attach(&exec, &scope, &keyed(&second, KEY, OTHER_ALERT)).await?);
    assert!(stored_case(&db, "acme", "hunt-2").is_none());
    let links = list_links(&exec, &scope, "hunt-1", &LinkPage { after: None, size: PAGE }).await?;
    assert_eq!(links.alerts.len(), TWO as usize);
    apply_case_action(&exec, &scope, "hunt-1", CaseAction::Close(Some(Resolution::Benign)), "alice", NOW + TWO).await?;
    assert!(open_or_attach(&exec, &scope, &keyed(&second, KEY, OTHER_ALERT)).await?);
    assert!(stored_case(&db, "acme", "hunt-2").is_some());
    Ok(())
}


#[tokio::test]
async fn a_reopened_case_never_collides_with_the_newer_open_case() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    know_alert(&db, "acme", ALERT);
    know_alert(&db, "acme", OTHER_ALERT);
    open_or_attach(&exec, &scope, &keyed(&case("acme", "hunt-1", NOW), KEY, ALERT)).await?;
    apply_case_action(&exec, &scope, "hunt-1", CaseAction::Close(Some(Resolution::Benign)), "alice", NOW + ONE).await?;
    open_or_attach(&exec, &scope, &keyed(&case("acme", "hunt-2", NOW + ONE), KEY, OTHER_ALERT)).await?;
    apply_case_action(&exec, &scope, "hunt-1", CaseAction::Reopen, "alice", NOW + TWO).await?;
    assert!(lock(&db.open_keys)
        .get(&("acme".to_owned(), KEY.to_owned()))
        .is_some_and(|id| id == "hunt-2"));
    Ok(())
}


#[tokio::test]
async fn another_tenants_open_case_with_the_same_key_is_untouched() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    know_alert(&db, "acme", ALERT);
    know_alert(&db, "other", ALERT);
    let acme = tenant_scope("acme")?;
    let other = tenant_scope("other")?;
    assert!(open_or_attach(&exec, &acme, &keyed(&case("acme", "hunt-1", NOW), KEY, ALERT)).await?);
    assert!(open_or_attach(&exec, &other, &keyed(&case("other", "hunt-1", NOW), KEY, ALERT)).await?);
    let links = list_links(&exec, &acme, "hunt-1", &LinkPage { after: None, size: PAGE }).await?;
    assert_eq!(links.alerts.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_case_closed_between_the_statements_is_tried_once_more_then_named() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    know_alert(&db, "acme", ALERT);
    force(&db, Forced::Rows(Vec::new()));
    force(&db, no_case_row());
    assert!(open_or_attach(&exec, &scope, &keyed(&case("acme", "hunt-1", NOW), KEY, ALERT)).await?);
    assert_eq!(sent(&db), FOUR_STATEMENTS);
    force(&db, Forced::Rows(Vec::new()));
    force(&db, no_case_row());
    force(&db, Forced::Rows(Vec::new()));
    force(&db, no_case_row());
    let lost = open_or_attach(&exec, &scope, &keyed(&case("acme", "hunt-2", NOW), "hunt-entity:host:zzz", ALERT)).await;
    assert!(matches!(lost, Err(CaseStoreError::ClosedRace)));
    Ok(())
}


#[tokio::test]
async fn a_full_case_and_an_unknown_alert_are_named() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let unknown = open_or_attach(&exec, &scope, &keyed(&case("acme", "hunt-1", NOW), KEY, ALERT)).await;
    assert!(matches!(unknown, Err(CaseStoreError::AlertNotFound)));
    force(&db, Forced::Rows(Vec::new()));
    force(
        &db,
        Forced::Rows(vec![vec![
            "1".to_owned(),
            "1".to_owned(),
            "0".to_owned(),
            MAX_ALERTS_PER_CASE.to_string(),
            "0".to_owned(),
        ]]),
    );
    let full = open_or_attach(&exec, &scope, &keyed(&case("acme", "hunt-2", NOW), "hunt-entity:host:full", ALERT)).await;
    assert!(matches!(
        full,
        Err(CaseStoreError::Full {
            what: "alerts",
            limit: MAX_ALERTS_PER_CASE
        })
    ));
    Ok(())
}


#[tokio::test]
async fn an_answer_that_added_nothing_below_the_cap_is_still_attached() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    force(&db, Forced::Rows(Vec::new()));
    force(
        &db,
        Forced::Rows(vec![vec!["1".to_owned(), "1".to_owned(), "0".to_owned(), "1".to_owned(), "0".to_owned()]]),
    );
    assert!(open_or_attach(&exec, &scope, &keyed(&case("acme", "hunt-1", NOW), KEY, ALERT))
        .await
        .is_ok());
    Ok(())
}


#[tokio::test]
async fn bad_input_is_refused_before_any_statement_and_store_errors_propagate() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let mine = case("acme", "hunt-1", NOW);
    let long = "k".repeat(MAX_KEY_BYTES + 1);
    assert!(matches!(
        open_or_attach(&exec, &scope, &keyed(&mine, "", ALERT)).await,
        Err(CaseStoreError::FieldEmpty { .. })
    ));
    assert!(matches!(
        open_or_attach(&exec, &scope, &keyed(&mine, &long, ALERT)).await,
        Err(CaseStoreError::FieldTooLong { .. })
    ));
    assert!(matches!(
        open_or_attach(&exec, &scope, &keyed(&mine, KEY, "nope")).await,
        Err(CaseStoreError::BadAlertId)
    ));
    assert!(matches!(
        open_or_attach(&exec, &scope, &keyed(&case("other", "hunt-1", NOW), KEY, ALERT)).await,
        Err(CaseStoreError::TenantMismatch)
    ));
    let no_actor = KeyedCase {
        actor: "",
        ..keyed(&mine, KEY, ALERT)
    };
    assert!(open_or_attach(&exec, &scope, &no_actor).await.is_err());
    assert_eq!(sent(&db), 0);
    force(&db, Forced::Fail);
    assert!(matches!(
        open_or_attach(&exec, &scope, &keyed(&mine, KEY, ALERT)).await,
        Err(CaseStoreError::Pg(_))
    ));
    force(&db, Forced::Rows(Vec::new()));
    force(&db, Forced::Rows(Vec::new()));
    assert!(matches!(
        open_or_attach(&exec, &scope, &keyed(&mine, KEY, ALERT)).await,
        Err(CaseStoreError::BadRow { .. })
    ));
    Ok(())
}


#[test]
fn the_sql_and_the_migration_keep_one_open_case_per_key() -> TestResult {
    assert_eq!(MIGRATIONS.len(), MIGRATION_COUNT);
    let migration = MIGRATIONS.last().map_or("", |last| last.sql);
    assert!(migration.contains("CREATE UNIQUE INDEX cases_open_key ON cases (tenant, open_key) WHERE open_key IS NOT NULL"));
    assert!(migration.contains("CHECK (open_key IS NULL OR status <> 'closed')"));
    assert!(migration.contains("octet_length(origin_key) BETWEEN 1 AND 128"));
    assert!(INSERT_KEYED_SQL.contains("ON CONFLICT (tenant, open_key) WHERE open_key IS NOT NULL DO NOTHING"));
    assert!(INSERT_KEYED_SQL.contains("$1::text, doc.id"));
    assert!(ATTACH_KEYED_SQL.contains("SELECT id FROM cases WHERE tenant = $1 AND open_key = $2::text FOR SHARE"));
    assert!(ATTACH_KEYED_SQL.contains("FROM alerts WHERE tenant = $1"));
    assert!(ATTACH_KEYED_SQL.contains("FROM case_alerts\n    WHERE tenant = $1"));
    assert!(migration.contains("BEFORE UPDATE OF status ON cases FOR EACH ROW EXECUTE FUNCTION cases_clear_open_key()"));
    assert!(migration.contains("IF NEW.status = 'closed' THEN\n        NEW.open_key := NULL;"));
    assert!(migration.contains("LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS"));
    assert!(!APPLY_SQL.contains("open_key"));
    Ok(())
}
