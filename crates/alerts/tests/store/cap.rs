use crate::memory::{lock, Db, Forced};
use crate::types::TestResult;
use crate::{alert, executor, sent};
use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::model::RuleBudget;
use alerts::store::{
    cap_alert_id, check_alert, insert_alerts, rule_budget, ALERT_CAP_WINDOW_SECONDS, CAP_RULE_ID, INSERT_SQL, MAX_NEW_ALERTS_PER_RULE_WINDOW,
    MAX_RULE_ID_CHARS, MIGRATIONS, RULE_BUDGET_SQL,
};
use alerts::types::Row;
use core_pg::migrate::check_embedded;
use core_pg::scope::tenant_scope;


const CAP_ID_VECTOR: &str = "43206b0d3904b0d2d79b12b25a9532bbf8efc8b1589fd94de38532c2727b7546";


const WINDOW: u64 = 1_700_000_000_000_000;


const CAP_MIGRATION_INDEX: usize = 6;


const PLAN_MIGRATION_INDEX: usize = 7;


const PIN_LINE: &str = "SET plan_cache_mode = force_generic_plan\n";


const REFUSED: u64 = 7;


fn budget_row(window: &str, admitted: &str, refused: &str) -> Row {
    vec![window.to_owned(), admitted.to_owned(), refused.to_owned()]
}


fn cap_migration() -> Result<&'static str, Box<dyn std::error::Error>> {
    Ok(MIGRATIONS.get(CAP_MIGRATION_INDEX).ok_or("no cap migration")?.sql)
}


#[test]
fn the_cap_alert_id_is_the_published_vector_and_depends_on_rule_and_window() -> TestResult {
    assert_eq!(cap_alert_id("acme", "cert.expiry", WINDOW), CAP_ID_VECTOR);
    assert_eq!(
        cap_alert_id("acme", "cert.expiry", WINDOW),
        alert_id("acme", CAP_RULE_ID, &["cert.expiry".to_owned(), WINDOW.to_string()])
    );
    assert_ne!(cap_alert_id("acme", "cert.expiry", WINDOW + 1), CAP_ID_VECTOR);
    assert_ne!(cap_alert_id("acme", "other", WINDOW), CAP_ID_VECTOR);
    assert_ne!(cap_alert_id("globex", "cert.expiry", WINDOW), CAP_ID_VECTOR);
    Ok(())
}


#[tokio::test]
async fn a_producer_cannot_use_the_reserved_rule_and_nothing_is_sent() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let forged = alert("acme", CAP_RULE_ID, &["e1"], 1);
    assert!(matches!(check_alert(&scope, &forged), Err(StoreError::ReservedRule)));
    let honest = alert("acme", "r1", &["e1"], 1);
    let result = insert_alerts(&exec, &scope, &[honest, forged]).await;
    assert!(matches!(result, Err(StoreError::ReservedRule)));
    assert_eq!(sent(&db), 0);
    Ok(())
}


#[tokio::test]
async fn the_rule_budget_is_read_for_the_scope_tenant_and_decoded() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    assert_eq!(rule_budget(&exec, &scope, "r1").await?, None);
    lock(&db.forced).push_back(Forced::Rows(vec![budget_row("1700000000000000", "1000", &REFUSED.to_string())]));
    assert_eq!(
        rule_budget(&exec, &scope, "r1").await?,
        Some(RuleBudget {
            window_start_micros: WINDOW,
            admitted: MAX_NEW_ALERTS_PER_RULE_WINDOW,
            refused: REFUSED
        })
    );
    let statements = lock(&db.statements).clone();
    assert!(statements.iter().all(|(tenant, sql)| tenant == "acme" && *sql == RULE_BUDGET_SQL));
    assert!(RULE_BUDGET_SQL.contains("WHERE tenant = $1 AND rule_id = $2::text"));
    Ok(())
}


#[tokio::test]
async fn the_rule_budget_refuses_bad_input_and_bad_answers() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    assert!(matches!(
        rule_budget(&exec, &scope, "").await,
        Err(StoreError::FieldEmpty { field: "rule_id" })
    ));
    let long = "r".repeat(MAX_RULE_ID_CHARS + 1);
    assert!(matches!(rule_budget(&exec, &scope, &long).await, Err(StoreError::FieldTooLong { .. })));
    assert_eq!(sent(&db), 0);
    lock(&db.forced).push_back(Forced::Fail);
    assert!(matches!(rule_budget(&exec, &scope, "r1").await, Err(StoreError::Pg(_))));
    let damaged = [
        budget_row("x", "1", "1"),
        budget_row("1", "x", "1"),
        budget_row("1", "1", "x"),
        vec!["1".to_owned(), "1".to_owned()],
    ];
    for row in damaged {
        lock(&db.forced).push_back(Forced::Rows(vec![row]));
        assert!(rule_budget(&exec, &scope, "r1").await.is_err());
    }
    Ok(())
}


#[test]
fn the_cap_migration_holds_each_rust_constant_and_leaves_the_insert_alone() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATIONS.len(), PLAN_MIGRATION_INDEX + 1);
    let sql = cap_migration()?;
    assert!(sql.contains(&format!("cap CONSTANT bigint := {MAX_NEW_ALERTS_PER_RULE_WINDOW};")));
    assert!(sql.contains(&format!("window_seconds CONSTANT bigint := {ALERT_CAP_WINDOW_SECONDS};")));
    assert!(sql.contains(&format!("cap_rule CONSTANT text := '{CAP_RULE_ID}';")));
    assert!(sql.contains("CREATE TRIGGER alerts_cap BEFORE INSERT ON alerts"));
    assert!(sql.contains("FOR EACH ROW EXECUTE FUNCTION alerts_cap_enforce()"));
    assert!(sql.contains("PRIMARY KEY (tenant, rule_id)"));
    assert!(sql.contains("SET search_path = pg_catalog, public, pg_temp"));
    assert!(sql.contains("SET enable_seqscan = off") && sql.contains("SET enable_bitmapscan = off") && sql.contains("SET jit = off"));
    assert!(sql.contains("pg_trigger_depth() > 1 AND NEW.rule_id = cap_rule"));
    assert!(sql.contains("pg_advisory_xact_lock(hashtextextended('alerts_insert/' || NEW.tenant, 0))"));
    assert!(sql.contains("EXISTS (SELECT 1 FROM alerts WHERE tenant = NEW.tenant AND id = NEW.id)"));
    assert!(sql.contains("clock_timestamp()"));
    assert!(sql.contains("INSERT INTO alert_outbox (tenant, id) VALUES (NEW.tenant, cap_id)"));
    assert!(sql.contains("RETURN NULL;"));
    assert!(!sql.contains("ALTER TABLE") && !sql.contains("CREATE INDEX"));
    assert!(INSERT_SQL.contains("ON CONFLICT (tenant, id) DO NOTHING") && !INSERT_SQL.contains("alert_rule_budget"));
    Ok(())
}


#[test]
fn the_plan_migration_pins_the_lookup_plan_and_changes_nothing_else() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    let pinned = MIGRATIONS.get(PLAN_MIGRATION_INDEX).ok_or("no plan migration")?;
    assert_eq!(pinned.version, "008_alert_cap_generic_plan");
    assert!(pinned.sql.starts_with("CREATE OR REPLACE FUNCTION alerts_cap_enforce()"));
    assert_eq!(pinned.sql.matches(PIN_LINE).count(), 1);
    assert!(!pinned.sql.contains("CREATE TRIGGER") && !pinned.sql.contains("CREATE TABLE"));
    let function_start = cap_migration()?.find("CREATE FUNCTION alerts_cap_enforce()").ok_or("no function")?;
    let function_end = cap_migration()?.find("CREATE TRIGGER alerts_cap").ok_or("no trigger")?;
    let original = cap_migration()?.get(function_start..function_end).ok_or("bad cut")?.trim_end();
    let restored = pinned
        .sql
        .replacen("CREATE OR REPLACE FUNCTION", "CREATE FUNCTION", 1)
        .replacen(PIN_LINE, "", 1);
    assert_eq!(restored.trim_end(), original);
    Ok(())
}
