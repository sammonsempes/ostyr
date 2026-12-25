use crate::memory::{lock, Db, Forced};
use crate::types::TestResult;
use crate::{alert, executor, sent};
use alerts::error::StoreError;
use alerts::model::{DedupeInput, DedupeReport};
use alerts::store::{
    check_dedupe, dedupe_doc, insert_alerts_deduped, insert_alerts_deduped_with, is_dedupe_key, DEDUPE_SQL, MAX_ALERTS_PER_INSERT, MAX_BIGINT,
    MAX_DEDUPE_ROWS_PER_TENANT, MAX_DEDUPE_WINDOW_MS, MIGRATIONS, MIN_DEDUPE_WINDOW_MS,
};
use alerts::types::Row;
use core_pg::scope::tenant_scope;
use serde_json::Value;


const WINDOW_MICROS: i64 = 4_000_000;


const ONE_SECOND_MS: i64 = 1_000;


const ONE_DAY_MS: i64 = 86_400_000;


const DEFAULT_CAP: u64 = 10_000;


const PARAM_COUNT: usize = 2;


const DOC_COUNT: usize = 2;


const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const WINDOW_MS: i64 = 4_000;


const DEDUPE_MIGRATION_INDEX: usize = 8;


const SMALL_CAP: u64 = 2;


const TWO_ALERTS: u64 = 2;


const THREE: u64 = 3;


const FIVE: u64 = 5;


const ABSURD_EVENT_COUNT: usize = 1_000;


fn input(window_ms: i64) -> DedupeInput {
    DedupeInput {
        key: KEY.to_owned(),
        window_ms,
    }
}


fn answer(inserted: &str, folded: &str, uncapped: &str) -> Row {
    vec![inserted.to_owned(), folded.to_owned(), uncapped.to_owned()]
}


fn migration() -> Result<&'static str, Box<dyn std::error::Error>> {
    Ok(MIGRATIONS.get(DEDUPE_MIGRATION_INDEX).ok_or("no dedupe migration")?.sql)
}


#[test]
fn a_dedupe_key_is_exactly_64_lowercase_hex_characters() -> TestResult {
    assert!(is_dedupe_key(KEY));
    assert!(!is_dedupe_key(""));
    assert!(!is_dedupe_key(&KEY.to_uppercase()));
    assert!(!is_dedupe_key(&KEY.chars().take(KEY.len() - 1).collect::<String>()));
    assert!(!is_dedupe_key(&format!("{KEY}a")));
    assert!(!is_dedupe_key(&KEY.replace('0', "g")));
    assert!(!is_dedupe_key(&KEY.replace('0', "\0")));
    assert!(is_dedupe_key(&"a".repeat(KEY.len())) && is_dedupe_key(&"f".repeat(KEY.len())) && is_dedupe_key(&"9".repeat(KEY.len())));
    assert!(!is_dedupe_key(&"g".repeat(KEY.len())) && !is_dedupe_key(&"/".repeat(KEY.len())) && !is_dedupe_key(&":".repeat(KEY.len())));
    assert!(!is_dedupe_key(&"`".repeat(KEY.len())));
    Ok(())
}


#[test]
fn a_window_is_one_second_to_one_day_and_a_bad_key_is_refused_first() -> TestResult {
    assert_eq!((MIN_DEDUPE_WINDOW_MS, MAX_DEDUPE_WINDOW_MS), (ONE_SECOND_MS, ONE_DAY_MS));
    assert!(check_dedupe(&input(MIN_DEDUPE_WINDOW_MS)).is_ok());
    assert!(check_dedupe(&input(MAX_DEDUPE_WINDOW_MS)).is_ok());
    [0, MIN_DEDUPE_WINDOW_MS - 1, MAX_DEDUPE_WINDOW_MS + 1, -1, i64::MIN, i64::MAX]
        .iter()
        .try_for_each(|window_ms| match check_dedupe(&input(*window_ms)) {
            Err(StoreError::BadDedupeWindow { min_ms, max_ms }) => {
                assert_eq!((min_ms, max_ms), (MIN_DEDUPE_WINDOW_MS, MAX_DEDUPE_WINDOW_MS));
                Ok(())
            }
            other => Err(format!("window {window_ms}: {other:?}")),
        })?;
    let bad = DedupeInput {
        key: "nope".to_owned(),
        window_ms: 0,
    };
    assert!(matches!(check_dedupe(&bad), Err(StoreError::BadDedupeKey)));
    Ok(())
}


#[test]
fn the_document_carries_the_alert_the_key_and_the_window_in_microseconds() -> TestResult {
    let first = alert("acme", "r1", &["e1"], 1);
    let with = dedupe_doc(&first, Some(&input(WINDOW_MS)), None);
    assert_eq!(with.get("dedupe_key").and_then(Value::as_str), Some(KEY));
    assert_eq!(with.get("window_micros").and_then(Value::as_i64), Some(WINDOW_MICROS));
    assert_eq!(with.pointer("/alert/id").and_then(Value::as_str), Some(first.id.as_str()));
    let without = dedupe_doc(&first, None, None);
    assert!(without.get("dedupe_key").is_some_and(Value::is_null) && without.get("window_micros").is_some_and(Value::is_null));
    Ok(())
}


#[tokio::test]
async fn a_deduped_insert_sends_one_statement_with_the_documents_and_the_cap() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let items = vec![
        (alert("acme", "r1", &["e1"], 1), Some(input(WINDOW_MS))),
        (alert("acme", "r1", &["e2"], 1), None),
    ];
    lock(&db.forced).push_back(Forced::Rows(vec![answer("2", "0", "0")]));
    assert_eq!(
        insert_alerts_deduped(&exec, &scope, &items).await?,
        DedupeReport {
            inserted: TWO_ALERTS,
            folded: 0,
            uncapped: 0,
            agent_refused: 0
        }
    );
    assert_eq!(sent(&db), 1);
    assert_eq!(
        lock(&db.statements).first().map(|(tenant, sql)| (tenant.as_str(), *sql)),
        Some(("acme", DEDUPE_SQL))
    );
    let params = lock(&db.params).first().cloned().ok_or("no params")?;
    assert_eq!(params.len(), PARAM_COUNT);
    assert_eq!(params.get(1).map(String::as_str), Some(MAX_DEDUPE_ROWS_PER_TENANT.to_string().as_str()));
    let docs: Vec<Value> = serde_json::from_str(params.first().ok_or("no document")?)?;
    assert_eq!(docs.len(), DOC_COUNT);
    assert_eq!(docs.first().and_then(|doc| doc.get("dedupe_key")).and_then(Value::as_str), Some(KEY));
    assert!(docs.get(1).and_then(|doc| doc.get("dedupe_key")).is_some_and(Value::is_null));
    Ok(())
}


#[tokio::test]
async fn the_injected_row_cap_is_sent_and_clamped_to_a_bigint() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let items = vec![(alert("acme", "r1", &["e1"], 1), Some(input(WINDOW_MS)))];
    lock(&db.forced).push_back(Forced::Rows(vec![answer("0", "1", "0")]));
    lock(&db.forced).push_back(Forced::Rows(vec![answer("1", "0", &THREE.to_string())]));
    let folded = insert_alerts_deduped_with(&exec, &scope, &items, SMALL_CAP).await?;
    assert_eq!((folded.inserted, folded.folded, folded.uncapped), (0, 1, 0));
    let uncapped = insert_alerts_deduped_with(&exec, &scope, &items, u64::MAX).await?;
    assert_eq!((uncapped.inserted, uncapped.folded, uncapped.uncapped), (1, 0, THREE));
    let sent_caps: Vec<String> = lock(&db.params).iter().filter_map(|params| params.get(1).cloned()).collect();
    assert_eq!(sent_caps, vec![SMALL_CAP.to_string(), MAX_BIGINT.to_string()]);
    Ok(())
}


#[tokio::test]
async fn each_column_of_the_answer_is_read_from_its_own_position() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let items = vec![(alert("acme", "r1", &["e1"], 1), Some(input(WINDOW_MS)))];
    lock(&db.forced).push_back(Forced::Rows(vec![answer("1", &FIVE.to_string(), &THREE.to_string())]));
    assert_eq!(
        insert_alerts_deduped(&exec, &scope, &items).await?,
        DedupeReport {
            inserted: 1,
            folded: FIVE,
            uncapped: THREE,
            agent_refused: 0
        }
    );
    Ok(())
}


#[tokio::test]
async fn a_damaged_answer_and_a_failing_store_are_errors() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let items = vec![(alert("acme", "r1", &["e1"], 1), Some(input(WINDOW_MS)))];
    let damaged = vec![
        answer("x", "1", "1"),
        answer("1", "x", "1"),
        answer("1", "1", "x"),
        vec!["1".to_owned(), "1".to_owned()],
    ];
    for row in damaged {
        lock(&db.forced).push_back(Forced::Rows(vec![row]));
        assert!(insert_alerts_deduped(&exec, &scope, &items).await.is_err());
    }
    lock(&db.forced).push_back(Forced::Rows(Vec::new()));
    assert!(matches!(
        insert_alerts_deduped(&exec, &scope, &items).await,
        Err(StoreError::BadRow { column: 0 })
    ));
    lock(&db.forced).push_back(Forced::Fail);
    assert!(matches!(insert_alerts_deduped(&exec, &scope, &items).await, Err(StoreError::Pg(_))));
    Ok(())
}


#[tokio::test]
async fn bounds_are_refused_before_any_statement_is_sent() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let first = alert("acme", "r1", &["e1"], 1);
    let many: Vec<_> = (0..=MAX_ALERTS_PER_INSERT).map(|_| (first.clone(), None)).collect();
    assert!(matches!(
        insert_alerts_deduped(&exec, &scope, &many).await,
        Err(StoreError::TooManyAlerts {
            limit: MAX_ALERTS_PER_INSERT
        })
    ));
    let at_limit: Vec<_> = (0..MAX_ALERTS_PER_INSERT).map(|_| (first.clone(), None)).collect();
    lock(&db.forced).push_back(Forced::Rows(vec![answer("1", "0", "0")]));
    assert_eq!(insert_alerts_deduped(&exec, &scope, &at_limit).await?.inserted, 1);
    let sent_before = sent(&db);
    assert_eq!(insert_alerts_deduped(&exec, &scope, &[]).await?, DedupeReport::default());
    let bad_key = vec![(
        first.clone(),
        Some(DedupeInput {
            key: "k".repeat(ABSURD_EVENT_COUNT),
            window_ms: WINDOW_MS,
        }),
    )];
    assert!(matches!(
        insert_alerts_deduped(&exec, &scope, &bad_key).await,
        Err(StoreError::BadDedupeKey)
    ));
    let bad_window = vec![(first.clone(), Some(input(0)))];
    assert!(matches!(
        insert_alerts_deduped(&exec, &scope, &bad_window).await,
        Err(StoreError::BadDedupeWindow { .. })
    ));
    let foreign = vec![(alert("globex", "r1", &["e1"], 1), None)];
    assert!(matches!(
        insert_alerts_deduped(&exec, &scope, &foreign).await,
        Err(StoreError::TenantMismatch)
    ));
    let mut forged = first.clone();
    forged.id = "0".repeat(KEY.len());
    assert!(matches!(
        insert_alerts_deduped(&exec, &scope, &[(forged, Some(input(WINDOW_MS)))]).await,
        Err(StoreError::IdMismatch)
    ));
    assert_eq!(sent(&db), sent_before);
    Ok(())
}


#[test]
fn the_migration_pins_the_lock_the_settings_and_the_tables() -> TestResult {
    let sql = migration()?;
    assert_eq!(
        MIGRATIONS.get(DEDUPE_MIGRATION_INDEX).map(|entry| entry.version),
        Some("009_alert_dedupe")
    );
    assert!(sql.contains("PRIMARY KEY (tenant, rule_id, key_digest)"));
    assert!(
        sql.contains("PRIMARY KEY (tenant, alert_id)")
            && sql.contains("FOREIGN KEY (tenant, alert_id) REFERENCES alerts (tenant, id) ON DELETE CASCADE")
    );
    assert!(sql.contains("pg_advisory_xact_lock(hashtextextended('alerts_insert/' || p_tenant, 0))"));
    assert!(sql.contains("SET plan_cache_mode = force_generic_plan") && sql.contains("SET enable_seqscan = off") && sql.contains("SET jit = off"));
    assert!(sql.contains("SET search_path = pg_catalog, public, pg_temp") && sql.contains("clock_timestamp()"));
    assert!(sql.contains("status IN ('closed', 'false_positive')") && sql.contains("VALUES (p_tenant, existing.alert_id, 2, now_micros)"));
    assert!(sql.contains("RETURNING id INTO written_id") && !sql.contains("SECURITY DEFINER") && !sql.contains("GRANT"));
    assert!(DEDUPE_SQL.contains("alerts_insert_deduped($1::text, $2::text::jsonb, $3::text::bigint)"));
    assert_eq!(MAX_DEDUPE_ROWS_PER_TENANT, DEFAULT_CAP);
    Ok(())
}
