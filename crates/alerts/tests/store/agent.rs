use crate::memory::{lock, Db, Forced};
use crate::types::TestResult;
use crate::{alert, damaged, executor, good_row, sent, stored};
use alerts::error::StoreError;
use alerts::model::{Alert, AttributedAlert, DedupeInput, Page, RowExtra};
use alerts::store::{
    dedupe_doc, get_alert, get_detail, insert_alerts, insert_alerts_deduped, insert_attributed, insert_attributed_with, is_agent_id, list_alerts,
    FIRST_SQL, FOLD_COUNT_COLUMN, FOLD_SEEN_COLUMN, GET_AGENT_COLUMN, GET_SQL, INSERT_SQL, LIST_AGENT_COLUMN, MAX_AGENT_ID_BYTES,
    MAX_ALERTS_PER_INSERT, MAX_DEDUPE_ROWS_PER_TENANT, MIGRATIONS, NEXT_SQL, PLAYBOOK_FEED_SQL,
};
use alerts::types::Row;
use core_pg::migrate::check_embedded;
use core_pg::scope::tenant_scope;
use serde_json::Value;
use sha2::{Digest, Sha256};


const ID_BYTES: usize = 64;


const MIB: usize = 1_048_576;


const ALERT_COLUMNS: usize = 12;


const LIST_COLUMNS: usize = 14;


const THREE_ALERTS: u64 = 3;


const TWO_REFUSED: u64 = 2;


const SMALL_CAP: u64 = 7;


const WINDOW_MS: i64 = 4_000;


const HITS: &str = "3";


const SEEN: &str = "1800000000000000";


const HEX_LENGTH: usize = 64;


const MIGRATION_INDEX: usize = 9;


const SHARE_INDEX: usize = 10;


const CAP_INDEX: usize = 6;


const PLAN_INDEX: usize = 7;


const DEDUPE_INDEX: usize = 8;


const PUBLISHED: [(usize, &str); 5] = [
    (CAP_INDEX, "f326d49e3a5943e637278a4f4becdf808a3f487d1071f94a8480163919261326"),
    (PLAN_INDEX, "ebbcce3df3416895323b8c93b97a7ecdb2e88f53f86734b7686a4e25b6312de0"),
    (DEDUPE_INDEX, "3d7e7027d92e0221e6aecfe367774186e5b0626c3e33d921f431b512e977600b"),
    (MIGRATION_INDEX, "df3aed8c6bcd97684f6892127f8edaba1a1c9eff173eb6c4adf1422b474bcaec"),
    (SHARE_INDEX, "0cf71fe0a061a06cf0399e9cbf40f900b8deb5c8b0ae5a59907f0c198b1fd746"),
];


const FUNCTION_START: &str = "CREATE FUNCTION alerts_insert_deduped(";


fn attributed(one: Alert, agent_id: Option<&str>) -> AttributedAlert {
    AttributedAlert {
        alert: one,
        dedupe: None,
        agent_id: agent_id.map(str::to_owned),
    }
}


fn extra_of(agent_id: &str) -> RowExtra {
    RowExtra {
        agent_id: Some(agent_id.to_owned()),
        triage_status: None,
    }
}


fn agent_row(row: &Row, column: usize, agent_id: &str) -> Row {
    row.iter()
        .take(column)
        .cloned()
        .chain([agent_id.to_owned()])
        .chain(row.iter().skip(column + 1).cloned())
        .collect()
}


fn migration_sql(index: usize) -> Result<&'static str, Box<dyn std::error::Error>> {
    Ok(MIGRATIONS.get(index).ok_or("no migration")?.sql)
}


#[test]
fn an_agent_id_is_1_to_64_ascii_letters_digits_underscores_or_hyphens() -> TestResult {
    assert_eq!(MAX_AGENT_ID_BYTES, ID_BYTES);
    ["a", "Z", "0", "9", "_", "-", "-x", "pc01", "PC_01-b", &"a".repeat(ID_BYTES)]
        .iter()
        .for_each(|text| assert!(is_agent_id(text), "{text}"));
    [
        "",
        "a.b",
        "a:b",
        "a b",
        "pc01\n",
        "\npc01",
        "a\0",
        "\u{e9}",
        "\u{ff21}",
        "'; DROP TABLE alerts; --",
        "{\"agent_id\":\"x\"}",
        &"a".repeat(ID_BYTES + 1),
        &"a".repeat(MIB),
    ]
    .iter()
    .for_each(|text| assert!(!is_agent_id(text), "accepted {} bytes", text.len()));
    Ok(())
}


#[tokio::test]
async fn an_attributed_alert_comes_back_with_its_agent_from_both_pages_and_the_single_read() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let old = alert("acme", "r1", &["e1"], 1);
    let new = alert("acme", "r1", &["e2"], 1 + 1);
    let items = [attributed(old.clone(), Some("pc01")), attributed(new.clone(), Some("pc02"))];
    let report = insert_attributed(&exec, &scope, &items).await?;
    assert_eq!((report.inserted, report.agent_refused), (1 + 1, 0));
    let first = list_alerts(&exec, &scope, &Page { after: None, size: 1 }).await?;
    assert_eq!(first.alerts, std::slice::from_ref(&new));
    assert_eq!(first.agents.into_iter().collect::<Vec<_>>(), [(new.id.clone(), extra_of("pc02"))]);
    let next = list_alerts(&exec, &scope, &Page { after: first.next, size: 1 }).await?;
    assert_eq!(next.alerts, std::slice::from_ref(&old));
    assert_eq!(next.agents.into_iter().collect::<Vec<_>>(), [(old.id.clone(), extra_of("pc01"))]);
    let detail = get_detail(&exec, &scope, &old.id).await?.ok_or("none")?;
    assert_eq!((detail.alert, detail.agent_id.as_deref()), (old.clone(), Some("pc01")));
    assert_eq!(get_alert(&exec, &scope, &old.id).await?, Some(old.clone()));
    let other = tenant_scope("globex")?;
    assert!(get_detail(&exec, &other, &old.id).await?.is_none());
    assert!(list_alerts(&exec, &other, &Page { after: None, size: 1 }).await?.agents.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_alert_stored_without_an_agent_has_none() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let plain = alert("acme", "r1", &["e1"], 1);
    let deduped = alert("acme", "r1", &["e2"], 1);
    insert_alerts(&exec, &scope, std::slice::from_ref(&plain)).await?;
    let report = insert_alerts_deduped(&exec, &scope, &[(deduped.clone(), None)]).await?;
    assert_eq!((report.inserted, report.agent_refused), (1, 0));
    let page = list_alerts(&exec, &scope, &Page { after: None, size: 1 + 1 }).await?;
    assert_eq!((page.alerts.len(), page.agents.len()), (1 + 1, 0));
    for id in [plain.id, deduped.id] {
        assert_eq!(get_detail(&exec, &scope, &id).await?.ok_or("none")?.agent_id, None);
    }
    assert!(!INSERT_SQL.contains("agent_id"));
    Ok(())
}


#[tokio::test]
async fn a_refused_agent_id_keeps_its_alert_without_an_agent_and_is_counted() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let alerts = [
        alert("acme", "r1", &["e1"], 1),
        alert("acme", "r1", &["e2"], 1),
        alert("acme", "r1", &["e3"], 1),
    ];
    let [first, second, third] = alerts.clone();
    let items = [
        attributed(first, Some("pc01")),
        attributed(second, Some("pc.MARKER")),
        attributed(third, Some("pc03")),
    ];
    let report = insert_attributed(&exec, &scope, &items).await?;
    assert_eq!((report.inserted, report.agent_refused), (THREE_ALERTS, 1));
    assert_eq!(stored(&db, "acme"), alerts.len());
    let agents = [Some("pc01"), None, Some("pc03")];
    for (one, agent_id) in alerts.iter().zip(agents) {
        assert_eq!(get_detail(&exec, &scope, &one.id).await?.ok_or("none")?.agent_id.as_deref(), agent_id);
    }
    assert!(!lock(&db.params).iter().flatten().any(|param| param.contains("MARKER")));
    Ok(())
}


#[tokio::test]
async fn every_refused_agent_id_of_a_batch_is_counted_whatever_the_store_did_with_the_alert() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let items = [
        attributed(alert("acme", "r1", &["e1"], 1), Some("")),
        attributed(alert("acme", "r1", &["e2"], 1), Some(&"a".repeat(MIB))),
        attributed(alert("acme", "r1", &["e3"], 1), None),
    ];
    lock(&db.forced).push_back(Forced::Rows(vec![vec!["0".to_owned(), HITS.to_owned(), "0".to_owned()]]));
    let report = insert_attributed(&exec, &scope, &items).await?;
    assert_eq!((report.inserted, report.folded, report.agent_refused), (0, THREE_ALERTS, TWO_REFUSED));
    let sent_bytes: usize = lock(&db.params).iter().flatten().map(String::len).sum();
    assert!(sent_bytes < MIB);
    Ok(())
}


#[tokio::test]
async fn the_attributed_insert_sends_the_window_the_agent_and_the_cap() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let key = "a".repeat(HEX_LENGTH);
    let items = [AttributedAlert {
        dedupe: Some(DedupeInput {
            key: key.clone(),
            window_ms: WINDOW_MS,
        }),
        ..attributed(alert("acme", "r1", &["e1"], 1), Some("pc01"))
    }];
    insert_attributed(&exec, &scope, &items).await?;
    insert_attributed_with(&exec, &scope, &items, SMALL_CAP).await?;
    let caps: Vec<String> = lock(&db.params).iter().filter_map(|params| params.get(1).cloned()).collect();
    assert_eq!(caps, [MAX_DEDUPE_ROWS_PER_TENANT.to_string(), SMALL_CAP.to_string()]);
    let document = lock(&db.params).first().and_then(|params| params.first().cloned()).ok_or("no document")?;
    let docs: Vec<Value> = serde_json::from_str(&document)?;
    let doc = docs.first().ok_or("empty")?;
    assert_eq!(doc.get("agent_id").and_then(Value::as_str), Some("pc01"));
    assert_eq!(doc.get("dedupe_key").and_then(Value::as_str), Some(key.as_str()));
    assert!(doc.pointer("/alert/agent_id").is_none());
    let without = dedupe_doc(&alert("acme", "r1", &["e1"], 1), None, None);
    assert!(without.get("agent_id").is_some_and(Value::is_null));
    Ok(())
}


#[tokio::test]
async fn the_attributed_insert_keeps_the_bounds_of_the_deduped_one() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let one = attributed(alert("acme", "r1", &["e1"], 1), Some("pc01"));
    let many = vec![one.clone(); MAX_ALERTS_PER_INSERT + 1];
    assert!(matches!(
        insert_attributed(&exec, &scope, &many).await,
        Err(StoreError::TooManyAlerts {
            limit: MAX_ALERTS_PER_INSERT
        })
    ));
    let foreign = attributed(alert("globex", "r1", &["e1"], 1), Some("pc01"));
    assert!(matches!(
        insert_attributed(&exec, &scope, &[one.clone(), foreign]).await,
        Err(StoreError::TenantMismatch)
    ));
    let bad_key = AttributedAlert {
        dedupe: Some(DedupeInput {
            key: "short".to_owned(),
            window_ms: WINDOW_MS,
        }),
        ..one
    };
    assert!(matches!(
        insert_attributed(&exec, &scope, &[bad_key]).await,
        Err(StoreError::BadDedupeKey)
    ));
    assert_eq!(sent(&db), 0);
    Ok(())
}


#[tokio::test]
async fn the_agent_and_the_fold_are_read_from_their_own_columns() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let page = Page { after: None, size: 1 };
    assert_eq!((GET_AGENT_COLUMN, LIST_AGENT_COLUMN), (ALERT_COLUMNS, LIST_COLUMNS));
    let id = good_row().first().cloned().ok_or("no id")?;
    let folded: Row = good_row()
        .into_iter()
        .take(FOLD_COUNT_COLUMN)
        .chain([HITS.to_owned(), SEEN.to_owned(), "pc01".to_owned(), String::new()])
        .collect();
    lock(&db.forced).push_back(Forced::Rows(vec![folded]));
    let both = list_alerts(&exec, &scope, &page).await?;
    assert_eq!(both.agents.get(&id), Some(&extra_of("pc01")));
    assert_eq!(both.folds.get(&id).map(|fold| fold.hit_count.to_string()).as_deref(), Some(HITS));
    lock(&db.forced).push_back(Forced::Rows(vec![agent_row(&good_row(), LIST_AGENT_COLUMN, "pc01")]));
    let agent_only = list_alerts(&exec, &scope, &page).await?;
    assert_eq!((agent_only.agents.len(), agent_only.folds.len()), (1, 0));
    lock(&db.forced).push_back(Forced::Rows(vec![good_row().into_iter().take(LIST_AGENT_COLUMN).collect()]));
    assert!(matches!(
        list_alerts(&exec, &scope, &page).await,
        Err(StoreError::BadRow { column: LIST_AGENT_COLUMN })
    ));
    lock(&db.forced).push_back(Forced::Rows(vec![good_row().into_iter().take(GET_AGENT_COLUMN).collect()]));
    assert!(matches!(
        get_detail(&exec, &scope, &id).await,
        Err(StoreError::BadRow { column: GET_AGENT_COLUMN })
    ));
    lock(&db.forced).push_back(Forced::Rows(vec![damaged(0, "x").into_iter().take(1).collect()]));
    assert!(get_detail(&exec, &scope, &id).await.is_err());
    Ok(())
}


#[tokio::test]
async fn the_agent_of_the_extra_row_fetched_for_the_cursor_is_dropped() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let mut extra = agent_row(&good_row(), LIST_AGENT_COLUMN, "pc02");
    extra.splice(0..1, ["f".repeat(HEX_LENGTH)]);
    lock(&db.forced).push_back(Forced::Rows(vec![agent_row(&good_row(), LIST_AGENT_COLUMN, "pc01"), extra]));
    let page = list_alerts(&exec, &scope, &Page { after: None, size: 1 }).await?;
    assert!(page.next.is_some());
    assert_eq!(page.agents.into_values().collect::<Vec<_>>(), [extra_of("pc01")]);
    Ok(())
}


#[test]
fn every_read_statement_takes_the_agent_after_the_fold_and_the_feed_does_not_read_it() -> TestResult {
    assert_eq!(LIST_AGENT_COLUMN, FOLD_SEEN_COLUMN + 1);
    [FIRST_SQL, NEXT_SQL].iter().for_each(|sql| {
        assert!(sql.contains(
            "COALESCE(f.last_seen_micros::text, ''), COALESCE(a.agent_id, ''), COALESCE(t.status, '') FROM (SELECT * FROM alerts WHERE tenant = $1"
        ))
    });
    assert!(GET_SQL.contains("summary_original_bytes::text, COALESCE(agent_id, '') FROM alerts WHERE tenant = $1 AND id = $2::text"));
    assert!(!PLAYBOOK_FEED_SQL.contains("agent_id"));
    Ok(())
}


#[test]
fn the_published_migrations_of_the_insert_never_change() -> TestResult {
    PUBLISHED.iter().try_for_each(|(index, digest)| -> TestResult {
        let found = format!("{:x}", Sha256::digest(migration_sql(*index)?.as_bytes()));
        assert_eq!(found, *digest, "migration {}", index + 1);
        Ok(())
    })
}


#[test]
fn the_agent_migration_adds_a_checked_column_and_changes_only_the_insert_of_the_function() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATIONS.get(MIGRATION_INDEX).map(|entry| entry.version), Some("010_alert_agent_id"));
    let before = migration_sql(MIGRATION_INDEX - 1)?;
    let function = before
        .find(FUNCTION_START)
        .and_then(|start| before.get(start..))
        .ok_or("no function in 009")?
        .replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION")
        .replace(
            "summary_truncated, summary_original_bytes\n        )",
            "summary_truncated, summary_original_bytes, agent_id\n        )",
        )
        .replace("d.summary_original_bytes\n", "d.summary_original_bytes, item.doc ->> 'agent_id'\n");
    let column = format!(
        "ALTER TABLE alerts\n    ADD COLUMN agent_id text,\n    ADD CONSTRAINT alerts_agent_id_check CHECK (agent_id ~ '^[A-Za-z0-9_-]{{1,{MAX_AGENT_ID_BYTES}}}$') NOT VALID;\n\n"
    );
    let after = migration_sql(MIGRATION_INDEX)?;
    assert_eq!(after, format!("{column}{function}"));
    [
        "SET search_path = pg_catalog, public, pg_temp",
        "SET enable_seqscan = off",
        "SET enable_bitmapscan = off",
        "SET jit = off",
        "SET plan_cache_mode = force_generic_plan",
        "item.doc ->> 'agent_id'",
    ]
    .iter()
    .for_each(|line| assert_eq!(after.matches(line).count(), 1, "{line}"));
    assert!(!after.contains("UPDATE alerts") && !after.contains("VALIDATE CONSTRAINT") && !after.contains("{alert,agent_id}"));
    Ok(())
}
