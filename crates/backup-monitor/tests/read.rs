#[path = "common/memory_db.rs"]
mod memory_db;
#[path = "common/types.rs"]
mod types;


use backup_monitor::error::ReadError;
use backup_monitor::read::{
    decode_row, known_word, list_restore_tests, optional_time, optional_word, rfc3339_of, CATEGORIES, LIST_SQL, MAX_LIST_LIMIT, MIGRATIONS,
    MIGRATION_NAMESPACE, OUTCOMES,
};
use backup_monitor::types::{Row, RowFuture};
use core_pg::scope::{tenant_scope, TenantScope};
use memory_db::{executor, lock, malformed, put, row, Db, ENDED_MICROS};
use std::future::ready;
use types::{TestError, TestResult};


const ENDED: &str = "2026-12-01T00:00:00Z";


const MARKER: &str = "SECRET-MARKER-7731";


const SNAPSHOT_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const CELL_OUTCOME: usize = 3;


const CELL_SNAPSHOT_ID: usize = 4;


const CELL_SNAPSHOT_MICROS: usize = 5;


const CELL_TESTED_MICROS: usize = 6;


const CELL_CATEGORY: usize = 7;


const THREE: usize = 3;


const TWO: usize = 2;


const MAX_TIME_TEXT: &str = "9999-12-31T23:59:59.999999Z";


const MAX_MICROS_TEXT: &str = "253402300799999999";


const MIN_MICROS_TEXT: &str = "-62167219200000000";


const BEFORE_YEAR_ZERO: &str = "-62167219200000001000";


const YEAR_10000: &str = "253402300800000000";


const I128_MAX: &str = "170141183460469231731687303715884105727";


fn scope(tenant: &str) -> Result<TenantScope, TestError> {
    Ok(tenant_scope(tenant)?)
}


fn three_rows() -> Db {
    let db = Db::default();
    put(&db, "acme", row("repo-b", "host-1", "restored"));
    put(&db, "acme", row("repo-a", "host-2", "failed"));
    put(&db, "acme", row("repo-a", "host-1", "timeout"));
    put(&db, "globex", row("repo-a", "host-0", "restored"));
    db
}


#[tokio::test]
async fn the_list_is_the_callers_tenant_in_key_order() -> TestResult {
    let db = three_rows();
    let listed = list_restore_tests(&executor(&db), &scope("acme")?, MAX_LIST_LIMIT).await?;
    let keys: Vec<(&str, &str)> = listed.items.iter().map(|item| (item.repository.as_str(), item.host.as_str())).collect();
    assert_eq!(keys, [("repo-a", "host-1"), ("repo-a", "host-2"), ("repo-b", "host-1")]);
    assert!(!listed.truncated);
    assert_eq!(lock(&db.calls).clone(), ["acme 1001"]);
    let other = list_restore_tests(&executor(&db), &scope("globex")?, 1).await?;
    assert_eq!(other.items.len(), 1);
    assert_eq!(other.items.first().map(|item| item.host.as_str()), Some("host-0"));
    Ok(())
}


#[tokio::test]
async fn a_cut_is_reported_never_silent() -> TestResult {
    let db = three_rows();
    let cut = list_restore_tests(&executor(&db), &scope("acme")?, TWO).await?;
    assert_eq!(cut.items.len(), TWO);
    assert!(cut.truncated);
    let exact = list_restore_tests(&executor(&db), &scope("acme")?, THREE).await?;
    assert_eq!(exact.items.len(), THREE);
    assert!(!exact.truncated);
    let one = list_restore_tests(&executor(&db), &scope("acme")?, 1).await?;
    assert!(one.truncated && one.items.len() == 1);
    assert_eq!(lock(&db.calls).clone(), ["acme 3", "acme 4", "acme 2"]);
    Ok(())
}


#[tokio::test]
async fn a_limit_outside_one_to_the_maximum_is_refused_before_any_statement() -> TestResult {
    let db = three_rows();
    for limit in [0, MAX_LIST_LIMIT + 1, usize::MAX - 1] {
        let refused = list_restore_tests(&executor(&db), &scope("acme")?, limit).await;
        assert!(matches!(refused, Err(ReadError::BadLimit { max: MAX_LIST_LIMIT })), "{limit}");
    }
    assert!(lock(&db.calls).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failing_store_and_a_larger_answer_than_asked_are_named() -> TestResult {
    let failing = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'_> { Box::pin(ready(Err(malformed()))) };
    let failed = list_restore_tests(&failing, &scope("acme")?, 1).await;
    assert!(matches!(failed, Err(ReadError::Store(_))));
    let flooding = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'_> {
        Box::pin(ready(Ok(vec![row("r", "h", "failed"); THREE])))
    };
    let flooded = list_restore_tests(&flooding, &scope("acme")?, 1).await;
    assert!(matches!(flooded, Err(ReadError::BadRow)));
    Ok(())
}


fn with_cell(cells: &Row, position: usize, value: &str) -> Row {
    cells
        .iter()
        .enumerate()
        .map(|(index, cell)| if index == position { value.to_owned() } else { cell.clone() })
        .collect()
}


#[test]
fn a_row_decodes_to_fixed_words_and_rfc_3339_times() -> TestResult {
    let base = row("repo-a", "host-1", "restored");
    let item = decode_row(&with_cell(
        &with_cell(&base, CELL_SNAPSHOT_ID, SNAPSHOT_ID),
        CELL_SNAPSHOT_MICROS,
        ENDED_MICROS,
    ))?;
    assert_eq!(item.outcome, "restored");
    assert_eq!(item.snapshot_id.as_deref(), Some(SNAPSHOT_ID));
    assert_eq!(item.snapshot_at.as_deref(), Some(ENDED));
    assert_eq!(item.tested_at, ENDED);
    assert_eq!(item.error_category, None);
    let failed = decode_row(&with_cell(&row("repo-a", "host-1", "run_error"), CELL_CATEGORY, "timeout"))?;
    assert_eq!(failed.error_category.as_deref(), Some("timeout"));
    assert_eq!((failed.snapshot_id, failed.snapshot_at), (None, None));
    Ok(())
}


#[test]
fn a_bad_row_is_one_fixed_error_that_never_repeats_the_cell() -> TestResult {
    let base = row("repo-a", "host-1", "restored");
    let mut cases: Vec<Row> = [CELL_OUTCOME, CELL_SNAPSHOT_MICROS, CELL_TESTED_MICROS, CELL_CATEGORY]
        .into_iter()
        .map(|position| with_cell(&base, position, MARKER))
        .collect();
    cases.push(vec![MARKER.to_owned()]);
    cases.push(Vec::new());
    for cells in cases {
        let error = decode_row(&cells).err().ok_or("a bad row was accepted")?;
        assert!(matches!(error, ReadError::BadRow));
        assert!(!format!("{error} {error:?}").contains(MARKER));
    }
    assert!(!format!("{:?}", known_word(MARKER, &OUTCOMES).err()).contains(MARKER));
    assert!(!format!("{:?}", optional_word(MARKER, &CATEGORIES).err()).contains(MARKER));
    assert!(!format!("{:?}", optional_time(MARKER).err()).contains(MARKER));
    Ok(())
}


#[test]
fn times_are_checked_and_written_as_rfc_3339() -> TestResult {
    assert_eq!(rfc3339_of("0")?, "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339_of(MAX_MICROS_TEXT)?, MAX_TIME_TEXT);
    assert_eq!(rfc3339_of(MIN_MICROS_TEXT)?, "0000-01-01T00:00:00Z");
    for refused in [
        "",
        "x",
        "1.5",
        "+",
        BEFORE_YEAR_ZERO,
        YEAR_10000,
        I128_MAX,
        "-170141183460469231731687303715884105728",
    ] {
        assert!(matches!(rfc3339_of(refused), Err(ReadError::BadRow)), "{refused}");
    }
    assert_eq!(optional_time("")?, None);
    assert_eq!(optional_time("0")?.as_deref(), Some("1970-01-01T00:00:00Z"));
    assert_eq!(optional_word("", &CATEGORIES)?, None);
    assert_eq!(optional_word("list", &CATEGORIES)?.as_deref(), Some("list"));
    Ok(())
}


#[test]
fn the_word_lists_are_the_table_checks() -> TestResult {
    let sql = MIGRATIONS.first().ok_or("no migration")?.sql;
    for (marker, words) in [("outcome IN (", OUTCOMES.as_slice()), ("category IN (", CATEGORIES.as_slice())] {
        let start = sql.find(marker).ok_or("check not found")? + marker.len();
        let listed: Vec<&str> = sql
            .get(start..)
            .and_then(|rest| rest.split(')').next())
            .ok_or("check not closed")?
            .split(',')
            .map(|word| word.trim().trim_matches('\''))
            .collect();
        assert_eq!(listed, words);
    }
    Ok(())
}


#[test]
fn the_statement_filters_by_tenant_and_follows_the_primary_key_order() -> TestResult {
    assert!(LIST_SQL.contains("FROM backup_restore_tests WHERE tenant = $1 ORDER BY repository, host, path LIMIT"));
    assert_eq!(MIGRATION_NAMESPACE, "backup");
    assert_eq!(MIGRATIONS.len(), TWO);
    Ok(())
}
