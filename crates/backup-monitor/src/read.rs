//! The read side of the restore-test table (every platform, unlike `store`): the migrations, the list statement and the row decoding.

use crate::error::ReadError;
use crate::text::rfc3339_text;
use crate::types::{Executor, Row};
use core_pg::migrate::Migration;
use core_pg::scope::TenantScope;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;


pub const MIGRATION_NAMESPACE: &str = "backup";


pub const MIGRATIONS: [Migration; 2] = [
    Migration {
        version: "backup_0001",
        sql: include_str!("../migrations/backup_0001.sql"),
    },
    Migration {
        version: "backup_0002",
        sql: include_str!("../migrations/backup_0002.sql"),
    },
];


/// The most rows one read may return.
pub const MAX_LIST_LIMIT: usize = 1000;


const NANOS_PER_MICRO: i128 = 1000;


/// The outcome words of the table CHECK `backup_restore_tests_outcome`.
pub const OUTCOMES: [&str; 9] = [
    "restored",
    "digest_mismatch",
    "too_large",
    "not_covered",
    "no_snapshot",
    "failed",
    "timeout",
    "listing_gap",
    "run_error",
];


/// The error category words of the table CHECK `backup_restore_tests_category`.
pub const CATEGORIES: [&str; 7] = ["config", "listing", "list", "password_changed", "timeout", "failed", "invalid"];


/// Params: `$2` the row count asked for (the limit plus one); the primary key prefix is the tenant, so the order is the index order.
pub const LIST_SQL: &str = "SELECT repository, host, path, outcome, coalesce(snapshot_id, ''), coalesce(snapshot_micros::text, ''), \
tested_micros::text, coalesce(category, '') FROM backup_restore_tests WHERE tenant = $1 ORDER BY repository, host, path LIMIT $2::text::bigint";


/// One stored restore-test result; times are RFC 3339 UTC, absent values are `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RestoreTestItem {
    pub repository: String,
    pub host: String,
    pub path: String,
    pub outcome: String,
    pub snapshot_id: Option<String>,
    pub snapshot_at: Option<String>,
    pub tested_at: String,
    pub error_category: Option<String>,
}


/// At most `limit` rows in repository, host, path order; `truncated` when the table holds more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RestoreTestList {
    pub items: Vec<RestoreTestItem>,
    pub truncated: bool,
}


/// A time cell in microseconds as RFC 3339: checked conversions only, a value outside years 0 to 9999 is a bad row.
pub fn rfc3339_of(cell: &str) -> Result<String, ReadError> {
    cell.parse::<i128>()
        .ok()
        .and_then(|micros| micros.checked_mul(NANOS_PER_MICRO))
        .and_then(|nanos| OffsetDateTime::from_unix_timestamp_nanos(nanos).ok())
        .and_then(rfc3339_text)
        .ok_or(ReadError::BadRow)
}


pub fn optional_time(cell: &str) -> Result<Option<String>, ReadError> {
    if cell.is_empty() {
        Ok(None)
    } else {
        rfc3339_of(cell).map(Some)
    }
}


/// The cell when it is one of the fixed words, else a bad row: the cell is never repeated.
pub fn known_word(cell: &str, words: &[&str]) -> Result<String, ReadError> {
    words.contains(&cell).then(|| cell.to_owned()).ok_or(ReadError::BadRow)
}


pub fn optional_word(cell: &str, words: &[&str]) -> Result<Option<String>, ReadError> {
    if cell.is_empty() {
        Ok(None)
    } else {
        known_word(cell, words).map(Some)
    }
}


pub fn decode_row(row: &Row) -> Result<RestoreTestItem, ReadError> {
    match row.as_slice() {
        [repository, host, path, outcome, snapshot_id, snapshot_micros, tested_micros, category] => Ok(RestoreTestItem {
            repository: repository.clone(),
            host: host.clone(),
            path: path.clone(),
            outcome: known_word(outcome, &OUTCOMES)?,
            snapshot_id: (!snapshot_id.is_empty()).then(|| snapshot_id.clone()),
            snapshot_at: optional_time(snapshot_micros)?,
            tested_at: rfc3339_of(tested_micros)?,
            error_category: optional_word(category, &CATEGORIES)?,
        }),
        _ => Err(ReadError::BadRow),
    }
}


/// The tenant's first `limit` (1 to `MAX_LIST_LIMIT`) rows: one more is fetched so a cut is reported, never silent.
pub async fn list_restore_tests(exec: Executor<'_, '_>, scope: &TenantScope, limit: usize) -> Result<RestoreTestList, ReadError> {
    (1..=MAX_LIST_LIMIT)
        .contains(&limit)
        .then_some(())
        .ok_or(ReadError::BadLimit { max: MAX_LIST_LIMIT })?;
    let asked = limit + 1;
    let rows = exec(scope.clone(), LIST_SQL, vec![asked.to_string()]).await.map_err(ReadError::Store)?;
    (rows.len() <= asked).then_some(()).ok_or(ReadError::BadRow)?;
    let truncated = rows.len() > limit;
    let items = rows.iter().take(limit).map(decode_row).collect::<Result<Vec<_>, _>>()?;
    Ok(RestoreTestList { items, truncated })
}
