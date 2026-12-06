//! Reads of the stored reports: two statements, the tenant bound as `$1` by the executor, every column read as text.

use crate::error::StoreError;
use crate::model::{ListPage, ReportMeta};
use crate::schedule::id_ok;
use crate::types::RowsFn;
use core_pg::scope::TenantScope;


/// Params: `$2` the cursor (rows older than it), `$3` the row count asked for.
pub const LIST_SQL: &str = "SELECT seq::text, report_id, definition_id, period_start::text, period_end::text, \
extract(epoch from stored_at)::bigint::text, octet_length(body)::text FROM sla_report \
WHERE tenant = $1 AND seq < $2::text::bigint ORDER BY sla_report.seq DESC LIMIT $3::text::bigint";


/// Params: `$2` the report id.
pub const GET_SQL: &str = "SELECT body FROM sla_report WHERE tenant = $1 AND report_id = $2";


pub const MAX_REPORT_ID_BYTES: usize = 81;


pub const STAMP_CHARS: usize = 16;


pub const STAMP_T_AT: usize = 8;


pub const STAMP_Z_AT: usize = 15;


pub const ID_SEPARATOR: char = '_';


/// `YYYYMMDDTHHMMSSZ`, the period stamp of `run::period_stamp`.
pub fn stamp_ok(stamp: &str) -> bool {
    stamp.len() == STAMP_CHARS
        && stamp.char_indices().all(|(index, character)| match index {
            STAMP_T_AT => character == 'T',
            STAMP_Z_AT => character == 'Z',
            _ => character.is_ascii_digit(),
        })
}


/// A stored id is a definition id (`id_ok`), `_` and the 16-character stamp, at most 81 bytes.
pub fn report_id_ok(id: &str) -> bool {
    id.len() <= MAX_REPORT_ID_BYTES
        && id.is_ascii()
        && id
            .len()
            .checked_sub(STAMP_CHARS + 1)
            .and_then(|at| id.split_at_checked(at))
            .is_some_and(|(head, tail)| id_ok(head) && tail.strip_prefix(ID_SEPARATOR).is_some_and(stamp_ok))
}


pub fn decode_meta(row: &[String]) -> Result<ReportMeta, StoreError> {
    match row {
        [seq, report_id, definition_id, start, end, stored, bytes] => Ok(ReportMeta {
            seq: seq.parse().map_err(|_error| StoreError::BadRow)?,
            report_id: report_id.clone(),
            definition_id: definition_id.clone(),
            period_start: start.parse().map_err(|_error| StoreError::BadRow)?,
            period_end: end.parse().map_err(|_error| StoreError::BadRow)?,
            stored_at: stored.parse().map_err(|_error| StoreError::BadRow)?,
            bytes: bytes.parse().map_err(|_error| StoreError::BadRow)?,
        }),
        _ => Err(StoreError::BadRow),
    }
}


/// Newest first, rows with `seq` below `before`, at most `limit`; one more row is asked for to know whether a next page exists.
pub async fn list_reports(rows: &RowsFn, scope: &TenantScope, before: i64, limit: usize) -> Result<ListPage, StoreError> {
    let asked = limit.saturating_add(1);
    let found = rows(scope.clone(), LIST_SQL, vec![before.to_string(), asked.to_string()])
        .await
        .map_err(|error| crate::session::failed(&error))?;
    (found.len() <= asked).then_some(()).ok_or(StoreError::BadRow)?;
    let more = found.len() > limit;
    let items = found
        .iter()
        .take(limit)
        .map(|row| decode_meta(row))
        .collect::<Result<Vec<ReportMeta>, StoreError>>()?;
    let next = items.last().filter(|_| more).map(|last| last.seq);
    Ok(ListPage { items, next })
}


/// The stored body of one report of the tenant; another tenant's id and an unknown id are both `None`.
pub async fn get_body(rows: &RowsFn, scope: &TenantScope, id: &str) -> Result<Option<String>, StoreError> {
    let found = rows(scope.clone(), GET_SQL, vec![id.to_owned()])
        .await
        .map_err(|error| crate::session::failed(&error))?;
    match found.as_slice() {
        [] => Ok(None),
        [row] => match row.as_slice() {
            [body] => Ok(Some(body.clone())),
            _ => Err(StoreError::BadRow),
        },
        _ => Err(StoreError::BadRow),
    }
}
