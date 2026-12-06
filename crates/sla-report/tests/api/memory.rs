use crate::types::Calls;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use sla_report::read::{GET_SQL, LIST_SQL};
use sla_report::types::{RowsFn, RowsFuture};
use std::future::ready;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};


pub const STORED_BASE: i64 = 1_800_000_000;


#[derive(Clone)]
pub struct Stored {
    pub tenant: String,
    pub seq: i64,
    pub report_id: String,
    pub definition_id: String,
    pub start: i64,
    pub end: i64,
    pub body: String,
}


#[derive(Default)]
pub struct Db {
    pub rows: Mutex<Vec<Stored>>,
}


pub fn lock<Guarded>(mutex: &Mutex<Guarded>) -> MutexGuard<'_, Guarded> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn malformed() -> PgError {
    PgError::Server {
        code: "22P02".to_owned(),
        class: "data",
    }
}


pub fn number<Parsed: std::str::FromStr>(params: &[String], index: usize) -> Result<Parsed, PgError> {
    params.get(index).and_then(|text| text.parse().ok()).ok_or_else(malformed)
}


pub fn meta_row(stored: &Stored) -> Vec<String> {
    vec![
        stored.seq.to_string(),
        stored.report_id.clone(),
        stored.definition_id.clone(),
        stored.start.to_string(),
        stored.end.to_string(),
        (STORED_BASE + stored.seq).to_string(),
        stored.body.len().to_string(),
    ]
}


pub fn handle(db: &Db, scope: &TenantScope, sql: &'static str, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let tenant = tenant_of(scope);
    if sql == LIST_SQL {
        let before: i64 = number(params, 0)?;
        let asked: usize = number(params, 1)?;
        let mut found: Vec<Stored> = lock(&db.rows)
            .iter()
            .filter(|stored| stored.tenant == tenant && stored.seq < before)
            .cloned()
            .collect();
        found.sort_by_key(|stored| std::cmp::Reverse(stored.seq));
        Ok(found.iter().take(asked).map(meta_row).collect())
    } else if sql == GET_SQL {
        let id = params.first().ok_or_else(malformed)?;
        Ok(lock(&db.rows)
            .iter()
            .filter(|stored| stored.tenant == tenant && stored.report_id == *id)
            .map(|stored| vec![stored.body.clone()])
            .collect())
    } else {
        Err(malformed())
    }
}


pub fn memory_rows(db: &Arc<Db>, calls: &Calls) -> RowsFn {
    let held = Arc::clone(db);
    let log = Arc::clone(calls);
    Arc::new(move |scope, sql, params| -> RowsFuture {
        let kind = if sql == LIST_SQL { "list" } else { "get" };
        lock(&log).push(format!("{kind} {} {}", tenant_of(&scope), params.join("|")));
        Box::pin(ready(handle(&held, &scope, sql, &params)))
    })
}


pub fn failing_rows(failure: fn() -> PgError) -> RowsFn {
    Arc::new(move |_scope, _sql, _params| -> RowsFuture { Box::pin(ready(Err(failure()))) })
}


pub fn fixed_rows(rows: Vec<Vec<String>>) -> RowsFn {
    Arc::new(move |_scope, _sql, _params| -> RowsFuture { Box::pin(ready(Ok(rows.clone()))) })
}
