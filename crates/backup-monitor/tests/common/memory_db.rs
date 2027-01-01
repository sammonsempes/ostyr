use backup_monitor::read::LIST_SQL;
use backup_monitor::types::{Row, RowFuture};
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use std::future::ready;
use std::sync::{Mutex, MutexGuard, PoisonError};


const KEY_CELLS: usize = 3;


pub const ENDED_MICROS: &str = "1796083200000000";


#[derive(Default)]
pub struct Db {
    pub rows: Mutex<Vec<(String, Row)>>,
    pub calls: Mutex<Vec<String>>,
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


pub fn row(repository: &str, host: &str, outcome: &str) -> Row {
    [repository, host, "/srv/.ostyr-restore-canary", outcome, "", "", ENDED_MICROS, ""]
        .map(str::to_owned)
        .to_vec()
}


pub fn put(db: &Db, tenant: &str, stored: Row) {
    lock(&db.rows).push((tenant.to_owned(), stored));
}


pub fn handle(db: &Db, scope: &TenantScope, sql: &'static str, params: &[String]) -> Result<Vec<Row>, PgError> {
    let asked = params.first().ok_or_else(malformed)?;
    lock(&db.calls).push(format!("{} {asked}", tenant_of(scope)));
    (sql == LIST_SQL).then_some(()).ok_or_else(malformed)?;
    let count: usize = asked.parse().map_err(|_error| malformed())?;
    let mut found: Vec<Row> = lock(&db.rows)
        .iter()
        .filter(|(tenant, _row)| tenant == tenant_of(scope))
        .map(|(_tenant, stored)| stored.clone())
        .collect();
    found.sort_by(|left, right| left.get(..KEY_CELLS).cmp(&right.get(..KEY_CELLS)));
    found.truncate(count);
    Ok(found)
}


pub fn executor<'a>(db: &'a Db) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + Sync + 'a {
    move |scope, sql, params| -> RowFuture<'a> { Box::pin(ready(handle(db, &scope, sql, &params))) }
}
