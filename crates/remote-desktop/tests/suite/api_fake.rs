use crate::register_fake::{execute as register_execute, Fake as RegisterFake};
use core_pg::scope::{tenant_of, TenantScope};
use remote_shell::approval::LIST_SQL as APPROVALS_SQL;
use remote_shell::error::StoreError;
use remote_shell::request::{CONSUME_SQL, READ_SQL};
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::Row;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};


pub const SKEW: i64 = 5;


pub const P_KIND: usize = 2;


pub const P_NOW: usize = 3;


pub const P_LIFETIME: usize = 4;


pub struct StoredRequest {
    pub tenant: String,
    pub id: String,
    pub kind: String,
    pub requester: String,
    pub asset: String,
    pub ticket: String,
    pub created_at: i64,
    pub state: String,
}


pub struct StoredApproval {
    pub tenant: String,
    pub id: String,
    pub approver: String,
    pub approved_at: i64,
    pub kind: String,
}


/// A memory executor of the request, approval and register statements, by their constant text.
pub struct ApiFake {
    pub register: Arc<RegisterFake>,
    pub requests: Mutex<Vec<StoredRequest>>,
    pub approvals: Mutex<Vec<StoredApproval>>,
    pub fail_on: Mutex<Option<(&'static str, crate::common::types::FailureMaker)>>,
    pub consume_loses: Mutex<bool>,
    pub statements: AtomicUsize,
}


pub fn api_fake() -> Arc<ApiFake> {
    Arc::new(ApiFake {
        register: crate::register_fake::fake(),
        requests: Mutex::new(Vec::new()),
        approvals: Mutex::new(Vec::new()),
        fail_on: Mutex::new(None),
        consume_loses: Mutex::new(false),
        statements: AtomicUsize::new(0),
    })
}


pub fn poisoned() -> StoreError {
    StoreError::BadRow { column: "lock" }
}


pub fn text(params: &[Param], index: usize) -> Result<String, StoreError> {
    match params.get(index) {
        Some(Param::Text(value)) => Ok(value.clone()),
        _ => Err(poisoned()),
    }
}


pub fn int(params: &[Param], index: usize) -> Result<i64, StoreError> {
    match params.get(index) {
        Some(Param::Int(value)) => Ok(*value),
        _ => Err(poisoned()),
    }
}


pub fn request_row(stored: &StoredRequest) -> Row {
    vec![
        Cell::Text(stored.id.clone()),
        Cell::Text(stored.kind.clone()),
        Cell::Text(stored.requester.clone()),
        Cell::Text(stored.asset.clone()),
        Cell::Text(stored.ticket.clone()),
        Cell::Int(stored.created_at),
        Cell::Text(stored.state.clone()),
    ]
}


pub fn read(fake: &ApiFake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let id = text(params, 0)?;
    let requests = fake.requests.lock().map_err(|_poisoned| poisoned())?;
    Ok(requests
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.id == id)
        .map(request_row)
        .collect())
}


pub fn consume(fake: &ApiFake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let id = text(params, 0)?;
    let requester = text(params, 1)?;
    let kind = text(params, P_KIND)?;
    let now = int(params, P_NOW)?;
    let lifetime = int(params, P_LIFETIME)?;
    let loses = *fake.consume_loses.lock().map_err(|_poisoned| poisoned())?;
    let mut requests = fake.requests.lock().map_err(|_poisoned| poisoned())?;
    let found = requests.iter_mut().find(|stored| {
        !loses
            && stored.tenant == tenant
            && stored.id == id
            && stored.state == "pending"
            && stored.requester == requester
            && stored.kind == kind
            && stored.created_at > now - lifetime
            && stored.created_at <= now + SKEW
    });
    Ok(found.map_or_else(Vec::new, |stored| {
        stored.state = "used".to_owned();
        vec![request_row(stored)]
    }))
}


pub fn approvals(fake: &ApiFake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let id = text(params, 0)?;
    let stored = fake.approvals.lock().map_err(|_poisoned| poisoned())?;
    Ok(stored
        .iter()
        .filter(|found| found.tenant == tenant && found.id == id)
        .map(|found| {
            vec![
                Cell::Text(found.approver.clone()),
                Cell::Int(found.approved_at),
                Cell::Text(found.kind.clone()),
            ]
        })
        .collect())
}


pub fn injected(fake: &ApiFake, sql: &'static str) -> Result<(), StoreError> {
    let held = fake.fail_on.lock().map_err(|_poisoned| poisoned())?;
    match *held {
        Some((wanted, make)) if wanted == sql => Err(make()),
        _ => Ok(()),
    }
}


pub async fn api_execute(fake: Arc<ApiFake>, scope: TenantScope, statement: Statement) -> Result<Vec<Row>, StoreError> {
    fake.statements.fetch_add(1, Ordering::SeqCst);
    injected(&fake, statement.sql)?;
    let tenant = tenant_of(&scope).to_owned();
    match statement.sql {
        READ_SQL => read(&fake, &tenant, &statement.params),
        CONSUME_SQL => consume(&fake, &tenant, &statement.params),
        APPROVALS_SQL => approvals(&fake, &tenant, &statement.params),
        _ => register_execute(Arc::clone(&fake.register), scope, statement).await,
    }
}
