use crate::types::FailPlan;
use core_pg::scope::{tenant_of, TenantScope};
use remote_shell::approval::LIST_SQL as APPROVALS_SQL;
use remote_shell::error::StoreError;
use remote_shell::open_store::{CLOSE_UNPROVED_SQL, CLOSE_WITHOUT_RECORDING_SQL, OPEN_FROM_REQUEST_SQL};
use remote_shell::request::{kind_token, READ_SQL};
use remote_shell::request_model::{RequestRow, RequestState};
use remote_shell::sign::{CLAIM_SQL, SEQUENCE_SQL, SIGN_STATE_SQL};
use remote_shell::store_model::{Cell, Param, SessionRow, Statement};
use remote_shell::types::Row;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use tokio::sync::Barrier;
use tracing::Dispatch;


pub const SKEW: i64 = 5;


pub const PENDING_CAP: usize = 16;


const PARAM_NOW: usize = 2;


const PARAM_LIFETIME: usize = 3;


const PARAM_AGENT: usize = 5;


const PARAM_APPROVERS: usize = 6;


const PARAM_ISSUED_AT: usize = 9;


const PARAM_EXPIRES_AT: usize = 10;


const PARAM_KEY: usize = 11;


const PARAM_FILE_BYTES: usize = 3;


const PARAM_REASON: usize = 2;


pub struct StoredApproval {
    pub tenant: String,
    pub id: String,
    pub approver: String,
    pub approved_at: i64,
    pub kind: String,
}


pub struct Claimed {
    pub tenant: String,
    pub session_id: String,
    pub agent_id: String,
    pub approvers: String,
    pub key_id: String,
    pub expires_at: i64,
    pub sequence: Option<i64>,
}


#[derive(Default)]
pub struct Db {
    pub requests: Vec<(String, RequestRow)>,
    pub approvals: Vec<StoredApproval>,
    pub sessions: Vec<(String, SessionRow)>,
    pub signed: Vec<Claimed>,
    pub statements: Vec<&'static str>,
    pub fail_on: FailPlan,
    pub full_cap: usize,
}


pub struct Fake {
    pub db: Mutex<Db>,
    pub gate: Mutex<Option<Arc<Barrier>>>,
    pub reads_to_hold: AtomicUsize,
}


pub fn fake() -> Arc<Fake> {
    LazyLock::force(&ANCHOR);
    Arc::new(Fake {
        db: Mutex::new(Db {
            full_cap: PENDING_CAP,
            ..Db::default()
        }),
        gate: Mutex::new(None),
        reads_to_hold: AtomicUsize::new(0),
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


pub fn request_row(row: &RequestRow) -> Row {
    let state = if row.state == RequestState::Pending { "pending" } else { "used" };
    vec![
        Cell::Text(row.request_id.clone()),
        Cell::Text(kind_token(row.kind).to_owned()),
        Cell::Text(row.requester.clone()),
        Cell::Text(row.asset.clone()),
        Cell::Text(row.ticket.clone()),
        Cell::Int(row.created_at),
        Cell::Text(state.to_owned()),
    ]
}


pub fn session_row(row: &SessionRow) -> Row {
    vec![
        Cell::Text(row.session_id.clone()),
        Cell::Text(row.requester.clone()),
        Cell::Text(row.asset.clone()),
        Cell::Text(row.ticket.clone()),
        Cell::Int(row.opened_at),
        row.closed_at.map_or(Cell::Null, Cell::Int),
        row.close_reason.clone().map_or(Cell::Null, Cell::Text),
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
    ]
}


pub fn read(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let id = text(params, 0)?;
    Ok(db
        .requests
        .iter()
        .filter(|(found, row)| found == tenant && row.request_id == id)
        .map(|(_found, row)| request_row(row))
        .collect())
}


pub fn approvals(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let id = text(params, 0)?;
    Ok(db
        .approvals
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


pub fn open(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let id = text(params, 0)?;
    let requester = text(params, 1)?;
    let now = int(params, PARAM_NOW)?;
    let lifetime = int(params, PARAM_LIFETIME)?;
    let opened = db
        .requests
        .iter_mut()
        .find(|(owner, row)| {
            owner == tenant
                && row.request_id == id
                && row.state == RequestState::Pending
                && row.kind == remote_shell::request_model::RequestKind::Shell
                && row.requester == requester
                && row.created_at > now - lifetime
                && row.created_at <= now + SKEW
        })
        .map(|(_owner, request)| {
            request.state = RequestState::Used;
            SessionRow {
                session_id: request.request_id.clone(),
                requester: request.requester.clone(),
                asset: request.asset.clone(),
                ticket: request.ticket.clone(),
                opened_at: now,
                closed_at: None,
                close_reason: None,
                recording_frames: None,
                recording_hash: None,
                recording_bytes: None,
                recording_partial_hash: None,
                recording_partial_bytes: None,
                recording_deleted_at: None,
            }
        });
    Ok(opened.map_or_else(Vec::new, |session| {
        let row = session_row(&session);
        db.sessions.push((tenant.to_owned(), session));
        vec![row]
    }))
}


pub fn claim(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let session = text(params, 0)?;
    let agent = text(params, PARAM_AGENT)?;
    let approvers = text(params, PARAM_APPROVERS)?;
    let issued_at = int(params, PARAM_ISSUED_AT)?;
    let expires_at = int(params, PARAM_EXPIRES_AT)?;
    let key = text(params, PARAM_KEY)?;
    let pending = db
        .signed
        .iter()
        .filter(|entry| entry.tenant == tenant && entry.expires_at >= issued_at)
        .count();
    let open_row = db
        .sessions
        .iter()
        .any(|(owner, row)| owner == tenant && row.session_id == session && row.closed_at.is_none());
    let signed = db.signed.iter().any(|entry| entry.tenant == tenant && entry.session_id == session);
    if !open_row || signed || pending >= db.full_cap {
        Ok(Vec::new())
    } else {
        db.signed.push(Claimed {
            tenant: tenant.to_owned(),
            session_id: session.clone(),
            agent_id: agent,
            approvers,
            key_id: key,
            expires_at,
            sequence: None,
        });
        Ok(vec![vec![Cell::Text(session)]])
    }
}


pub fn state(db: &Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let session = text(params, 0)?;
    let issued_at = int(params, 1)?;
    let pending = i64::try_from(
        db.signed
            .iter()
            .filter(|entry| entry.tenant == tenant && entry.expires_at >= issued_at)
            .count(),
    )
    .unwrap_or(i64::MAX);
    let signed = db
        .signed
        .iter()
        .find(|entry| entry.tenant == tenant && entry.session_id == session)
        .map_or(Cell::Null, |entry| Cell::Text(entry.session_id.clone()));
    Ok(db
        .sessions
        .iter()
        .filter(|(owner, row)| owner == tenant && row.session_id == session)
        .map(|(_owner, row)| {
            vec![
                row.closed_at.map_or(Cell::Null, Cell::Int),
                Cell::Int(row.opened_at),
                Cell::Text(row.requester.clone()),
                Cell::Text(row.asset.clone()),
                Cell::Text(row.ticket.clone()),
                signed.clone(),
                Cell::Int(pending),
            ]
        })
        .collect())
}


pub fn sequence(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let session = text(params, 0)?;
    let value = int(params, 1)?;
    let found = db
        .signed
        .iter_mut()
        .find(|entry| entry.tenant == tenant && entry.session_id == session && entry.sequence.is_none());
    Ok(found.map_or_else(Vec::new, |entry| {
        entry.sequence = Some(value);
        vec![vec![Cell::Text(entry.session_id.clone())]]
    }))
}


pub fn close(db: &mut Db, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let session = text(params, 0)?;
    let at = int(params, 1)?;
    let reason = text(params, PARAM_REASON)?;
    if params.len() > PARAM_FILE_BYTES {
        int(params, PARAM_FILE_BYTES)?;
    }
    let found = db
        .sessions
        .iter_mut()
        .find(|(owner, row)| owner == tenant && row.session_id == session && row.closed_at.is_none());
    Ok(found.map_or_else(Vec::new, |(_owner, row)| {
        row.closed_at = Some(at);
        row.close_reason = Some(reason);
        vec![vec![Cell::Text(row.session_id.clone())]]
    }))
}


pub fn answer(db: &mut Db, scope: &TenantScope, statement: &Statement) -> Result<Vec<Row>, StoreError> {
    db.statements.push(statement.sql);
    let tenant = tenant_of(scope);
    match db.fail_on {
        Some((sql, make)) if sql == statement.sql => Err(make()),
        _ if statement.sql == READ_SQL => read(db, tenant, &statement.params),
        _ if statement.sql == APPROVALS_SQL => approvals(db, tenant, &statement.params),
        _ if statement.sql == OPEN_FROM_REQUEST_SQL => open(db, tenant, &statement.params),
        _ if statement.sql == CLAIM_SQL => claim(db, tenant, &statement.params),
        _ if statement.sql == SIGN_STATE_SQL => state(db, tenant, &statement.params),
        _ if statement.sql == SEQUENCE_SQL => sequence(db, tenant, &statement.params),
        _ if [CLOSE_WITHOUT_RECORDING_SQL, CLOSE_UNPROVED_SQL].contains(&statement.sql) => close(db, tenant, &statement.params),
        _ => Err(poisoned()),
    }
}


/// The first two approval reads of a test that sets `reads_to_hold` answer, then wait for each other: both requests hold a pending request and its proof.
pub async fn hold_if_wanted(fake: &Fake, sql: &str) {
    let wanted = sql == APPROVALS_SQL
        && fake
            .reads_to_hold
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1))
            .is_ok();
    let barrier = fake.gate.lock().ok().and_then(|held| held.clone());
    if let (true, Some(waiting)) = (wanted, barrier) {
        waiting.wait().await;
    }
}


pub async fn execute(fake: Arc<Fake>, scope: TenantScope, statement: Statement) -> Result<Vec<Row>, StoreError> {
    let answered = {
        let mut db = fake.db.lock().map_err(|_poisoned| poisoned())?;
        answer(&mut db, &scope, &statement)
    };
    hold_if_wanted(&fake, statement.sql).await;
    answered
}


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


#[derive(Clone, Default)]
pub struct Capture {
    pub bytes: Arc<Mutex<Vec<u8>>>,
}


impl std::io::Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let mut bytes = self.bytes.lock().map_err(|_poisoned| std::io::Error::other("poisoned"))?;
        bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


pub fn capture_dispatch(capture: &Capture) -> Dispatch {
    LazyLock::force(&ANCHOR);
    let writer = capture.clone();
    Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish())
}


pub fn captured(capture: &Capture) -> String {
    String::from_utf8_lossy(&capture.bytes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)).into_owned()
}
