use core_pg::scope::{tenant_of, TenantScope};
use remote_shell::claim_responder::CLAIM_SQL;
use remote_shell::error::StoreError;
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::Row;
use std::sync::{Arc, Mutex};


const INT_PARAM: usize = 2;


#[derive(Debug, Clone)]
pub struct Stored {
    pub tenant: String,
    pub session: String,
    pub agent: String,
    pub key_id: String,
    pub opened_at: i64,
    pub expires_at: i64,
    pub closed: bool,
    pub claimed_at: Option<i64>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Fail,
    Hang,
    EmptyRow,
    IntegerKey,
}


pub struct Fake {
    pub rows: Mutex<Vec<Stored>>,
    pub mode: Mutex<Mode>,
    pub statements: Mutex<Vec<Statement>>,
}


pub fn new_fake() -> Arc<Fake> {
    Arc::new(Fake {
        rows: Mutex::new(Vec::new()),
        mode: Mutex::new(Mode::Normal),
        statements: Mutex::new(Vec::new()),
    })
}


pub fn set_mode(fake: &Fake, mode: Mode) -> Result<(), Box<dyn std::error::Error>> {
    *fake.mode.lock().map_err(|_poisoned| "poisoned")? = mode;
    Ok(())
}


fn text(param: Option<&Param>) -> Option<String> {
    match param {
        Some(Param::Text(value)) => Some(value.clone()),
        _ => None,
    }
}


fn int(param: Option<&Param>) -> Option<i64> {
    match param {
        Some(Param::Int(value)) => Some(*value),
        _ => None,
    }
}


fn apply(fake: &Fake, tenant: &str, request: (String, String, i64), mode: Mode) -> Result<Vec<Row>, StoreError> {
    let (session, agent, now) = request;
    let mut rows = fake.rows.lock().map_err(|_poisoned| StoreError::BadRow { column: "rows" })?;
    let found = rows.iter_mut().find(|stored| {
        stored.tenant == tenant
            && stored.session == session
            && stored.agent == agent
            && !stored.closed
            && stored.claimed_at.is_none()
            && stored.opened_at <= now
            && stored.expires_at > now
    });
    Ok(match (found, mode) {
        (Some(_stored), Mode::EmptyRow) => vec![Vec::new()],
        (Some(stored), Mode::IntegerKey) => {
            stored.claimed_at = Some(now);
            vec![vec![Cell::Int(1)]]
        }
        (Some(stored), _) => {
            stored.claimed_at = Some(now);
            vec![vec![Cell::Text(stored.key_id.clone())]]
        }
        (None, _) => Vec::new(),
    })
}


fn claim(fake: &Fake, tenant: &str, params: &[Param], mode: Mode) -> Result<Vec<Row>, StoreError> {
    match (text(params.first()), text(params.get(1)), int(params.get(INT_PARAM))) {
        (Some(session), Some(agent), Some(now)) => apply(fake, tenant, (session, agent, now), mode),
        _ => Err(StoreError::BadRow { column: "params" }),
    }
}


pub async fn execute(fake: Arc<Fake>, scope: TenantScope, statement: Statement) -> Result<Vec<Row>, StoreError> {
    fake.statements
        .lock()
        .map_err(|_poisoned| StoreError::BadRow { column: "statements" })?
        .push(statement.clone());
    let mode = *fake.mode.lock().map_err(|_poisoned| StoreError::BadRow { column: "mode" })?;
    match mode {
        Mode::Fail => Err(StoreError::BadRow { column: "forced" }),
        Mode::Hang => std::future::pending().await,
        _ if statement.sql == CLAIM_SQL => claim(&fake, tenant_of(&scope), &statement.params, mode),
        _ => Err(StoreError::BadRow { column: "sql" }),
    }
}
