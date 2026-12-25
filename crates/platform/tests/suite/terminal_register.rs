//! A register double that answers as its SQL does: a close dated before the open, or of a row already closed, changes nothing and returns no row.
use crate::types::SqlSeen;
use core_pg::scope::tenant_of;
use remote_shell::error::StoreError;
use remote_shell::recording_start::RECORDING_USED_SQL;
use remote_shell::store::{SESSION_SQL, STATE_SQL};
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Row, SharedStore, StoreFuture};
use std::future::pending;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};


pub const ROW_TENANT: &str = "acme";


pub const ROW_SESSION: &str = "0123456789abcdef0123456789abcdef";


pub const ROW_TEXTS: [&str; 3] = ["alice", "web01", "INC-1"];


/// The recording columns of a row whose close proved nothing.
const RECORDING_COLUMNS: usize = 6;


/// How the reads of the row are answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reads {
    Served,
    Refused,
    Silent,
}


/// The one row of the register, `closed` with its time and reason, and the statements in the order they came.
pub struct SqlRegister {
    pub known: bool,
    pub opened_at: i64,
    pub closed: Option<(i64, String)>,
    pub used: i64,
    pub lost_answers: usize,
    pub reads: Reads,
    pub asked: Vec<&'static str>,
}


pub fn register_opened_at(opened_at: i64) -> SqlSeen {
    Arc::new(Mutex::new(SqlRegister {
        known: true,
        opened_at,
        closed: None,
        used: 0,
        lost_answers: 0,
        reads: Reads::Served,
        asked: Vec::new(),
    }))
}


pub fn held(register: &SqlSeen) -> MutexGuard<'_, SqlRegister> {
    register.lock().unwrap_or_else(PoisonError::into_inner)
}


fn refused() -> StoreError {
    StoreError::Lease(alerts::error::StoreError::Busy)
}


fn closing_cells(register: &SqlRegister) -> (Cell, Cell) {
    match &register.closed {
        Some((at, reason)) => (Cell::Int(*at), Cell::Text(reason.clone())),
        None => (Cell::Null, Cell::Null),
    }
}


fn session_cells(register: &SqlRegister) -> Row {
    let mut row = vec![Cell::Text(ROW_SESSION.to_owned())];
    row.extend(ROW_TEXTS.map(|text| Cell::Text(text.to_owned())));
    row.push(Cell::Int(register.opened_at));
    let (closed_at, reason) = closing_cells(register);
    row.extend([closed_at, reason]);
    row.extend(vec![Cell::Null; RECORDING_COLUMNS]);
    row
}


fn state_cells(register: &SqlRegister) -> Row {
    let (closed_at, _reason) = closing_cells(register);
    let mut row = vec![closed_at, Cell::Int(register.opened_at)];
    row.extend(ROW_TEXTS.map(|text| Cell::Text(text.to_owned())));
    row
}


/// A proved close also names the row by its header.
fn names_the_row(opened_at: i64, rest: &[Param]) -> bool {
    match rest {
        [_frames, _hash, _bytes, Param::Text(requester), Param::Text(asset), Param::Text(ticket), Param::Int(opened)] => {
            [requester.as_str(), asset.as_str(), ticket.as_str()] == ROW_TEXTS && *opened == opened_at
        }
        _unproved => true,
    }
}


/// Each guard of the statement holds only if its text has it.
fn close(register: &mut SqlRegister, visible: bool, statement: &Statement) -> Result<Vec<Row>, StoreError> {
    let mut written = Vec::new();
    if let [Param::Text(session), Param::Int(at), Param::Text(reason), rest @ ..] = statement.params.as_slice() {
        let found = visible && session == ROW_SESSION && names_the_row(register.opened_at, rest);
        let closable = register.closed.is_none() || !statement.sql.contains("closed_at IS NULL");
        let dated = register.opened_at <= *at || !statement.sql.contains("opened_at <= $3");
        if found && closable && dated {
            register.closed = Some((*at, reason.clone()));
            written.push(vec![Cell::Text(session.clone())]);
        }
    }
    if register.lost_answers > 0 {
        register.lost_answers -= 1;
        Err(refused())
    } else {
        Ok(written)
    }
}


fn read(register: &SqlRegister, visible: bool, cells: fn(&SqlRegister) -> Row) -> StoreFuture {
    let answer = match register.reads {
        Reads::Served => Some(Ok(visible.then(|| cells(register)).into_iter().collect())),
        Reads::Refused => Some(Err(refused())),
        Reads::Silent => None,
    };
    match answer {
        Some(told) => Box::pin(async move { told }),
        None => Box::pin(pending()),
    }
}


pub fn sql_store(register: &SqlSeen) -> SharedStore {
    let shared = Arc::clone(register);
    Arc::new(move |scope, statement: Statement| -> StoreFuture {
        let mut row = held(&shared);
        let visible = row.known && tenant_of(&scope) == ROW_TENANT;
        if statement.sql == RECORDING_USED_SQL {
            row.asked.push("budget");
            let usage = vec![vec![Cell::Int(row.used), Cell::Int(i64::from(row.closed.is_none()))]];
            Box::pin(async move { Ok(usage) })
        } else if statement.sql == SESSION_SQL {
            row.asked.push("read");
            read(&row, visible, session_cells)
        } else if statement.sql == STATE_SQL {
            row.asked.push("read");
            read(&row, visible, state_cells)
        } else {
            row.asked.push("close");
            let answer = close(&mut row, visible, &statement);
            Box::pin(async move { answer })
        }
    })
}
