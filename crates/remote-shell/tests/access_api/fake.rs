use crate::types::Failure;
use core_pg::scope::tenant_of;
use remote_shell::access_api::append_record;
use remote_shell::access_api_model::{AccessBackend, ApproveInput, NewAccess, NewDeployment, PendingInput};
use remote_shell::approval::request_kind_of;
use remote_shell::command_request::command_page_of;
use remote_shell::command_request_model::CommandPendingPage;
use remote_shell::deployment_request::{check_new_deployment, DEPLOYMENT_TICKET};
use remote_shell::deployment_request_model::NewDeploymentRequest;
use remote_shell::error::{ApprovalError, RequestError};
use remote_shell::open::Approval;
use remote_shell::request::kind_token;
use remote_shell::request::{check_new, PENDING_LIST_LIMIT, REQUEST_LIFETIME_SECONDS};
use remote_shell::request_model::{CreatedRequest, NewRequest, PendingPage, RequestKind, RequestRow, RequestState};
use remote_shell::store_model::Cell;
use remote_shell::types::Row;
use std::collections::BTreeMap;
use std::future::ready;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};


pub const BINDING_CELLS: usize = 3;


pub const REQUESTER_CAP: usize = 8;


pub const ID_CHARS: usize = 32;


pub struct Stored {
    pub tenant: String,
    pub row: RequestRow,
}


#[derive(Default)]
pub struct Fake {
    pub rows: Mutex<Vec<Stored>>,
    pub approvals: Mutex<Vec<(String, String, String)>>,
    pub digests: Mutex<BTreeMap<(String, String), String>>,
    pub create_calls: AtomicUsize,
    pub create_deployment_calls: AtomicUsize,
    pub approve_calls: AtomicUsize,
    pub pending_calls: AtomicUsize,
    pub command_pending_calls: AtomicUsize,
    pub bindings: Mutex<BTreeMap<(String, String), [Cell; BINDING_CELLS]>>,
    pub read_calls: AtomicUsize,
    pub failure: Mutex<Option<Failure>>,
    pub time_override: Mutex<Option<i64>>,
}


pub fn failure_of(fake: &Fake) -> Option<Failure> {
    fake.failure.lock().ok().and_then(|held| *held)
}


pub fn calls(counter: &AtomicUsize) -> usize {
    counter.load(Ordering::SeqCst)
}


pub fn stored_count(fake: &Fake) -> usize {
    fake.rows.lock().map_or(0, |rows| rows.len())
}


pub fn approval_count(fake: &Fake) -> usize {
    fake.approvals.lock().map_or(0, |approvals| approvals.len())
}


pub fn insert(fake: &Fake, tenant: &str, row: RequestRow) {
    if let Ok(mut rows) = fake.rows.lock() {
        rows.push(Stored {
            tenant: tenant.to_owned(),
            row,
        });
    }
}


pub fn seeded_row(id: &str, kind: RequestKind, requester: &str, created_at: i64) -> RequestRow {
    RequestRow {
        request_id: id.to_owned(),
        kind,
        requester: requester.to_owned(),
        asset: "host-1".to_owned(),
        ticket: "INC-1".to_owned(),
        created_at,
        state: RequestState::Pending,
    }
}


pub fn id_of(number: usize) -> String {
    format!("{number:0width$x}", width = ID_CHARS)
}


pub fn create_fn(shared: &Arc<Fake>) -> remote_shell::types::CreateFn {
    let fake = Arc::clone(shared);
    Arc::new(move |scope, new: NewAccess, now| {
        fake.create_calls.fetch_add(1, Ordering::SeqCst);
        let created_at = fake.time_override.lock().ok().and_then(|held| *held).unwrap_or(now);
        let outcome = match failure_of(&fake) {
            Some(failure) => Err(RequestError::Store(failure())),
            None => create_row(&fake, tenant_of(&scope), &new, now, created_at),
        };
        Box::pin(ready(outcome))
    })
}


pub fn create_row(fake: &Fake, tenant: &str, new: &NewAccess, now: i64, created_at: i64) -> Result<CreatedRequest, RequestError> {
    check_new(&NewRequest {
        requester: &new.requester,
        kind: new.kind,
        asset: &new.asset,
        ticket: &new.ticket,
    })?;
    store_row(fake, tenant, new, now, created_at)
}


pub fn create_deployment_fn(shared: &Arc<Fake>) -> remote_shell::types::CreateDeploymentFn {
    let fake = Arc::clone(shared);
    Arc::new(move |scope, new: NewDeployment, now| {
        fake.create_deployment_calls.fetch_add(1, Ordering::SeqCst);
        let created_at = fake.time_override.lock().ok().and_then(|held| *held).unwrap_or(now);
        let outcome = match failure_of(&fake) {
            Some(failure) => Err(RequestError::Store(failure())),
            None => create_deployment_row(&fake, tenant_of(&scope), &new, now, created_at),
        };
        Box::pin(ready(outcome))
    })
}


pub fn create_deployment_row(fake: &Fake, tenant: &str, new: &NewDeployment, now: i64, created_at: i64) -> Result<CreatedRequest, RequestError> {
    check_new_deployment(&NewDeploymentRequest {
        requester: &new.requester,
        deployment: &new.deployment,
        digest: &new.digest,
    })?;
    let row = NewAccess {
        requester: new.requester.clone(),
        kind: RequestKind::Deployment,
        asset: new.deployment.clone(),
        ticket: DEPLOYMENT_TICKET.to_owned(),
    };
    let created = store_row(fake, tenant, &row, now, created_at)?;
    fake.digests
        .lock()
        .map_err(|_poisoned| RequestError::NotAvailable)?
        .insert((tenant.to_owned(), created.request_id.clone()), new.digest.clone());
    Ok(created)
}


pub fn store_row(fake: &Fake, tenant: &str, new: &NewAccess, now: i64, created_at: i64) -> Result<CreatedRequest, RequestError> {
    let mut rows = fake.rows.lock().map_err(|_poisoned| RequestError::NotAvailable)?;
    let mine = rows
        .iter()
        .filter(|stored| {
            stored.tenant == tenant
                && stored.row.requester == new.requester
                && stored.row.state == RequestState::Pending
                && stored.row.created_at > now - REQUEST_LIFETIME_SECONDS
        })
        .count();
    if mine >= REQUESTER_CAP {
        Err(RequestError::RequesterFull)
    } else {
        let request_id = id_of(rows.len() + 1);
        rows.push(Stored {
            tenant: tenant.to_owned(),
            row: RequestRow {
                request_id: request_id.clone(),
                kind: new.kind,
                requester: new.requester.clone(),
                asset: new.asset.clone(),
                ticket: new.ticket.clone(),
                created_at,
                state: RequestState::Pending,
            },
        });
        Ok(CreatedRequest { request_id, created_at })
    }
}


pub fn approve_fn(shared: &Arc<Fake>) -> remote_shell::types::ApproveFn {
    let fake = Arc::clone(shared);
    Arc::new(move |scope, input: ApproveInput, now| {
        fake.approve_calls.fetch_add(1, Ordering::SeqCst);
        let approved_at = fake.time_override.lock().ok().and_then(|held| *held).unwrap_or(now);
        let outcome = match failure_of(&fake) {
            Some(failure) => Err(ApprovalError::Store(failure())),
            None => approve_row(&fake, tenant_of(&scope), &input, now, approved_at),
        };
        Box::pin(ready(outcome))
    })
}


pub fn approve_row(fake: &Fake, tenant: &str, input: &ApproveInput, now: i64, approved_at: i64) -> Result<Approval, ApprovalError> {
    let rows = fake.rows.lock().map_err(|_poisoned| ApprovalError::NotAvailable)?;
    let found = rows
        .iter()
        .find(|stored| stored.tenant == tenant && stored.row.request_id == input.request_id)
        .filter(|stored| {
            request_kind_of(input.kind) == stored.row.kind
                && stored.row.state == RequestState::Pending
                && stored.row.created_at > now - REQUEST_LIFETIME_SECONDS
        })
        .ok_or(ApprovalError::NotAvailable)?;
    let mut approvals = fake.approvals.lock().map_err(|_poisoned| ApprovalError::NotAvailable)?;
    let mine = approvals
        .iter()
        .filter(|(held_tenant, id, who)| held_tenant == tenant && *id == input.request_id && *who == input.approver)
        .count();
    if found.row.requester == input.approver {
        Err(ApprovalError::SelfApproval)
    } else if mine > 0 {
        Err(ApprovalError::Duplicate)
    } else {
        approvals.push((tenant.to_owned(), input.request_id.clone(), input.approver.clone()));
        Ok(Approval {
            request_id: input.request_id.clone(),
            tenant: tenant.to_owned(),
            approver: input.approver.clone(),
            approved_at,
        })
    }
}


pub fn pending_fn(shared: &Arc<Fake>) -> remote_shell::types::PendingFn {
    let fake = Arc::clone(shared);
    Arc::new(move |scope, input: PendingInput, now| {
        fake.pending_calls.fetch_add(1, Ordering::SeqCst);
        let outcome = match failure_of(&fake) {
            Some(failure) => Err(RequestError::Store(failure())),
            None => pending_rows(&fake, tenant_of(&scope), &input, now),
        };
        Box::pin(ready(outcome))
    })
}


pub fn pending_rows(fake: &Fake, tenant: &str, input: &PendingInput, now: i64) -> Result<PendingPage, RequestError> {
    let rows = fake.rows.lock().map_err(|_poisoned| RequestError::NotAvailable)?;
    let mut mine: Vec<RequestRow> = rows
        .iter()
        .filter(|stored| stored.tenant == tenant)
        .map(|stored| stored.row.clone())
        .filter(|row| {
            row.kind == input.kind
                && row.state == RequestState::Pending
                && row.created_at > now - REQUEST_LIFETIME_SECONDS
                && row.requester != input.caller
        })
        .collect();
    mine.sort_by(|left, right| right.created_at.cmp(&left.created_at).then(right.request_id.cmp(&left.request_id)));
    let truncated = mine.len() > PENDING_LIST_LIMIT;
    mine.truncate(PENDING_LIST_LIMIT);
    Ok(PendingPage {
        rows: mine,
        skipped: 0,
        truncated,
    })
}


pub fn state_token(state: RequestState) -> &'static str {
    match state {
        RequestState::Pending => "pending",
        RequestState::Used => "used",
    }
}


pub fn row_of(row: &RequestRow, binding: Option<&[Cell; BINDING_CELLS]>) -> Row {
    let base = vec![
        Cell::Text(row.request_id.clone()),
        Cell::Text(kind_token(row.kind).to_owned()),
        Cell::Text(row.requester.clone()),
        Cell::Text(row.asset.clone()),
        Cell::Text(row.ticket.clone()),
        Cell::Int(row.created_at),
        Cell::Text(state_token(row.state).to_owned()),
    ];
    let extra = binding.map_or_else(|| vec![Cell::Null; BINDING_CELLS], |cells| cells.to_vec());
    base.into_iter().chain(extra).collect()
}


pub fn command_pending_rows(fake: &Fake, tenant: &str, caller: &str, now: i64) -> Result<CommandPendingPage, RequestError> {
    let rows = fake.rows.lock().map_err(|_poisoned| RequestError::NotAvailable)?;
    let bindings = fake.bindings.lock().map_err(|_poisoned| RequestError::NotAvailable)?;
    let mut mine: Vec<RequestRow> = rows
        .iter()
        .filter(|stored| stored.tenant == tenant)
        .map(|stored| stored.row.clone())
        .filter(|row| {
            row.kind == RequestKind::Command
                && row.state == RequestState::Pending
                && row.created_at > now - REQUEST_LIFETIME_SECONDS
                && row.requester != caller
        })
        .collect();
    mine.sort_by(|left, right| right.created_at.cmp(&left.created_at).then(right.request_id.cmp(&left.request_id)));
    mine.truncate(PENDING_LIST_LIMIT + 1);
    let encoded: Vec<Row> = mine
        .iter()
        .map(|row| row_of(row, bindings.get(&(tenant.to_owned(), row.request_id.clone()))))
        .collect();
    Ok(command_page_of(&encoded))
}


pub fn command_pending_fn(shared: &Arc<Fake>) -> remote_shell::types::CommandPendingFn {
    let fake = Arc::clone(shared);
    Arc::new(move |scope, caller: String, now| {
        fake.command_pending_calls.fetch_add(1, Ordering::SeqCst);
        let outcome = match failure_of(&fake) {
            Some(failure) => Err(RequestError::Store(failure())),
            None => command_pending_rows(&fake, tenant_of(&scope), &caller, now),
        };
        Box::pin(ready(outcome))
    })
}


pub fn memory_backend(shared: &Arc<Fake>) -> AccessBackend {
    AccessBackend {
        create: create_fn(shared),
        create_deployment: create_deployment_fn(shared),
        approve: approve_fn(shared),
        pending: pending_fn(shared),
        command_pending: command_pending_fn(shared),
        read: read_fn(shared),
        append: append_record,
    }
}


pub fn read_fn(shared: &Arc<Fake>) -> remote_shell::types::ReadFn {
    let fake = Arc::clone(shared);
    Arc::new(move |scope, request_id: String| {
        fake.read_calls.fetch_add(1, Ordering::SeqCst);
        let outcome = match failure_of(&fake) {
            Some(failure) => Err(RequestError::Store(failure())),
            None => Ok(fake.rows.lock().ok().and_then(|rows| {
                rows.iter()
                    .find(|stored| stored.tenant == tenant_of(&scope) && stored.row.request_id == request_id)
                    .map(|stored| stored.row.clone())
            })),
        };
        Box::pin(ready(outcome))
    })
}
