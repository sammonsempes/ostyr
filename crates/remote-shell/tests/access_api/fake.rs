use crate::types::Failure;
use core_pg::scope::tenant_of;
use remote_shell::access_api::append_record;
use remote_shell::access_api_model::{AccessBackend, ApproveInput, NewAccess, PendingInput};
use remote_shell::approval::request_kind_of;
use remote_shell::error::{ApprovalError, RequestError};
use remote_shell::open::Approval;
use remote_shell::request::{check_new, PENDING_LIST_LIMIT, REQUEST_LIFETIME_SECONDS};
use remote_shell::request_model::{CreatedRequest, NewRequest, PendingPage, RequestKind, RequestRow, RequestState};
use std::future::ready;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};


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
    pub create_calls: AtomicUsize,
    pub approve_calls: AtomicUsize,
    pub pending_calls: AtomicUsize,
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
        .filter(|stored| request_kind_of(input.kind) == stored.row.kind && stored.row.created_at > now - REQUEST_LIFETIME_SECONDS)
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


pub fn memory_backend(shared: &Arc<Fake>) -> AccessBackend {
    AccessBackend {
        create: create_fn(shared),
        approve: approve_fn(shared),
        pending: pending_fn(shared),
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
