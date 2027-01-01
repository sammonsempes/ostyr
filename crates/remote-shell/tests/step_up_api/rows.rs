use crate::types::Failure;
use remote_shell::access_api::append_record;
use remote_shell::access_api_model::AccessBackend;
use remote_shell::command_request_model::CommandPendingPage;
use remote_shell::error::{ApprovalError, RequestError};
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use std::future::ready;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};


pub const ID_CHARS: usize = 32;


pub struct Stored {
    pub tenant: String,
    pub row: RequestRow,
}


#[derive(Default)]
pub struct Fake {
    pub rows: Mutex<Vec<Stored>>,
    pub read_calls: AtomicUsize,
    pub failure: Mutex<Option<Failure>>,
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


pub fn read_fn(shared: &Arc<Fake>) -> remote_shell::types::ReadFn {
    let fake = Arc::clone(shared);
    Arc::new(move |scope, request_id: String| {
        fake.read_calls.fetch_add(1, Ordering::SeqCst);
        let failing = fake.failure.lock().ok().and_then(|held| *held);
        let outcome = match failing {
            Some(failure) => Err(RequestError::Store(failure())),
            None => Ok(fake.rows.lock().ok().and_then(|rows| {
                rows.iter()
                    .find(|stored| stored.tenant == core_pg::scope::tenant_of(&scope) && stored.row.request_id == request_id)
                    .map(|stored| stored.row.clone())
            })),
        };
        Box::pin(ready(outcome))
    })
}


pub fn memory_backend(shared: &Arc<Fake>) -> AccessBackend {
    AccessBackend {
        create: Arc::new(|_scope, _new, _now| Box::pin(ready(Err(RequestError::NotAvailable)))),
        create_deployment: Arc::new(|_scope, _new, _now| Box::pin(ready(Err(RequestError::NotAvailable)))),
        approve: Arc::new(|_scope, _input, _now| Box::pin(ready(Err(ApprovalError::NotAvailable)))),
        pending: Arc::new(|_scope, _input, _now| Box::pin(ready(Err(RequestError::NotAvailable)))),
        command_pending: Arc::new(|_scope, _caller, _now| {
            Box::pin(ready(Ok(CommandPendingPage {
                rows: Vec::new(),
                truncated: false,
                skipped: 0,
            })))
        }),
        read: read_fn(shared),
        append: append_record,
    }
}
