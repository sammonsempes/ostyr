//! The audit records of a tenant's class changes: tenant `all`, and the tenant name and the class as the only parameters.

use crate::types::AuditFn;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_audit::tenant::AUDIT_TENANT;
use core_audit::types::ParameterMap;
use std::sync::atomic::{AtomicU64, Ordering};
use time::OffsetDateTime;
use tracing::error;


pub const MODULE: &str = "ad-export";


pub const ACTOR: &str = "ostyr-ad-export";


pub const REQUEST: &str = "round";


pub const TARGET: &str = "snapshot";


pub const ACTION_FAILED: &str = "ad_export.snapshot.failed";


pub const ACTION_OK: &str = "ad_export.snapshot.ok";


pub const KEY_TENANT: &str = "tenant";


pub const KEY_CLASS: &str = "class";


pub const DECLARED_KEYS: [&str; 2] = [KEY_TENANT, KEY_CLASS];


/// The append function and the count of appends that failed.
pub struct Audit<'a> {
    pub append: &'a AuditFn<'a>,
    pub failures: &'a AtomicU64,
}


/// The tenant name, and the class for a failure; never an error text, a DN or a URL.
pub fn parameters_of(tenant: &str, class: Option<&str>) -> ParameterMap {
    class
        .map(|found| (KEY_CLASS.to_owned(), found.to_owned()))
        .into_iter()
        .chain([(KEY_TENANT.to_owned(), tenant.to_owned())])
        .collect()
}


pub fn entry_for(tenant: &str, class: Option<&str>) -> NewEntry {
    let (action, outcome) = class.map_or((ACTION_OK, Outcome::Success), |_| (ACTION_FAILED, Outcome::Failure));
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: ACTOR.to_owned(),
        },
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        action: action.to_owned(),
        target: TARGET.to_owned(),
        outcome,
        request_id: REQUEST.to_owned(),
        justification: None,
        parameters: parameters_of(tenant, class),
    }
}


/// One record: `failed` with the class, or `ok` with none. A failed append is logged at ERROR and counted, never fatal.
pub fn record(audit: &Audit, tenant: &str, class: Option<&str>) {
    if let Err(failure) = (audit.append)(entry_for(tenant, class)) {
        audit.failures.fetch_add(1, Ordering::SeqCst);
        let reason = failure.to_string();
        error!(tenant, reason, "the audit record could not be appended");
    }
}
