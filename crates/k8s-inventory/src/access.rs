use crate::error::FetchError;
use crate::fetch::{get_reply, post_reply, Session, STATUS_OK};
pub use k8s_rbac::bounded::shown;
use k8s_rbac::error::RbacError;
use k8s_rbac::limits::namespace_list_cap;
pub use k8s_rbac::limits::{MAX_ENTRIES, MAX_RULES, MAX_SHOWN, NAMESPACE_BYTES_EACH, REVIEW_MAX_BYTES};
use k8s_rbac::namespaces::judge_namespace_list;
use k8s_rbac::probe::{judge_probe_answer, probe_body, Probe, PROBES};
pub use k8s_rbac::review::rules_body;
use k8s_rbac::review::{access_review_body, allowed_of};
use k8s_rbac::rules::judge_rules_status;
use serde_json::error::Category;


pub const REVIEW_PATH: &str = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";


pub const RULES_PATH: &str = "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews";


pub const NAMESPACES_PATH: &str = "/api/v1/namespaces";


pub const STATUS_CREATED: u16 = 201;


pub const READ_TARGETS: [(&str, &str, &str); 2] = [("", "pods", "pods"), ("", "nodes", "nodes")];


pub const LIST_VERB: &str = "list";


/// One question to the API: may the token's subject list `resource` of `group` in every namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permission {
    pub verb: &'static str,
    pub group: &'static str,
    pub resource: &'static str,
    pub name: &'static str,
}


pub fn read_permissions() -> Vec<Permission> {
    READ_TARGETS
        .iter()
        .map(|(group, resource, name)| Permission {
            verb: LIST_VERB,
            group,
            resource,
            name,
        })
        .collect()
}


pub fn review_body(permission: &Permission) -> String {
    access_review_body(permission.verb, permission.group, permission.resource)
}


/// One to one onto the connector's error: the texts stay the ones the connector always had.
pub fn fetch_error_of(error: RbacError) -> FetchError {
    match error {
        RbacError::Malformed { category } => FetchError::ReviewMalformed { category },
        RbacError::TooLarge { max } => FetchError::TooLarge { max },
        RbacError::TooMany { what, max } => FetchError::TooMany { what, max },
        RbacError::Writable { verb, group, resource } => FetchError::WritableCredential { verb, group, resource },
        RbacError::Unverifiable { namespace, reason } => FetchError::RulesUnverifiable { namespace, reason },
        RbacError::NoNamespace => FetchError::MissingRead { resource: "namespaces" },
        RbacError::BadNamespace => FetchError::ReviewMalformed { category: Category::Data },
    }
}


/// The answer is read under `REVIEW_MAX_BYTES` and the run budget, then only `status.allowed` is taken, and it is required.
pub fn is_allowed(session: &mut Session, permission: &Permission) -> Result<bool, FetchError> {
    let reply = post_reply(session, REVIEW_PATH, &review_body(permission), REVIEW_MAX_BYTES)?;
    match reply.status {
        STATUS_OK | STATUS_CREATED => allowed_of(&reply.body).map_err(fetch_error_of),
        status => Err(FetchError::Status { status }),
    }
}


pub fn review_rules(session: &mut Session, namespace: &str) -> Result<(), FetchError> {
    let reply = post_reply(session, RULES_PATH, &rules_body(namespace), REVIEW_MAX_BYTES)?;
    match reply.status {
        STATUS_OK | STATUS_CREATED => judge_rules_status(namespace, &reply.body).map_err(fetch_error_of),
        status => Err(FetchError::Status { status }),
    }
}


/// Namespace names from one list request of `limit=max`, read under `namespace_list_cap(max)` and judged by `k8s-rbac`.
pub fn namespaces_of(session: &mut Session, max: usize) -> Result<Vec<String>, FetchError> {
    let limit = max.to_string();
    let reply = get_reply(session, NAMESPACES_PATH, &[("limit", limit.as_str())], namespace_list_cap(max))?;
    if reply.status != STATUS_OK {
        Err(FetchError::Status { status: reply.status })?;
    }
    judge_namespace_list(&reply.body, max).map_err(fetch_error_of)
}


/// The rules of every namespace are reviewed at every run (a namespace made later is covered); the first write right refuses the run.
pub fn check_rules(session: &mut Session, max_namespaces: usize) -> Result<(), FetchError> {
    let namespaces = namespaces_of(session, max_namespaces)?;
    namespaces.iter().try_for_each(|namespace| review_rules(session, namespace))
}


/// One deny-probe: `allowed: true` is `WritableCredential`; same session, deadline and byte budget as every other review.
pub fn deny_probe(session: &mut Session, probe: &Probe) -> Result<(), FetchError> {
    let reply = post_reply(session, REVIEW_PATH, &probe_body(probe), REVIEW_MAX_BYTES)?;
    match reply.status {
        STATUS_OK | STATUS_CREATED => judge_probe_answer(probe, &reply.body).map_err(fetch_error_of),
        status => Err(FetchError::Status { status }),
    }
}


/// The list rights first (`MissingRead`), then the rules review of every namespace, then the deny-probes; nothing is listed before all pass.
pub fn check_read_only(session: &mut Session, max_namespaces: usize) -> Result<(), FetchError> {
    read_permissions().iter().try_for_each(|permission| {
        if is_allowed(session, permission)? {
            Ok(())
        } else {
            Err(FetchError::MissingRead { resource: permission.name })
        }
    })?;
    check_rules(session, max_namespaces)?;
    PROBES.iter().try_for_each(|probe| deny_probe(session, probe))
}
