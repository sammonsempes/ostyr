use crate::bounded::malformed;
use crate::error::RbacError;
use crate::limits::REVIEW_MAX_BYTES;
use serde::Deserialize;
use serde_json::json;


#[derive(Debug, Deserialize)]
pub struct ReviewStatus {
    pub allowed: bool,
}


#[derive(Debug, Deserialize)]
pub struct ReviewAnswer {
    pub status: ReviewStatus,
}


/// The one SelfSubjectAccessReview body builder: no `namespace`, a cluster-wide question.
pub fn access_review_body(verb: &str, group: &str, resource: &str) -> String {
    json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SelfSubjectAccessReview",
        "spec": {"resourceAttributes": {"verb": verb, "group": group, "resource": resource}}
    })
    .to_string()
}


pub fn rules_body(namespace: &str) -> String {
    json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SelfSubjectRulesReview",
        "spec": {"namespace": namespace}
    })
    .to_string()
}


/// Only `status.allowed` is taken, and it is required; a body over `REVIEW_MAX_BYTES` is refused before parsing.
pub fn allowed_of(body: &[u8]) -> Result<bool, RbacError> {
    if body.len() as u64 > REVIEW_MAX_BYTES {
        Err(RbacError::TooLarge { max: REVIEW_MAX_BYTES })?;
    }
    Ok(serde_json::from_slice::<ReviewAnswer>(body).map_err(malformed)?.status.allowed)
}
