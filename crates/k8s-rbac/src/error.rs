use serde_json::error::Category;
use thiserror::Error;


/// Fixed text only: never a `serde_json::Error` and never an uncut peer text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RbacError {
    #[error("the access review answer is malformed ({category:?})")]
    Malformed { category: Category },
    #[error("an answer is above the {max} byte limit")]
    TooLarge { max: u64 },
    #[error("the review lists more than {max} {what}")]
    TooMany { what: &'static str, max: usize },
    #[error("the credential may {verb} {resource} (group \"{group}\")")]
    Writable { verb: String, group: String, resource: String },
    #[error("the rights of namespace {namespace} cannot be verified: {reason}")]
    Unverifiable { namespace: String, reason: &'static str },
    #[error("the cluster lists no namespace")]
    NoNamespace,
    #[error("the namespace is not an RFC 1123 label")]
    BadNamespace,
}
