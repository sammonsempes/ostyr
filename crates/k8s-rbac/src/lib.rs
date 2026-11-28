//! The pure read-only judge of a Kubernetes SelfSubjectRulesReview, shared by every crate that must refuse a write-capable credential.


pub mod bounded;
pub mod error;
pub mod grammar;
pub mod limits;
pub mod namespaces;
pub mod probe;
pub mod review;
pub mod rules;
