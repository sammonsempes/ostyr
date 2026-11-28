use crate::error::RbacError;
use crate::review::{access_review_body, allowed_of};


/// One deny-probe: a question the credential's subject must be refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    pub verb: &'static str,
    pub group: &'static str,
    pub resource: &'static str,
}


/// A `system:masters` subject passes any rules review (the privileged-group authorizer has no rule resolver), so these must be refused.
pub const PROBES: [Probe; 3] = [
    Probe {
        verb: "*",
        group: "*",
        resource: "*",
    },
    Probe {
        verb: "create",
        group: "rbac.authorization.k8s.io",
        resource: "clusterrolebindings",
    },
    Probe {
        verb: "impersonate",
        group: "",
        resource: "users",
    },
];


pub fn probe_body(probe: &Probe) -> String {
    access_review_body(probe.verb, probe.group, probe.resource)
}


/// `allowed: true` is a writable credential naming the probe's static fields; an unreadable answer is malformed.
pub fn judge_probe_answer(probe: &Probe, body: &[u8]) -> Result<(), RbacError> {
    if allowed_of(body)? {
        Err(RbacError::Writable {
            verb: probe.verb.to_owned(),
            group: probe.group.to_owned(),
            resource: probe.resource.to_owned(),
        })
    } else {
        Ok(())
    }
}
