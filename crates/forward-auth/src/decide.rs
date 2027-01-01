//! The decision: may this set of groups reach this host and path.

use crate::types::{Decision, Reason, Rights};
use percent_encoding::percent_decode_str;
use waf::validate::{check_host, check_path};


/// The fixed word of a reason, for logs and audits.
pub fn reason_word(reason: Reason) -> &'static str {
    match reason {
        Reason::BadHost => "bad_host",
        Reason::BadPath => "bad_path",
        Reason::NoService => "no_service",
        Reason::NoGroup => "no_group",
        Reason::NoRight => "no_right",
    }
}


/// The path decoded once, then through `waf` `check_path` (charset, no segment ending in a dot, no `//`, lowercase); `None` when anything is left over.
pub fn normalise_path(path: &str) -> Option<String> {
    String::from_utf8(percent_decode_str(path).collect())
        .ok()
        .and_then(|decoded| check_path(&decoded).ok())
}


/// A prefix covers the path when it is the root, the path itself or a parent segment of it: `/api` never covers `/apiv2`.
pub fn covers(prefix: &str, path: &str) -> bool {
    prefix.is_empty() || path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}


pub fn decide_checked(rights: &Rights, host: &str, path: &str, groups: &[String]) -> Decision {
    match rights
        .hosts
        .get(host)
        .and_then(|rules| rules.iter().find(|rule| covers(&rule.prefix, path)))
    {
        None => Decision::Deny(Reason::NoService),
        Some(_) if groups.is_empty() => Decision::Deny(Reason::NoGroup),
        Some(rule) if groups.iter().any(|group| rule.service.groups.contains(group)) => Decision::Allow {
            service: rule.service.name.clone(),
        },
        Some(_) => Decision::Deny(Reason::NoRight),
    }
}


/// The longest matching prefix decides alone: a user outside its groups is `NoRight`, never passed to a shorter prefix.
pub fn decide(rights: &Rights, host: &str, path: &str, groups: &[String]) -> Decision {
    match (check_host(host), normalise_path(path)) {
        (Err(_), _) => Decision::Deny(Reason::BadHost),
        (Ok(_), None) => Decision::Deny(Reason::BadPath),
        (Ok(lowered), Some(normalised)) => decide_checked(rights, &lowered, &normalised, groups),
    }
}
