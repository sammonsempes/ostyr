//! The rights file: every pass over the bytes, the grammars and the per-host rule index.

use crate::count::count_bounds;
use crate::error::{
    BAD_GROUP, BAD_HOST, BAD_NAME, BAD_PATH, CONFLICT, DUPLICATE_KEY, DUPLICATE_NAME, EMPTY_GROUPS, FORBIDDEN_CHARACTER, NO_HOST, NO_SERVICE,
    RIGHTS_FILE, SERVICES_KEY, TOO_LARGE,
};
use crate::limits::{MAX_GROUP_BYTES, MAX_NAME_BYTES, MAX_TEXT_BYTES};
use crate::types::{GroupSet, HostRules, RawFile, RawService, Rights, Rule, Service};
use core_config::error::ConfigError;
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use core_config::types::ConfigState;
use serde_path_to_error::{deserialize as deserialize_with_path, Path as FieldPath, Segment};
use std::collections::BTreeSet;
use std::sync::Arc;
use waf::validate::{check_host, check_path, prefix_key};


pub const INVALID_TEXT: &str = "the document is not a valid rights file";


pub const ROOT_PATH: &str = "the document";


pub const UNKNOWN_KEY: &str = "?";


pub const KNOWN_KEYS: [&str; 5] = [SERVICES_KEY, "name", "hosts", "paths", "groups"];


pub const DUPLICATE_MARK: &str = "duplicate mapping key";


pub const STATE_PREFIX: &str = "services.";


pub const ROOT_PREFIX: &str = "/";


pub const RULES: Rules<'static> = Rules {
    list_key: SERVICES_KEY,
    invalid_text: INVALID_TEXT,
    allow_flow: false,
    show_line: false,
};


/// A key of the format as shown, never a key taken from the document.
pub fn known_key(key: &str) -> &'static str {
    KNOWN_KEYS.iter().find(|known| **known == key).copied().unwrap_or(UNKNOWN_KEY)
}


/// The field path of a typed failure, with indexes and format keys only.
pub fn describe_path(path: &FieldPath) -> String {
    let text = path.iter().fold(String::new(), |text, segment| match segment {
        Segment::Seq { index } => format!("{text}[{index}]"),
        other => format!("{text}.{}", known_key(&other.to_string())),
    });
    match text.trim_start_matches('.') {
        "" => ROOT_PATH.to_owned(),
        shown => shown.to_owned(),
    }
}


/// Typed pass with `no_schema`: a bare number, boolean or null in a string field, an unknown, missing or repeated key, named by path only.
pub fn typed_pass(text: &str, file: &str) -> Result<RawFile, ConfigError> {
    let options = serde_saphyr::options! { no_schema: true, with_snippet: false };
    let mut field_path = ROOT_PATH.to_owned();
    let mut repeated = false;
    serde_saphyr::with_deserializer_from_str_with_options(text, options, |deserializer| {
        deserialize_with_path::<_, RawFile>(deserializer).map_err(|error| {
            field_path = describe_path(error.path());
            repeated = error.inner().to_string().contains(DUPLICATE_MARK);
            error.into_inner()
        })
    })
    .map_err(|_| {
        let reason = if repeated { DUPLICATE_KEY } else { INVALID_TEXT };
        refuse(file, format!("{field_path}: {reason}"))
    })
}


/// A group as Zitadel writes it: 1 to 64 bytes of letters, digits and `._:-`, never a leading `-`.
pub fn valid_group(group: &str) -> bool {
    !group.is_empty()
        && group.len() <= MAX_GROUP_BYTES
        && !group.starts_with('-')
        && group
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._:-".contains(character))
}


/// A service name: 1 to 64 bytes of lowercase letters, digits and `-`, never a leading `-`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && !name.starts_with('-')
        && name
            .chars()
            .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-')
}


/// The prefix keys of a service: its paths through `waf` `check_path` and `prefix_key`, or the root when none is written.
pub fn prefixes_of(paths: &[String]) -> Result<Vec<String>, &'static str> {
    if paths.is_empty() {
        Ok(vec![String::new()])
    } else {
        paths
            .iter()
            .map(|path| check_path(path).map(|checked| prefix_key(&checked).to_owned()))
            .collect::<Result<Vec<_>, _>>()
    }
}


/// One service through every grammar, or the named reason it is refused.
pub fn convert_service(raw: RawService) -> Result<Service, &'static str> {
    let name = valid_name(&raw.name).then_some(raw.name).ok_or(BAD_NAME)?;
    let hosts = raw
        .hosts
        .iter()
        .map(|host| check_host(host))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| BAD_HOST)?;
    let prefixes = prefixes_of(&raw.paths).map_err(|_| BAD_PATH)?;
    if hosts.is_empty() {
        Err(NO_HOST)
    } else if raw.groups.is_empty() {
        Err(EMPTY_GROUPS)
    } else if !raw.groups.iter().all(|group| valid_group(group)) {
        Err(BAD_GROUP)
    } else {
        Ok(Service {
            name,
            hosts,
            prefixes,
            groups: raw.groups.into_iter().collect(),
        })
    }
}


pub fn refuse_service(file: &str, index: usize, reason: &str) -> ConfigError {
    refuse(file, format!("{SERVICES_KEY}[{index}]: {reason}"))
}


/// Every service converted; the first refusal refuses the whole file.
pub fn convert_all(file: &str, raw: Vec<RawService>) -> Result<Vec<Arc<Service>>, ConfigError> {
    raw.into_iter()
        .enumerate()
        .map(|(index, service)| {
            convert_service(service)
                .map(Arc::new)
                .map_err(|reason| refuse_service(file, index, reason))
        })
        .collect()
}


/// The first service whose name an earlier one already has.
pub fn first_repeated_name(services: &[Arc<Service>]) -> Option<usize> {
    let mut seen = BTreeSet::new();
    services.iter().position(|service| !seen.insert(service.name.as_str()))
}


/// Adds a service's rules to the host index; a host and prefix already held with other groups is a conflict, with the same groups it is kept once.
pub fn add_rules(file: &str, index: usize, index_so_far: HostRules, service: &Arc<Service>) -> Result<HostRules, ConfigError> {
    service
        .hosts
        .iter()
        .flat_map(|host| service.prefixes.iter().map(move |prefix| (host, prefix)))
        .try_fold(index_so_far, |mut hosts, (host, prefix)| {
            let rules = hosts.entry(host.clone()).or_default();
            match rules.iter().find(|rule| &rule.prefix == prefix) {
                Some(rule) if rule.service.groups != service.groups => Err(refuse_service(file, index, CONFLICT)),
                Some(_) => Ok(hosts),
                None => {
                    rules.push(Rule {
                        prefix: prefix.clone(),
                        service: Arc::clone(service),
                    });
                    Ok(hosts)
                }
            }
        })
}


/// The longest prefix first, so the first rule that covers a path is the one that decides.
pub fn sort_rules(mut hosts: HostRules) -> HostRules {
    hosts
        .values_mut()
        .for_each(|rules| rules.sort_by(|left, right| right.prefix.len().cmp(&left.prefix.len()).then_with(|| left.prefix.cmp(&right.prefix))));
    hosts
}


/// Grammars, unique names and the host index; any refused entry refuses the whole file.
pub fn validate_file(file: &str, parsed: RawFile) -> Result<Rights, ConfigError> {
    let services = convert_all(file, parsed.services)?;
    if services.is_empty() {
        Err(refuse(file, NO_SERVICE.to_owned()))
    } else if let Some(index) = first_repeated_name(&services) {
        Err(refuse_service(file, index, DUPLICATE_NAME))
    } else {
        let hosts = services
            .iter()
            .enumerate()
            .try_fold(HostRules::new(), |hosts, (index, service)| add_rules(file, index, hosts, service))?;
        Ok(Rights {
            services,
            hosts: sort_rules(hosts),
        })
    }
}


pub fn refuse_forbidden_characters(text: &str, file: &str) -> Result<(), ConfigError> {
    if text.contains(['%', '#']) {
        Err(refuse(file, FORBIDDEN_CHARACTER.to_owned()))
    } else {
        Ok(())
    }
}


/// Every pass over exactly these bytes: size, byte allowlist, `%` and `#`, YAML features, counts, typed parse, validation.
pub fn parse_rights_text(text: &str) -> Result<Rights, ConfigError> {
    if text.len() > MAX_TEXT_BYTES {
        Err(refuse(RIGHTS_FILE, TOO_LARGE.to_owned()))
    } else {
        refuse_forbidden_bytes(text, RIGHTS_FILE)?;
        refuse_forbidden_characters(text, RIGHTS_FILE)?;
        refuse_features(text, RIGHTS_FILE, RULES)?;
        count_bounds(text, RIGHTS_FILE)?;
        validate_file(RIGHTS_FILE, typed_pass(text, RIGHTS_FILE)?)
    }
}


pub fn display_prefix(prefix: &str) -> &str {
    if prefix.is_empty() {
        ROOT_PREFIX
    } else {
        prefix
    }
}


/// One key per service, so a changed host, path or group is in the audited diff.
pub fn rights_state(rights: &Rights) -> ConfigState {
    rights
        .services
        .iter()
        .map(|service| {
            let groups: &GroupSet = &service.groups;
            let prefixes: Vec<&str> = service.prefixes.iter().map(|prefix| display_prefix(prefix)).collect();
            (
                format!("{STATE_PREFIX}{}", service.name),
                format!(
                    "hosts={} paths={} groups={}",
                    service.hosts.join(","),
                    prefixes.join(","),
                    groups.iter().map(String::as_str).collect::<Vec<_>>().join(",")
                ),
            )
        })
        .collect()
}
