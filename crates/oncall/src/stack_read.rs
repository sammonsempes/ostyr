use crate::limits::{CONTAINER_ID_LEN, MAX_CONTAINERS, MAX_SERVICE_NAME};
use crate::stack_model::{Container, ContainerState, Health, Parsed, RestartPolicy};
use std::collections::BTreeMap;
use std::str::Split;


/// A full container id: 64 lowercase hex digits.
pub fn is_container_id(text: &str) -> bool {
    text.len() == CONTAINER_ID_LEN && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}


/// The grammar of a service name, for the lines and for the settings; no reserved name of the judge fits it.
pub fn is_service_name(text: &str) -> bool {
    text.len() <= MAX_SERVICE_NAME
        && text.starts_with(|first: char| first.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}


pub fn is_digits(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit())
}


pub fn state_of(text: &str) -> Option<ContainerState> {
    match text {
        "created" => Some(ContainerState::Created),
        "running" => Some(ContainerState::Running),
        "paused" => Some(ContainerState::Paused),
        "restarting" => Some(ContainerState::Restarting),
        "removing" => Some(ContainerState::Removing),
        "exited" => Some(ContainerState::Exited),
        "dead" => Some(ContainerState::Dead),
        _ => None,
    }
}


pub fn health_of(text: &str) -> Option<Health> {
    match text {
        "none" => Some(Health::Absent),
        "starting" => Some(Health::Starting),
        "healthy" => Some(Health::Healthy),
        "unhealthy" => Some(Health::Unhealthy),
        _ => None,
    }
}


pub fn policy_of(text: &str) -> Option<RestartPolicy> {
    match text {
        "no" => Some(RestartPolicy::No),
        "on-failure" => Some(RestartPolicy::OnFailure),
        "always" => Some(RestartPolicy::Always),
        "unless-stopped" => Some(RestartPolicy::UnlessStopped),
        _ => None,
    }
}


pub fn exit_code_of(text: &str) -> Option<i64> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    is_digits(digits).then(|| text.parse().ok()).flatten()
}


pub fn restarts_of(text: &str) -> Option<u64> {
    is_digits(text).then(|| text.parse().ok()).flatten()
}


/// Exactly seven fields, one space apart, each within its grammar.
pub fn parse_line(line: &str) -> Option<Container> {
    let mut fields = line.split(' ');
    let container = parse_fields(&mut fields)?;
    fields.next().is_none().then_some(container)
}


pub fn parse_fields(fields: &mut Split<'_, char>) -> Option<Container> {
    Some(Container {
        id: fields.next().filter(|text| is_container_id(text))?.to_string(),
        state: state_of(fields.next()?)?,
        health: health_of(fields.next()?)?,
        exit_code: exit_code_of(fields.next()?)?,
        restarts: restarts_of(fields.next()?)?,
        policy: policy_of(fields.next()?)?,
        service: fields.next().filter(|text| is_service_name(text))?.to_string(),
    })
}


pub fn first_field(line: &str) -> &str {
    line.split_once(' ').map_or(line, |(first, _)| first)
}


/// An id at the start of two lines, bad or past the cap included, refuses each of them; `starts` holds only the first `MAX_CONTAINERS` lines.
pub fn parse_containers(text: &str, asked: &[String]) -> Parsed {
    let mut starts: BTreeMap<&str, usize> = text
        .split_terminator('\n')
        .take(MAX_CONTAINERS)
        .map(|line| (first_field(line), 0))
        .collect();
    let total: usize = text.split_terminator('\n').fold(0, |count: usize, line| {
        if let Some(seen) = starts.get_mut(first_field(line)) {
            *seen = seen.saturating_add(1);
        }
        count.saturating_add(1)
    });
    let containers: Vec<Container> = text
        .split_terminator('\n')
        .filter_map(parse_line)
        .filter(|container| asked.contains(&container.id) && starts.get(container.id.as_str()) == Some(&1))
        .collect();
    Parsed {
        refused: total.saturating_sub(containers.len()),
        containers,
    }
}
