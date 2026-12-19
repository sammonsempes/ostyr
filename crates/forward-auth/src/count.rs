//! Pass 1: the bounds, counted on the YAML events before any typed value is built.

use crate::error::{INVALID_FILE, LIST_BOUNDS, NOT_A_LIST, TOO_MANY_SERVICES};
use crate::limits::{ENTRY_DEPTH, ENTRY_LIST_DEPTH, LIST_DEPTH, MAX_SERVICES};
use core_config::error::ConfigError;
use core_config::strict::{is_node_start, refuse, KEY_VALUE_PAIR};
use serde_saphyr::granit_parser::{Event, Parser, ScanError, Span};


/// Where the walk is: the nesting depth, the services seen, the limit of the list being read and its length so far.
#[derive(Debug, Clone, Copy)]
pub struct Count {
    pub depth: usize,
    pub services: usize,
    pub pending: Option<(usize, &'static str)>,
    pub active: Option<(usize, &'static str)>,
    pub length: usize,
    pub nodes: usize,
}


pub const START: Count = Count {
    depth: 0,
    services: 0,
    pending: None,
    active: None,
    length: 0,
    nodes: 0,
};


/// The limit and reason of a service key that holds a list.
pub fn bound_of(key: &str) -> Option<(usize, &'static str)> {
    LIST_BOUNDS
        .iter()
        .find(|(name, _, _)| *name == key)
        .map(|(_, limit, reason)| (*limit, *reason))
}


pub fn scalar_bound(event: &Event<'_>) -> Option<(usize, &'static str)> {
    match event {
        Event::Scalar(key, ..) => bound_of(key),
        _ => None,
    }
}


/// The count after one event, or the named bound it exceeds; a list key whose value is not a list (an empty `paths:`) is refused, never read as empty.
pub fn count_step(count: Count, event: &Event<'_>) -> Result<Count, &'static str> {
    let at_entry = count.depth == ENTRY_DEPTH && is_node_start(event);
    let is_key = at_entry && count.nodes.is_multiple_of(KEY_VALUE_PAIR);
    let is_value = at_entry && !is_key;
    let is_list = matches!(event, Event::SequenceStart(..));
    let opens_list = is_value && is_list;
    let item = count.depth == LIST_DEPTH && is_node_start(event);
    let opens_service = count.depth == ENTRY_LIST_DEPTH && matches!(event, Event::MappingStart(..));
    let counted = Count {
        depth: match event {
            Event::SequenceStart(..) | Event::MappingStart(..) => count.depth.saturating_add(1),
            Event::SequenceEnd | Event::MappingEnd => count.depth.saturating_sub(1),
            _ => count.depth,
        },
        services: count.services.saturating_add(usize::from(opens_service)),
        pending: if is_key {
            scalar_bound(event)
        } else if is_value {
            None
        } else {
            count.pending
        },
        active: if opens_list { count.pending } else { count.active },
        length: if opens_list { 0 } else { count.length.saturating_add(usize::from(item)) },
        nodes: if opens_service {
            0
        } else {
            count.nodes.saturating_add(usize::from(at_entry))
        },
    };
    match counted.active {
        _ if counted.services > MAX_SERVICES => Err(TOO_MANY_SERVICES),
        _ if is_value && count.pending.is_some() && !is_list => Err(NOT_A_LIST),
        Some((limit, reason)) if item && counted.length > limit => Err(reason),
        _ => Ok(counted),
    }
}


pub fn count_item(count: Count, item: Result<(Event<'_>, Span), ScanError>) -> Result<Count, &'static str> {
    item.map_err(|_| INVALID_FILE).and_then(|(event, _)| count_step(count, &event))
}


/// Refuses the file at the first list or service count over its bound, naming the bound.
pub fn count_bounds(text: &str, file: &str) -> Result<(), ConfigError> {
    Parser::new_from_str(text)
        .try_fold(START, count_item)
        .map(drop)
        .map_err(|reason| refuse(file, reason.to_owned()))
}
