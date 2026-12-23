//! The bounds of the deployment file, counted on the YAML events before any typed value is built.

use crate::error::{DEPLOYMENTS_FILE, INVALID_DOCUMENT, TOO_DEEP, TOO_MANY_DEPLOYMENTS, TOO_MANY_DEVICES, TOO_MANY_WAVES, TOO_MANY_WAVE_DEVICES};
use crate::limits::{MAX_DEPLOYMENTS, MAX_DEPLOYMENT_DEVICES, MAX_WAVES, MAX_WAVE_DEVICES};
use core_config::error::ConfigError;
use core_config::strict::{is_node_start, refuse};
use serde_saphyr::granit_parser::{Event, Parser, ScanError, Span};


/// The depth at which an entry of `deployments:` starts.
pub const DEPLOYMENT_DEPTH: usize = 2;


/// The depth at which an entry of `waves:` starts.
pub const WAVE_DEPTH: usize = 4;


/// The depth at which an entry of `devices:` starts; nothing in the format nests deeper.
pub const DEVICE_DEPTH: usize = 6;


/// The nesting depth and the counts of the file, of the current deployment and of the current wave.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    pub depth: usize,
    pub deployments: usize,
    pub waves: usize,
    pub deployment_devices: usize,
    pub wave_devices: usize,
}


/// The count after one event, or the bound it exceeds.
pub fn count_step(count: Count, event: &Event<'_>) -> Result<Count, &'static str> {
    let starts = is_node_start(event);
    let entered = match event {
        Event::SequenceStart(..) | Event::MappingStart(..) => count.depth.saturating_add(1),
        Event::SequenceEnd | Event::MappingEnd => count.depth.saturating_sub(1),
        _ => count.depth,
    };
    let moved = Count { depth: entered, ..count };
    let counted = match count.depth {
        DEPLOYMENT_DEPTH if starts => Count {
            deployments: count.deployments.saturating_add(1),
            waves: 0,
            deployment_devices: 0,
            ..moved
        },
        WAVE_DEPTH if starts => Count {
            waves: count.waves.saturating_add(1),
            wave_devices: 0,
            ..moved
        },
        DEVICE_DEPTH if starts => Count {
            deployment_devices: count.deployment_devices.saturating_add(1),
            wave_devices: count.wave_devices.saturating_add(1),
            ..moved
        },
        _ => moved,
    };
    [
        (counted.depth, DEVICE_DEPTH, TOO_DEEP),
        (counted.deployments, MAX_DEPLOYMENTS, TOO_MANY_DEPLOYMENTS),
        (counted.waves, MAX_WAVES, TOO_MANY_WAVES),
        (counted.wave_devices, MAX_WAVE_DEVICES, TOO_MANY_WAVE_DEVICES),
        (counted.deployment_devices, MAX_DEPLOYMENT_DEVICES, TOO_MANY_DEVICES),
    ]
    .into_iter()
    .find(|(found, max, _)| found > max)
    .map_or(Ok(counted), |(_, _, reason)| Err(reason))
}


pub fn count_item(count: Count, item: Result<(Event<'_>, Span), ScanError>) -> Result<Count, &'static str> {
    item.map_err(|_| INVALID_DOCUMENT).and_then(|(event, _)| count_step(count, &event))
}


/// Refuses the whole file at the first count over its bound, naming the bound.
pub fn count_bounds(text: &str) -> Result<(), ConfigError> {
    Parser::new_from_str(text)
        .try_fold(Count::default(), count_item)
        .map(drop)
        .map_err(|reason| refuse(DEPLOYMENTS_FILE, reason.to_owned()))
}
