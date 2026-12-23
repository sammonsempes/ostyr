//! The bounds and the number spelling of the deployment file, checked on the YAML events before any typed value is built.

use crate::deploy_file::DEPLOYMENTS_KEY;
use crate::error::{
    DEPLOYMENTS_FILE, INVALID_DOCUMENT, NOT_DECIMAL, TOO_DEEP, TOO_MANY_DEPLOYMENTS, TOO_MANY_DEVICES, TOO_MANY_WAVES, TOO_MANY_WAVE_DEVICES,
};
use crate::limits::{MAX_DEPLOYMENTS, MAX_DEPLOYMENT_DEVICES, MAX_WAVES, MAX_WAVE_DEVICES};
use core_config::error::ConfigError;
use core_config::strict::{is_node_start, refuse};
use serde_saphyr::granit_parser::{Event, Parser, ScalarStyle, ScanError, Span};


/// The depth at which an entry of `deployments:` starts.
pub const DEPLOYMENT_DEPTH: usize = 2;


/// The depth of the keys and values of a deployment.
pub const DEPLOYMENT_KEY_DEPTH: usize = 3;


/// The depth at which an entry of `waves:` starts.
pub const WAVE_DEPTH: usize = 4;


/// The depth of the keys and values of a wave.
pub const WAVE_KEY_DEPTH: usize = 5;


/// The keys whose value is a number.
pub const NUMBER_KEYS: [&str; 3] = ["settle_seconds", "stop_after_failures", "soak_seconds"];


/// The depth at which an entry of `devices:` starts; nothing in the format nests deeper.
pub const DEVICE_DEPTH: usize = 6;


/// Where the walk is in one mapping: a value comes next or not, and the number key it belongs to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pair {
    pub value_next: bool,
    pub number_key: Option<&'static str>,
}


/// The nesting depth and the counts of the file, of the current deployment and of the current wave, and the pair each of the two is in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    pub depth: usize,
    pub deployments: usize,
    pub waves: usize,
    pub deployment_devices: usize,
    pub wave_devices: usize,
    pub deployment_pair: Pair,
    pub wave_pair: Pair,
}


/// Plain ASCII digits as written: no sign, base prefix, separator, exponent or quotes.
pub fn is_plain_decimal(event: &Event<'_>) -> bool {
    matches!(event, Event::Scalar(value, ScalarStyle::Plain, ..) if value.bytes().all(|byte| byte.is_ascii_digit()))
}


/// The pair after one node of its mapping, or the number key whose value is not plain decimal digits.
pub fn pair_step(pair: Pair, event: &Event<'_>) -> Result<Pair, &'static str> {
    match (pair.number_key, event) {
        (Some(key), _) if !is_plain_decimal(event) => Err(key),
        (None, Event::Scalar(value, ..)) if !pair.value_next => Ok(Pair {
            value_next: true,
            number_key: NUMBER_KEYS.into_iter().find(|key| value == key),
        }),
        _ => Ok(Pair {
            value_next: !pair.value_next,
            number_key: None,
        }),
    }
}


/// The key of the refused number behind its deployment and wave, as the typed pass names a place.
pub fn number_refusal(place: &str, key: &str) -> String {
    format!("{place}.{key}: {NOT_DECIMAL}")
}


/// Follows the keys and values of the current deployment and of the current wave.
pub fn number_step(count: Count, event: &Event<'_>) -> Result<Count, String> {
    let deployment = format!("{DEPLOYMENTS_KEY}[{}]", count.deployments.saturating_sub(1));
    match count.depth {
        DEPLOYMENT_KEY_DEPTH if is_node_start(event) => pair_step(count.deployment_pair, event)
            .map(|deployment_pair| Count { deployment_pair, ..count })
            .map_err(|key| number_refusal(&deployment, key)),
        WAVE_KEY_DEPTH if is_node_start(event) => pair_step(count.wave_pair, event)
            .map(|wave_pair| Count { wave_pair, ..count })
            .map_err(|key| number_refusal(&format!("{deployment}.waves[{}]", count.waves.saturating_sub(1)), key)),
        _ => Ok(count),
    }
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


pub fn count_item(count: Count, item: Result<(Event<'_>, Span), ScanError>) -> Result<Count, String> {
    let (event, _) = item.map_err(|_| INVALID_DOCUMENT.to_owned())?;
    count_step(number_step(count, &event)?, &event).map_err(str::to_owned)
}


/// Refuses the whole file at the first count over its bound, naming the bound, or at the first number not in plain digits, naming its key.
pub fn count_bounds(text: &str) -> Result<(), ConfigError> {
    Parser::new_from_str(text)
        .try_fold(Count::default(), count_item)
        .map(drop)
        .map_err(|reason| refuse(DEPLOYMENTS_FILE, reason))
}
