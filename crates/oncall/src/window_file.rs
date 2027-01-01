use crate::api::{FIRST_YEAR, LAST_YEAR};
use crate::error::OncallError;
use crate::limits::{MAX_ASSETS, MAX_ASSET_BYTES, MAX_NAME_LEN, MAX_SILENCE_SECONDS, MAX_SILENCE_START_SECONDS, MAX_TEXT_LEN, MAX_WINDOWS};
use crate::model::{RefusedWindow, Window};
use crate::silence_file::{check_ascii, refusal_reason, INVALID_SYNTAX};
use crate::validate::check_between;
use chrono::{DateTime, Datelike, Duration, Utc};
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::strict::refuse;
use serde::de::{Deserializer, Error, IgnoredAny, SeqAccess};
use serde::Deserialize;
use serde_untagged::UntaggedEnumVisitor;
use std::collections::BTreeSet;


pub const TOO_MANY_WINDOWS: &str = "too many windows";


pub const TOO_MANY_ASSETS: &str = "too many assets";


pub const INDEX_SEPARATOR: char = ':';


/// Reads at most `MAX_ASSETS + 1` assets as `IgnoredAny`, so the asset after the cap is never built.
pub fn count_assets<'de, Source>(deserializer: Source) -> Result<Vec<IgnoredAny>, Source::Error>
where
    Source: Deserializer<'de>,
{
    UntaggedEnumVisitor::new()
        .expecting("a sequence of assets")
        .seq(|mut seq| {
            let items = std::iter::from_fn(|| seq.next_element::<IgnoredAny>().transpose())
                .take(MAX_ASSETS as usize + 1)
                .collect::<Result<Vec<IgnoredAny>, _>>()?;
            (items.len() <= MAX_ASSETS as usize)
                .then_some(items)
                .ok_or_else(|| Error::custom(TOO_MANY_ASSETS))
        })
        .deserialize(deserializer)
}


/// Reads at most `MAX_WINDOWS + 1` windows, each as its asset count only; an asset error carries the window index.
pub fn count_windows<'de, Source>(deserializer: Source) -> Result<Vec<CountWindow>, Source::Error>
where
    Source: Deserializer<'de>,
{
    UntaggedEnumVisitor::new()
        .expecting("a sequence of windows")
        .seq(|mut seq| {
            let items = (0..=MAX_WINDOWS as usize)
                .map_while(|index| {
                    seq.next_element::<CountWindow>()
                        .map_err(|error| Error::custom(format!("{index}{INDEX_SEPARATOR}{error}")))
                        .transpose()
                })
                .collect::<Result<Vec<CountWindow>, _>>()?;
            (items.len() <= MAX_WINDOWS as usize)
                .then_some(items)
                .ok_or_else(|| Error::custom(TOO_MANY_WINDOWS))
        })
        .deserialize(deserializer)
}


/// Pass 1 mirror of a `Window`: only the asset count; every other key is ignored here and judged by the typed pass.
#[derive(Debug, Deserialize)]
pub struct CountWindow {
    #[serde(default, deserialize_with = "count_assets")]
    pub assets: Vec<IgnoredAny>,
}


/// Pass 1 mirror of the file: only the windows and their asset counts.
#[derive(Debug, Deserialize)]
pub struct CountFile {
    #[serde(default, deserialize_with = "count_windows")]
    pub windows: Vec<CountWindow>,
}


/// The fixed refusal of a pass 1 error: which cap was hit and where, never the erased parser text.
pub fn count_refusal(file: &str, message: &str) -> ConfigError {
    let asset_window = message
        .split_once(INDEX_SEPARATOR)
        .filter(|(_, rest)| rest.starts_with(TOO_MANY_ASSETS))
        .and_then(|(index, _)| index.parse::<usize>().ok());
    if message.starts_with(TOO_MANY_WINDOWS) {
        refuse(file, format!("windows[{MAX_WINDOWS}]: {TOO_MANY_WINDOWS}"))
    } else if let Some(index) = asset_window {
        refuse(file, format!("windows[{index}].assets: {TOO_MANY_ASSETS}"))
    } else {
        refuse(file, INVALID_SYNTAX.to_owned())
    }
}


/// Pass 1: counts the windows and each window's assets without building them.
pub fn count_window_entries(text: &str, file: &str) -> Result<(), ConfigError> {
    parse_document::<CountFile>(text, file)
        .map(drop)
        .map_err(|error| count_refusal(file, parse_message(&error)))
}


/// The parser message of a parse error, empty for any other error.
pub fn parse_message(error: &ConfigError) -> &str {
    match error {
        ConfigError::Parse { message, .. } => message,
        _ => "",
    }
}


pub fn check_window_year(moment: DateTime<Utc>) -> Result<(), OncallError> {
    if (FIRST_YEAR..=LAST_YEAR).contains(&moment.year()) {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field: "window year" })
    }
}


/// ASCII text, distinct assets, years 0 to 9999, start before end, at most 30 days long, starting at most 30 days ahead.
pub fn validate_window_listed(window: &Window, now: DateTime<Utc>) -> Result<(), OncallError> {
    check_ascii("window name", &window.name, MAX_NAME_LEN)?;
    check_ascii("window author", &window.author, MAX_NAME_LEN)?;
    check_ascii("window reason", &window.reason, MAX_TEXT_LEN)?;
    check_between("window assets", window.assets.len() as u64, 1, MAX_ASSETS)?;
    window
        .assets
        .iter()
        .try_for_each(|asset| check_ascii("window asset", asset, MAX_ASSET_BYTES))?;
    let distinct: BTreeSet<&str> = window.assets.iter().map(String::as_str).collect();
    check_window_year(window.starts_at)?;
    check_window_year(window.ends_at)?;
    let horizon = now
        .checked_add_signed(Duration::seconds(MAX_SILENCE_START_SECONDS))
        .ok_or(OncallError::InvalidSetting { field: "window start" })?;
    if distinct.len() != window.assets.len() {
        Err(OncallError::InvalidSetting { field: "window asset" })
    } else if window.starts_at >= window.ends_at {
        Err(OncallError::InvalidSetting { field: "window range" })
    } else if window.ends_at.signed_duration_since(window.starts_at) > Duration::seconds(MAX_SILENCE_SECONDS) {
        Err(OncallError::InvalidSetting { field: "window duration" })
    } else if window.starts_at > horizon {
        Err(OncallError::InvalidSetting { field: "window start" })
    } else {
        Ok(())
    }
}


/// The windows that pass and the index and fixed reason of each one skipped alone; the log gets a count, never a name.
pub fn split_windows(windows: Vec<Window>, now: DateTime<Utc>) -> (Vec<Window>, Vec<RefusedWindow>) {
    let (kept, refused): (Vec<_>, Vec<_>) = windows
        .into_iter()
        .enumerate()
        .map(|(index, window)| match validate_window_listed(&window, now) {
            Ok(()) => Ok(window),
            Err(error) => Err(RefusedWindow {
                index,
                reason: refusal_reason(&error),
            }),
        })
        .partition(Result::is_ok);
    let skipped_windows = refused.len();
    if skipped_windows > 0 {
        tracing::warn!(skipped_windows, "maintenance windows refused and skipped");
    }
    (
        kept.into_iter().flatten().collect(),
        refused.into_iter().filter_map(Result::err).collect(),
    )
}
