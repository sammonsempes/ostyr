//! The intel trigger of `hunt.yaml` (T958B): its settings and the tenant's live IP and CIDR indicator set. No hunt runs here.


use crate::types::CollectFn;
use intel_feeds::config::{
    default_retro_max_matches, default_retro_rows_to_group, default_retro_rows_to_read, default_retro_seconds, ClickhouseConfig,
};
use intel_feeds::limits::{MAX_READ_ROWS, MAX_RETRO_VALUE_BYTES};
use intel_feeds::model::{Ioc, IocType};
use intel_feeds::read::{collect_iocs_timed, total_bad, BadRows, ReadError, DEFAULT_CAPS};
use intel_feeds::retro::{validate_retro, RetroError, RetroSettings};
use intel_feeds::types::ElapsedFn;
use metric_alerts::fetch::{load_fetch_settings, FetchError};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;
use thiserror::Error;
use time::OffsetDateTime;
use tracing::warn;


pub const MIN_INTEL_HISTORY_SECONDS: u64 = 86_400;


/// 90 days: the events table TTL must cover it, or the hunt sees less.
pub const MAX_INTEL_HISTORY_SECONDS: u64 = 7_776_000;


pub const MAX_NEW_PER_ROUND_CEILING: usize = 1_000;


/// An IP or CIDR value in ASCII bytes, the bound of the retro value list.
pub const MAX_VALUE_BYTES: usize = MAX_RETRO_VALUE_BYTES;


pub fn default_max_new_per_round() -> usize {
    MAX_NEW_PER_ROUND_CEILING
}


/// `intel_trigger` of `hunt.yaml` (absent: off): one reader per tenant (never the loader's user), the events table, the long window and the retro budget; every reader field is start-only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelTrigger {
    pub readers: Vec<ClickhouseConfig>,
    pub events_database: String,
    pub events_table: String,
    pub history_seconds: u64,
    #[serde(default = "default_retro_max_matches")]
    pub max_matches: usize,
    #[serde(default = "default_retro_seconds")]
    pub max_execution_seconds: u32,
    #[serde(default = "default_retro_rows_to_read")]
    pub max_rows_to_read: u64,
    #[serde(default = "default_retro_rows_to_group")]
    pub max_rows_to_group_by: u64,
    #[serde(default = "default_max_new_per_round")]
    pub max_new_per_round: usize,
}


#[derive(Debug, Error)]
pub enum IntelTriggerError {
    #[error("history_seconds must be {MIN_INTEL_HISTORY_SECONDS} to {MAX_INTEL_HISTORY_SECONDS}")]
    History,
    #[error("max_new_per_round must be 1 to {MAX_NEW_PER_ROUND_CEILING}")]
    MaxNew,
    #[error("readers must not be empty")]
    NoReaders,
    #[error("a reader's tenant is not in tenants")]
    ReaderTenant,
    #[error("two readers for one tenant")]
    DuplicateReader,
    #[error("a reader's user is the hunt-packs ClickHouse user")]
    ReaderIsLoader,
    #[error("reader or retro budget refused")]
    Retro(#[from] RetroError),
}


/// Why a reader is refused at use, whatever `validate_intel_trigger` said at load.
#[derive(Debug, Error)]
pub enum ReaderUseError {
    #[error("the hunt ClickHouse settings could not be read")]
    Loader(#[source] FetchError),
    #[error("the reader's user is the hunt-packs ClickHouse user")]
    SameUser,
}


/// Why a tenant's indicator read failed: a fixed name, never the server's text.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IndicatorError {
    #[error("more than {MAX_READ_ROWS} live indicators")]
    TooManyRows,
    #[error("indicator read failed: {0}")]
    Read(&'static str),
}


/// One tenant's live IP and CIDR values; `refused`, `domains`, `other_types` and `gap` count what was left out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IndicatorSet {
    pub values: BTreeSet<(&'static str, String)>,
    pub refused: usize,
    pub domains: usize,
    pub other_types: usize,
    pub gap: BadRows,
}


/// The retro settings of one reader.
pub fn retro_settings_for(trigger: &IntelTrigger, reader: &ClickhouseConfig) -> RetroSettings {
    RetroSettings {
        reader: reader.clone(),
        events_database: trigger.events_database.clone(),
        events_table: trigger.events_table.clone(),
        max_matches: trigger.max_matches,
        max_execution_seconds: trigger.max_execution_seconds,
        max_rows_to_read: trigger.max_rows_to_read,
        max_rows_to_group_by: trigger.max_rows_to_group_by,
    }
}


/// Bounds, one reader per tenant of `tenants`, no reader on `loader_user`, and `validate_retro` for each reader.
pub fn validate_intel_trigger(trigger: &IntelTrigger, tenants: &[String], loader_user: &str) -> Result<(), IntelTriggerError> {
    if !(MIN_INTEL_HISTORY_SECONDS..=MAX_INTEL_HISTORY_SECONDS).contains(&trigger.history_seconds) {
        Err(IntelTriggerError::History)
    } else if !(1..=MAX_NEW_PER_ROUND_CEILING).contains(&trigger.max_new_per_round) {
        Err(IntelTriggerError::MaxNew)
    } else if trigger.readers.is_empty() {
        Err(IntelTriggerError::NoReaders)
    } else {
        trigger
            .readers
            .iter()
            .try_fold(BTreeSet::new(), |mut seen, reader| {
                tenants.contains(&reader.tenant).then_some(()).ok_or(IntelTriggerError::ReaderTenant)?;
                (reader.user != loader_user).then_some(()).ok_or(IntelTriggerError::ReaderIsLoader)?;
                validate_retro(&retro_settings_for(trigger, reader))?;
                seen.insert(reader.tenant.as_str())
                    .then_some(seen)
                    .ok_or(IntelTriggerError::DuplicateReader)
            })
            .map(drop)
    }
}


/// ASCII `[0-9a-f.:/]{1,43}`.
pub fn value_ok(value: &str) -> bool {
    (1..=MAX_VALUE_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) || matches!(byte, b'.' | b':' | b'/'))
}


/// The stored name of an IP or CIDR type; a domain or any other type has none.
pub fn network_type(ioc_type: IocType) -> Option<&'static str> {
    match ioc_type {
        IocType::Ipv4 => Some("ipv4"),
        IocType::Ipv6 => Some("ipv6"),
        IocType::Cidr => Some("cidr"),
        IocType::Domain | IocType::Url | IocType::Md5 | IocType::Sha1 | IocType::Sha256 => None,
    }
}


/// One read line into the set: a domain is counted, a line or value that fails is refused alone and counted.
pub fn add_line(mut set: IndicatorSet, line: &str) -> IndicatorSet {
    match serde_json::from_str::<Ioc>(line) {
        Ok(ioc) if ioc.ioc_type == IocType::Domain => set.domains += 1,
        Ok(ioc) => match network_type(ioc.ioc_type) {
            Some(name) if value_ok(&ioc.value) => {
                set.values.insert((name, ioc.value));
            }
            Some(_) => set.refused += 1,
            None => set.other_types += 1,
        },
        Err(_) => set.refused += 1,
    }
    set
}


/// A read failure as a fixed name.
pub fn failure_name(error: &ReadError) -> &'static str {
    match error {
        ReadError::Setup(_) => "setup",
        ReadError::Statement(_) => "statement",
        ReadError::Refused(_) => "refused",
        ReadError::Body(_) => "body",
        ReadError::TooManyRows(_) => "too_many_rows",
        ReadError::ScanCapHit(_) => "scan_cap",
        ReadError::TooManyBytes(_) => "too_many_bytes",
        ReadError::ExceptionInBody => "exception_in_body",
        ReadError::MalformedReply => "malformed_reply",
        ReadError::ReaderProfileChanged(_) => "reader_profile_changed",
        ReadError::Output(_) => "output",
    }
}


/// The tenant's live set through `collect`: more than `MAX_READ_ROWS` lines, or a read failure, is a named error for that tenant.
pub fn indicators_via(
    collect: CollectFn,
    reader: &ClickhouseConfig,
    now: OffsetDateTime,
    elapsed: &ElapsedFn,
) -> Result<IndicatorSet, IndicatorError> {
    let collected = collect(reader, now, DEFAULT_CAPS, elapsed).map_err(|error| match error {
        ReadError::TooManyRows(_) => IndicatorError::TooManyRows,
        other => IndicatorError::Read(failure_name(&other)),
    })?;
    (collected.lines.len() <= MAX_READ_ROWS)
        .then_some(())
        .ok_or(IndicatorError::TooManyRows)?;
    let counted = collected.lines.iter().fold(IndicatorSet::default(), |set, line| add_line(set, line));
    let set = IndicatorSet {
        gap: collected.bad,
        ..counted
    };
    let (tenant, kept, gap_total) = (reader.tenant.as_str(), set.values.len(), total_bad(&set.gap));
    let (refused, domains, other_types, gap) = (set.refused, set.domains, set.other_types, set.gap);
    let left_out = domains + other_types;
    if gap_total > 0 {
        warn!("intel trigger {tenant}: {gap_total} stored row(s) refused by the reader: {gap:?}");
    }
    if refused > 0 {
        warn!("intel trigger {tenant}: {refused} indicator(s) refused by the value grammar");
    }
    if left_out > 0 {
        warn!("intel trigger {tenant}: {domains} domain, {other_types} url or hash left out ({kept} read)");
    }
    Ok(set)
}


/// The production read: intel-feeds' `collect_iocs_timed` on the tenant's reader.
pub fn live_indicators(reader: &ClickhouseConfig, now: OffsetDateTime, elapsed: &ElapsedFn) -> Result<IndicatorSet, IndicatorError> {
    indicators_via(collect_iocs_timed, reader, now, elapsed)
}


/// The reader's user against the user of the hunt's own `clickhouse_settings`, read again now: the file can change without a `hunt.yaml` reload.
pub fn check_reader_at_use(reader: &ClickhouseConfig, clickhouse_settings: &Path) -> Result<(), ReaderUseError> {
    let loader = load_fetch_settings(clickhouse_settings).map_err(ReaderUseError::Loader)?;
    (loader.user != reader.user).then_some(()).ok_or(ReaderUseError::SameUser)
}
