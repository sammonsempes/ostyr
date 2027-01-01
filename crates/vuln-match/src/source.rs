//! The ClickHouse package-inventory reader (T1177A): pass A summaries, completeness, pass B per device, package mapping, through an injected transport.

use crate::error::SourceError;
use crate::inventory::{MAX_INVENTORY_BYTES, MAX_INVENTORY_FILES, MAX_INVENTORY_PACKAGES};
use crate::limits::{MAX_FIELD_BYTES, MAX_LOGGED_NAME_CHARS};
use crate::model::{HostSystem, Package};
use crate::store::is_field;
use crate::text::bounded_text;
use crate::types::{ProfileFn, SendFn, StopProbe};
use core_clickhouse::reader_profile::pin_clause;
use core_pg::scope::{tenant_of, tenant_scope};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt;


pub const DEFAULT_MAX_AGE_SECONDS: i64 = 691_200;


pub const MIN_MAX_AGE_SECONDS: i64 = 7_200;


pub const MAX_MAX_AGE_SECONDS: i64 = 7_776_000;


pub const CLOCK_SKEW_SECONDS: i64 = 600;


pub const MILLIS_PER_SECOND: i64 = 1_000;


pub const SUMMARY_DATASET: &str = "ostyr.packages.summary";


pub const PACKAGES_DATASET: &str = "ostyr.packages";


pub const OUTCOME_OK: &str = "ok";


pub const OUTCOME_OTHER: &str = "other";


pub const KNOWN_OUTCOMES: [&str; 6] = ["timed_out", "too_large", "exit", "spawn", "spool_full", "counter_reset"];


pub const IGNORED_SKIPS: [&str; 2] = ["not_installed", "config_files"];


pub const COUNTED_SKIPS: [&str; 9] = [
    "line_too_long",
    "malformed",
    "bad_name",
    "unparsable_version",
    "no_source",
    "unknown_status",
    "event_too_long",
    "bad_source",
    "multi_line",
];


pub const FIELD_CUT: usize = MAX_FIELD_BYTES + 1;


pub const OUTCOME_CUT: usize = 33;


pub const OS_CUT: usize = 33;


pub const MAX_OS_VERSION_DIGITS: usize = 3;


pub const UBUNTU_DOT: u8 = b'.';


pub const UBUNTU_LTS_MONTH: [u8; 2] = *b"04";


pub const UBUNTU_LTS_YEAR_DIVISOR: u8 = 2;


pub const UBUNTU_LTS_SUFFIX: &str = ":LTS";


pub const MAX_NUMBER_DIGITS: usize = 20;


pub const TUPLE_FIELDS: usize = 5;


pub const EXTRA_SUMMARY_ROWS: usize = 2;


pub const SUMMARY_BODY_BYTES: u64 = 16_777_216;


pub const SUMMARY_ROWS_TO_READ: u64 = 10_000_000;


pub const SUMMARY_BYTES_TO_READ: u64 = 2_000_000_000;


pub const RUN_ROWS_TO_READ: u64 = 1_000_000;


pub const RUN_BYTES_TO_READ: u64 = 500_000_000;


pub const EXECUTION_SECONDS: u64 = 10;


/// What one round may read: the device and package bounds and the rows ClickHouse may scan for each pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadLimits {
    pub max_devices: usize,
    pub max_packages: usize,
    pub summary_rows_to_read: u64,
    pub run_rows_to_read: u64,
}


impl Default for ReadLimits {
    fn default() -> Self {
        ReadLimits {
            max_devices: MAX_INVENTORY_FILES,
            max_packages: MAX_INVENTORY_PACKAGES,
            summary_rows_to_read: SUMMARY_ROWS_TO_READ,
            run_rows_to_read: RUN_ROWS_TO_READ,
        }
    }
}


/// One statement and its typed parameters; the tenant is always the `tenant` parameter, never formatted in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub statement: String,
    pub params: Vec<(&'static str, String)>,
    pub max_body_bytes: u64,
}


/// Why a device has no inventory, or why its newest run was not the one used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gap {
    Moved,
    NotOk(&'static str),
    Truncated,
    Skipped,
    Empty,
    CountMismatch,
    Stale,
    UnsupportedPlatform,
    BadAgentId,
    TooManyPackages,
    ReadLimit,
    Oversize,
    Malformed,
    BadValue,
}


impl fmt::Display for Gap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Gap::Moved => formatter.write_str("moved"),
            Gap::NotOk(outcome) => write!(formatter, "not_ok:{outcome}"),
            Gap::Truncated => formatter.write_str("truncated"),
            Gap::Skipped => formatter.write_str("skipped"),
            Gap::Empty => formatter.write_str("empty"),
            Gap::CountMismatch => formatter.write_str("count_mismatch"),
            Gap::Stale => formatter.write_str("stale"),
            Gap::UnsupportedPlatform => formatter.write_str("unsupported_platform"),
            Gap::BadAgentId => formatter.write_str("bad_agent_id"),
            Gap::TooManyPackages => formatter.write_str("too_many_packages"),
            Gap::ReadLimit => formatter.write_str("read_limit"),
            Gap::Oversize => formatter.write_str("oversize"),
            Gap::Malformed => formatter.write_str("malformed"),
            Gap::BadValue => formatter.write_str("bad_value"),
        }
    }
}


/// One device: the system of its newest complete run, its packages or the named gap that kept it unscanned, and why its newest run was passed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceScan {
    pub agent: String,
    pub system: Option<HostSystem>,
    pub newest_gap: Option<Gap>,
    pub inventory: Result<Vec<Package>, Gap>,
}


/// One round's read: the devices kept (smallest ids first), what the cap left out and the summaries without an agent id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    pub devices: Vec<DeviceScan>,
    pub left_out: u64,
    pub first_left_out: Option<String>,
    pub anonymous: u64,
}


/// The newest complete run of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteRun {
    pub stamp_ms: i64,
    pub run_id: u64,
    pub count: u64,
    pub platform: String,
    pub version: String,
}


/// One device's summary row, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub agent: String,
    pub devices: u64,
    pub summaries: u64,
    pub newest_gap: Option<Gap>,
    pub complete: Option<CompleteRun>,
}


/// One reply line of pass A exactly as the statement names its columns.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryRow {
    pub out_agent: String,
    pub out_devices: String,
    pub out_summaries: String,
    pub out_newest_moved: String,
    pub out_newest_outcome: String,
    pub out_newest_truncated: String,
    pub out_newest_skipped: String,
    pub out_newest_count: String,
    pub out_newest_complete: String,
    pub out_complete_rows: String,
    pub out_stamp_ms: String,
    pub out_run_id: String,
    pub out_run_count: String,
    pub out_platform: String,
    pub out_version: String,
}


/// One reply line of pass B exactly as the statement names its columns.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRow {
    pub out_name: String,
    pub out_architecture: String,
    pub out_version: String,
    pub out_source_name: String,
    pub out_source_version: String,
}


/// A refusal of one device, or of the whole round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Device(Gap),
    Round(SourceError),
}


/// The pins of the summary pass, as the settings check and the statement name them.
pub fn summary_pins(limits: &ReadLimits) -> Vec<(&'static str, String)> {
    vec![
        ("max_execution_time", EXECUTION_SECONDS.to_string()),
        ("max_rows_to_read", limits.summary_rows_to_read.to_string()),
        ("max_bytes_to_read", SUMMARY_BYTES_TO_READ.to_string()),
        ("max_result_bytes", SUMMARY_BODY_BYTES.to_string()),
    ]
}


/// The pins of one device's pass.
pub fn run_pins(limits: &ReadLimits) -> Vec<(&'static str, String)> {
    vec![
        ("max_execution_time", EXECUTION_SECONDS.to_string()),
        ("max_rows_to_read", limits.run_rows_to_read.to_string()),
        ("max_bytes_to_read", RUN_BYTES_TO_READ.to_string()),
        ("max_result_bytes", MAX_INVENTORY_BYTES.to_string()),
    ]
}


/// `[now - max_age, now + skew]` in milliseconds; an age outside its bounds or an arithmetic overflow is `Window`.
pub fn window_ms(now_secs: i64, max_age_secs: i64) -> Result<(i64, i64), SourceError> {
    let refusal = SourceError::Window {
        min: MIN_MAX_AGE_SECONDS,
        max: MAX_MAX_AGE_SECONDS,
    };
    let age_ok = (MIN_MAX_AGE_SECONDS..=MAX_MAX_AGE_SECONDS).contains(&max_age_secs);
    let from_secs = now_secs.checked_sub(max_age_secs).filter(|from| *from >= 0 && age_ok);
    let to_secs = now_secs.checked_add(CLOCK_SKEW_SECONDS);
    let from_ms = from_secs.and_then(|from| from.checked_mul(MILLIS_PER_SECOND));
    let to_ms = to_secs.and_then(|to| to.checked_mul(MILLIS_PER_SECOND));
    from_ms.zip(to_ms).ok_or(refusal)
}


/// Pass A: one row per device, newest summary (any kept date before a moved one) and newest complete summary, tenant and window as typed parameters.
pub fn summary_statement(limits: &ReadLimits) -> String {
    let skipped = COUNTED_SKIPS
        .iter()
        .map(|reason| format!("`ostyr.package.skipped.{reason}`"))
        .collect::<Vec<String>>()
        .join(" + ");
    let rows = limits.max_devices.saturating_add(EXTRA_SUMMARY_ROWS);
    let pins = pin_clause(&summary_pins(limits), rows as u64);
    format!(
        "SELECT
substring(a_agent, 1, {FIELD_CUT}) AS out_agent,
toString(count() OVER ()) AS out_devices,
toString(count()) AS out_summaries,
toString(argMax(a_kept, (a_kept, a_ts)) = 0) AS out_newest_moved,
toValidUTF8(substring(argMax(a_outcome, (a_kept, a_ts)), 1, {OUTCOME_CUT})) AS out_newest_outcome,
toString(argMax(a_truncated, (a_kept, a_ts))) AS out_newest_truncated,
toString(argMax(a_skipped, (a_kept, a_ts))) AS out_newest_skipped,
toString(argMax(a_count, (a_kept, a_ts))) AS out_newest_count,
toString(argMax(a_complete, (a_kept, a_ts))) AS out_newest_complete,
toString(countIf(a_complete = 1)) AS out_complete_rows,
toString(toUnixTimestamp64Milli(maxIf(a_ts, a_complete = 1))) AS out_stamp_ms,
toString(argMaxIf(a_run, a_ts, a_complete = 1)) AS out_run_id,
toString(argMaxIf(a_count, a_ts, a_complete = 1)) AS out_run_count,
toValidUTF8(substring(argMaxIf(a_platform, a_ts, a_complete = 1), 1, {OS_CUT})) AS out_platform,
toValidUTF8(substring(argMaxIf(a_version, a_ts, a_complete = 1), 1, {OS_CUT})) AS out_version
FROM (
SELECT
`agent.id` AS a_agent,
`@timestamp` AS a_ts,
`ostyr.package.outcome` AS a_outcome,
`ostyr.package.truncated` AS a_truncated,
({skipped}) AS a_skipped,
`ostyr.package.count` AS a_count,
`ostyr.package.run_id` AS a_run,
`host.os.platform` AS a_platform,
`host.os.version` AS a_version,
`ostyr.sent_at` = toDateTime64(0, 3, 'UTC') AS a_kept,
(a_outcome = '{OUTCOME_OK}' AND a_truncated = 0 AND a_skipped = 0 AND a_count >= 1 AND a_kept = 1) AS a_complete
FROM events
WHERE tenant = {{tenant:String}}
AND `event.dataset` = '{SUMMARY_DATASET}'
AND `@timestamp` >= fromUnixTimestamp64Milli({{from_ms:Int64}}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({{to_ms:Int64}}, 'UTC')
)
GROUP BY a_agent
ORDER BY a_agent
LIMIT {rows}{pins} FORMAT JSONEachRow"
    )
}


/// Pass B: the distinct package tuples of one run whose date was kept, a point read on its stamp, texts cut one byte past the grammar.
pub fn run_statement(limits: &ReadLimits) -> String {
    let rows = limits.max_packages.saturating_add(1);
    let pins = pin_clause(&run_pins(limits), rows as u64);
    format!(
        "SELECT DISTINCT
toValidUTF8(substring(`package.name`, 1, {FIELD_CUT})) AS out_name,
toValidUTF8(substring(`package.architecture`, 1, {FIELD_CUT})) AS out_architecture,
toValidUTF8(substring(`package.version`, 1, {FIELD_CUT})) AS out_version,
toValidUTF8(substring(`ostyr.package.source_name`, 1, {FIELD_CUT})) AS out_source_name,
toValidUTF8(substring(`ostyr.package.source_version`, 1, {FIELD_CUT})) AS out_source_version
FROM events
WHERE tenant = {{tenant:String}}
AND `@timestamp` = fromUnixTimestamp64Milli({{stamp_ms:Int64}}, 'UTC')
AND `agent.id` = {{agent:String}}
AND `ostyr.package.run_id` = {{run_id:UInt64}}
AND `event.dataset` = '{PACKAGES_DATASET}'
AND `ostyr.sent_at` = toDateTime64(0, 3, 'UTC')
ORDER BY out_name, out_architecture, out_version, out_source_name, out_source_version
LIMIT {rows}{pins} FORMAT JSONEachRow"
    )
}


/// An unsigned decimal of at most `MAX_NUMBER_DIGITS` ASCII digits.
pub fn number(text: &str) -> Result<u64, SourceError> {
    let plain = !text.is_empty() && text.len() <= MAX_NUMBER_DIGITS && text.bytes().all(|byte| byte.is_ascii_digit());
    plain.then(|| text.parse::<u64>().ok()).flatten().ok_or(SourceError::Malformed)
}


/// A millisecond stamp that fits `i64`.
pub fn millis(text: &str) -> Result<i64, SourceError> {
    number(text).and_then(|value| i64::try_from(value).map_err(|_source| SourceError::Malformed))
}


/// `"0"` or `"1"`.
pub fn flag(text: &str) -> Result<bool, SourceError> {
    match text {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(SourceError::Malformed),
    }
}


/// The lines of a reply: UTF-8, ending in a newline, at most `max_rows` lines, each a row; the parser's error is dropped (it repeats the peer's text).
pub fn parse_lines<Row: DeserializeOwned>(body: &[u8], max_rows: usize) -> Result<Vec<Row>, SourceError> {
    let text = std::str::from_utf8(body).map_err(|_source| SourceError::Malformed)?;
    let lines: Vec<&str> = if text.is_empty() {
        Vec::new()
    } else {
        text.strip_suffix('\n').ok_or(SourceError::Malformed)?.split('\n').collect()
    };
    (lines.len() <= max_rows).then_some(()).ok_or(SourceError::Malformed)?;
    lines
        .iter()
        .map(|line| serde_json::from_str::<Row>(line).map_err(|_source| SourceError::Malformed))
        .collect()
}


/// One send, its reply held to the call's byte cap.
pub fn send_capped(send: &SendFn<'_>, call: &Call) -> Result<Vec<u8>, SourceError> {
    let body = send(call)?;
    (u64::try_from(body.len()).is_ok_and(|length| length <= call.max_body_bytes))
        .then_some(body)
        .ok_or(SourceError::BodyTooLarge)
}


/// The allowlisted outcome name; anything else is `other`.
pub fn outcome_name(outcome: &str) -> &'static str {
    KNOWN_OUTCOMES.iter().find(|known| **known == outcome).copied().unwrap_or(OUTCOME_OTHER)
}


/// Why a summary is not a complete run, in a fixed order; `None` when it is complete by these fields.
pub fn incomplete_reason(moved: bool, outcome: &str, truncated: u64, skipped: u64, count: u64) -> Option<Gap> {
    if moved {
        Some(Gap::Moved)
    } else if outcome != OUTCOME_OK {
        Some(Gap::NotOk(outcome_name(outcome)))
    } else if truncated > 0 {
        Some(Gap::Truncated)
    } else if skipped > 0 {
        Some(Gap::Skipped)
    } else if count == 0 {
        Some(Gap::Empty)
    } else {
        None
    }
}


/// One decoded summary; the SQL flag and the fields must agree, or the reply is malformed.
pub fn summary_of(row: SummaryRow) -> Result<Summary, SourceError> {
    let newest_complete = flag(&row.out_newest_complete)?;
    let reason = incomplete_reason(
        flag(&row.out_newest_moved)?,
        &row.out_newest_outcome,
        number(&row.out_newest_truncated)?,
        number(&row.out_newest_skipped)?,
        number(&row.out_newest_count)?,
    );
    let newest_gap = match (newest_complete, reason) {
        (true, None) => Ok(None),
        (false, Some(gap)) => Ok(Some(gap)),
        _ => Err(SourceError::Malformed),
    }?;
    let complete_rows = number(&row.out_complete_rows)?;
    let complete = if complete_rows > 0 {
        Some(CompleteRun {
            stamp_ms: millis(&row.out_stamp_ms)?,
            run_id: number(&row.out_run_id)?,
            count: number(&row.out_run_count)?,
            platform: row.out_platform,
            version: row.out_version,
        })
    } else {
        None
    };
    Ok(Summary {
        agent: row.out_agent,
        devices: number(&row.out_devices)?,
        summaries: number(&row.out_summaries)?,
        newest_gap,
        complete,
    })
}


/// `Debian:<release>` for `debian` with a 1 to 3 digit release; `Ubuntu:YY.MM[:LTS]` for lowercase `ubuntu` with a `YY.MM` version; else unsupported.
pub fn ecosystem_of(platform: &str, version: &str) -> Option<String> {
    let numeric = (1..=MAX_OS_VERSION_DIGITS).contains(&version.len()) && version.bytes().all(|byte| byte.is_ascii_digit());
    match (platform, version.as_bytes()) {
        ("debian", _) if numeric => Some(format!("Debian:{version}")),
        ("ubuntu", [year_tens, year_units, UBUNTU_DOT, month_tens, month_units])
            if [year_tens, year_units, month_tens, month_units].iter().all(|byte| byte.is_ascii_digit()) =>
        {
            let long_term = [*month_tens, *month_units] == UBUNTU_LTS_MONTH && (*year_units - b'0').is_multiple_of(UBUNTU_LTS_YEAR_DIVISOR);
            Some(format!("Ubuntu:{version}{}", if long_term { UBUNTU_LTS_SUFFIX } else { "" }))
        }
        _ => None,
    }
}


/// A failure of pass B: a bound or a bad reply refuses the device, anything else the round.
pub fn refuse_run(error: SourceError) -> Refusal {
    match error {
        SourceError::ReadLimit => Refusal::Device(Gap::ReadLimit),
        SourceError::BodyTooLarge => Refusal::Device(Gap::Oversize),
        SourceError::Malformed => Refusal::Device(Gap::Malformed),
        other => Refusal::Round(other),
    }
}


/// The packages of one run: bounds, grammar and the count the summary promised, all required.
pub fn packages_of(rows: Vec<RunRow>, ecosystem: &str, count: usize, max_packages: usize) -> Result<Vec<Package>, Gap> {
    (rows.len() <= max_packages).then_some(()).ok_or(Gap::TooManyPackages)?;
    let fits = rows.iter().all(|row| {
        [
            &row.out_name,
            &row.out_architecture,
            &row.out_version,
            &row.out_source_name,
            &row.out_source_version,
        ]
        .iter()
        .all(|text| is_field(text))
    });
    fits.then_some(()).ok_or(Gap::BadValue)?;
    let tuples: BTreeSet<[&str; TUPLE_FIELDS]> = rows
        .iter()
        .map(|row| {
            [
                row.out_name.as_str(),
                row.out_architecture.as_str(),
                row.out_version.as_str(),
                row.out_source_name.as_str(),
                row.out_source_version.as_str(),
            ]
        })
        .collect();
    let pairs: BTreeSet<(&str, &str)> = rows.iter().map(|row| (row.out_name.as_str(), row.out_architecture.as_str())).collect();
    (tuples.len() == count && pairs.len() == count).then_some(()).ok_or(Gap::CountMismatch)?;
    let packages: BTreeSet<Package> = rows
        .iter()
        .map(|row| Package {
            ecosystem: ecosystem.to_owned(),
            name: row.out_source_name.clone(),
            version: row.out_source_version.clone(),
        })
        .collect();
    Ok(packages.into_iter().collect())
}


/// Pass B for one device's newest complete run.
pub fn read_run(send: &SendFn<'_>, tenant: &str, limits: &ReadLimits, agent: &str, run: &CompleteRun) -> Result<Vec<Package>, Refusal> {
    let ecosystem = ecosystem_of(&run.platform, &run.version).ok_or(Refusal::Device(Gap::UnsupportedPlatform))?;
    let count = usize::try_from(run.count)
        .ok()
        .filter(|found| *found <= limits.max_packages)
        .ok_or(Refusal::Device(Gap::TooManyPackages))?;
    let call = Call {
        statement: run_statement(limits),
        params: vec![
            ("tenant", tenant.to_owned()),
            ("stamp_ms", run.stamp_ms.to_string()),
            ("agent", agent.to_owned()),
            ("run_id", run.run_id.to_string()),
        ],
        max_body_bytes: MAX_INVENTORY_BYTES,
    };
    let body = send_capped(send, &call).map_err(refuse_run)?;
    let rows: Vec<RunRow> = parse_lines(&body, limits.max_packages.saturating_add(1)).map_err(refuse_run)?;
    packages_of(rows, &ecosystem, count, limits.max_packages).map_err(Refusal::Device)
}


/// A refusal of the device is its result; a refusal of the round stops the read.
pub fn settle(result: Result<Vec<Package>, Refusal>) -> Result<Result<Vec<Package>, Gap>, SourceError> {
    match result {
        Ok(packages) => Ok(Ok(packages)),
        Err(Refusal::Device(gap)) => Ok(Err(gap)),
        Err(Refusal::Round(error)) => Err(error),
    }
}


/// One device: the id grammar, a complete run in the window, then pass B.
pub fn scan_device(send: &SendFn<'_>, tenant: &str, limits: &ReadLimits, summary: &Summary) -> Result<DeviceScan, SourceError> {
    let id_ok = is_field(&summary.agent);
    let agent = if id_ok {
        summary.agent.clone()
    } else {
        bounded_text(&summary.agent, MAX_LOGGED_NAME_CHARS)
    };
    let system = summary.complete.as_ref().filter(|_run| id_ok).map(|run| HostSystem {
        platform: run.platform.clone(),
        version: run.version.clone(),
        stamp_ms: run.stamp_ms,
    });
    let attempt = match (id_ok, &summary.complete) {
        (false, _) => Err(Refusal::Device(Gap::BadAgentId)),
        (true, None) => Err(Refusal::Device(Gap::Stale)),
        (true, Some(run)) => read_run(send, tenant, limits, &summary.agent, run),
    };
    Ok(DeviceScan {
        agent,
        system,
        newest_gap: summary.newest_gap,
        inventory: settle(attempt)?,
    })
}


pub fn flagged(stop: &StopProbe) -> bool {
    *stop.borrow()
}


/// `Stopped` once the flag is set: checked before pass A and before each pass B device, so a stop costs at most the call in flight.
pub fn ensure_running(stop: &StopProbe) -> Result<(), SourceError> {
    if flagged(stop) {
        Err(SourceError::Stopped)
    } else {
        Ok(())
    }
}


/// One round's read of the tenant's package inventory: the settings check, pass A, then pass B per device kept; a set stop flag ends it with `Stopped`, never a partial scan.
pub fn read_inventory(
    profile: &ProfileFn<'_>,
    send: &SendFn<'_>,
    tenant: &str,
    now_secs: i64,
    max_age_secs: i64,
    limits: &ReadLimits,
    stop: &StopProbe,
) -> Result<Scan, SourceError> {
    ensure_running(stop)?;
    let scope = tenant_scope(tenant).map_err(|_source| SourceError::Tenant)?;
    let (from_ms, to_ms) = window_ms(now_secs, max_age_secs)?;
    profile(&summary_pins(limits))?;
    let call = Call {
        statement: summary_statement(limits),
        params: vec![
            ("tenant", tenant_of(&scope).to_owned()),
            ("from_ms", from_ms.to_string()),
            ("to_ms", to_ms.to_string()),
        ],
        max_body_bytes: SUMMARY_BODY_BYTES,
    };
    let body = send_capped(send, &call).map_err(|error| match error {
        SourceError::ReadLimit => SourceError::SummaryScanLimit,
        other => other,
    })?;
    let rows: Vec<SummaryRow> = parse_lines(&body, limits.max_devices.saturating_add(EXTRA_SUMMARY_ROWS))?;
    let summaries = rows.into_iter().map(summary_of).collect::<Result<Vec<Summary>, SourceError>>()?;
    let anonymous_rows: Vec<&Summary> = summaries.iter().filter(|summary| summary.agent.is_empty()).collect();
    let named: Vec<&Summary> = summaries.iter().filter(|summary| !summary.agent.is_empty()).collect();
    let anonymous = anonymous_rows.iter().map(|summary| summary.summaries).sum();
    let total = summaries.iter().map(|summary| summary.devices).max().unwrap_or(0);
    let valid_total = total.saturating_sub(anonymous_rows.len() as u64);
    let wanted = named.len().min(limits.max_devices);
    let devices = named
        .iter()
        .take(limits.max_devices)
        .take_while(|_| !flagged(stop))
        .map(|summary| scan_device(send, tenant, limits, summary))
        .collect::<Result<Vec<DeviceScan>, SourceError>>()?;
    (devices.len() >= wanted).then_some(()).ok_or(SourceError::Stopped)?;
    let kept = devices.len() as u64;
    Ok(Scan {
        devices,
        left_out: valid_total.saturating_sub(kept),
        first_left_out: named
            .get(limits.max_devices)
            .map(|summary| bounded_text(&summary.agent, MAX_LOGGED_NAME_CHARS)),
        anonymous,
    })
}
