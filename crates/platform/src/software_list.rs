//! `GET /agents/{agent}/software`: the programs of one machine, their versions, and the updates offered to it.
#![cfg(unix)]


use crate::agents::{longest_wait, read_within, refusal_of, time_text, SeenWindow, MILLIS_PER_SECOND, SETTINGS_WAIT};
use crate::events::EventsRuntime;
use crate::types::{AskFn, JoinedSoftware};
use agent_command::action::validate_deploy_package;
use agent_command::model::PackageManager;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::model::{ApiIdentity, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_auth::rbac::PERMISSION_SOFTWARE_READ;
use core_config::reload::current_config;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use hunt_packs::command_outcome::MAX_AGENT_BYTES;
use hunt_packs::events::{
    canonical, failure_of, limits, validate_events_settings, EventsError, FetchSettings, FORMAT_JSON, MAX_NOW_MS, MAX_TIME_DIGITS,
};
use hunt_packs::events_api::error_category;
use hunt_packs::run::{check_profile, left_of, send_statement};
use hunt_packs::types::{NowMsFn, SettingsFn};
use metric_alerts::fetch::{agent_for, read_key};
use serde::{Deserialize, Serialize};
use siem_ingest::clickhouse::{classify_reply, exception_code};
use siem_ingest::identity::is_agent_id;
use siem_ingest::reader_profile::pin_clause;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};
use vuln_match::source::{parse_lines, CLOCK_SKEW_SECONDS, COUNTED_SKIPS, DEFAULT_MAX_AGE_SECONDS, OUTCOME_OK, PACKAGES_DATASET, SUMMARY_DATASET};


pub const SOFTWARE_LIST_PATH: &str = "/agents/{agent}/software";


/// The first search: the longest default interval of the lists is a day.
pub const NEAR_WINDOW_SECONDS: i64 = 93_600;


/// The second search, only for a list with no complete run in the first.
pub const WIDE_WINDOW_SECONDS: i64 = DEFAULT_MAX_AGE_SECONDS;


pub const SOFTWARE_DATASET: &str = "ostyr.software";


pub const SOFTWARE_SUMMARY_DATASET: &str = "ostyr.software.summary";


pub const UPDATES_DATASET: &str = "ostyr.updates";


pub const UPDATES_SUMMARY_DATASET: &str = "ostyr.updates.summary";


/// The skip counters of `ostyr.software.summary`.
pub const SOFTWARE_SKIPS: [&str; 6] = [
    "malformed",
    "control_chars",
    "line_too_long",
    "duplicate",
    "unknown_version",
    "event_too_long",
];


/// The skip counters of `ostyr.updates.summary`.
pub const UPDATE_SKIPS: [&str; 8] = [
    "malformed",
    "control_characters",
    "line_too_long",
    "unparsable_version",
    "event_too_long",
    "duplicate",
    "unknown_version",
    "truncated",
];


pub const MAX_PROGRAMS: usize = 5_000;


pub const MAX_UPDATES: usize = 1_000;


pub const MAX_ITEM_TEXT_BYTES: usize = 128;


pub const MAX_ARCHITECTURE_BYTES: usize = 32;


pub const MAX_OUTCOME_BYTES: usize = 64;


/// The largest reply web-ui reads.
pub const MAX_REPLY_BYTES: usize = 1_048_576;


pub const MAX_KIND_BYTES: usize = 700_000;


/// The part of the reply that is in neither list: the three keys and the longest agent id.
pub const REPLY_FRAME_BYTES: usize = 128;


/// One row for each of the three summary datasets.
pub const SEARCH_ROWS: usize = 3;


pub const MAX_SEARCH_BODY_BYTES: usize = 8_192;


pub const MAX_COUNT_DIGITS: usize = 20;


/// JSON writes one byte in six at most (a control character).
pub const JSON_BYTES_PER_BYTE: usize = 6;


pub const ITEM_FRAME: &str = r#"{"out_name":"","out_architecture":"","out_version":"","out_candidate":"","out_security":"0"}"#;


pub const ITEM_TEXTS: usize = 3;


/// The longest line of a run: the frame and its line feed, then each text at its cut, one byte over what is accepted.
pub const MAX_ITEM_LINE_BYTES: usize =
    ITEM_FRAME.len() + 1 + (ITEM_TEXTS * (MAX_ITEM_TEXT_BYTES + 1) + MAX_ARCHITECTURE_BYTES + 1) * JSON_BYTES_PER_BYTE;


pub const REFUSED_NOT_READ: &str = "not_read";


pub const REFUSED_TOO_MANY: &str = "too_many";


pub const REFUSED_TOO_LARGE: &str = "too_large";


pub const REFUSED_NO_COMPLETE_RUN: &str = "no_complete_run";


/// The newest run came with a date that was refused, so its lines cannot be told from those of another run.
pub const FAILED_MOVED: &str = "moved";


/// The newest run says that the machine has no program at all.
pub const FAILED_EMPTY: &str = "empty";


pub const FAILED_OTHER: &str = "other";


pub const LIMIT_TEXT: &str = "the events of this machine are over the read limits";


/// What a run lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Programs,
    Updates,
}


/// The complete run whose lines are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteRun {
    pub stamp_ms: i64,
    pub run_id: u64,
    pub count: u64,
    pub truncated: u64,
    pub skipped: u64,
    pub manager: PackageManager,
    pub lists_age_seconds: Option<u64>,
}


/// A run newer than the complete one, and why it is not the one shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedRun {
    pub stamp_ms: i64,
    pub outcome: String,
}


/// What the summaries of one dataset say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub dataset: String,
    pub newest_ms: i64,
    pub failed: Option<FailedRun>,
    pub complete: Option<CompleteRun>,
}


/// The search of one kind; `NotRead` is a search over its limits, never the same as no run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    NoRun,
    NotRead,
    Run(RunSummary),
}


/// One line of the search exactly as the statement names its columns.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSummary {
    pub out_dataset: String,
    pub out_newest_ms: String,
    pub out_newest_kept: String,
    pub out_newest_outcome: String,
    pub out_newest_complete: String,
    pub out_complete_runs: String,
    pub out_stamp_ms: String,
    pub out_run_id: String,
    pub out_count: String,
    pub out_truncated: String,
    pub out_skipped: String,
    pub out_winget: String,
    pub out_lists_age: String,
}


/// One line of a run exactly as the statement names its columns.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawItem {
    pub out_name: String,
    pub out_architecture: String,
    pub out_version: String,
    pub out_candidate: String,
    pub out_security: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ProgramItem {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// Null when the machine does not know it.
    pub version: Option<String>,
    /// True: a deployment refuses this name or version. False: the text is accepted, never that the package exists.
    pub refused_by_deploy: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct UpdateItem {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// The installed version, null when the machine does not know it.
    pub version: Option<String>,
    /// The version offered, the one a deployment would name.
    pub candidate: String,
    /// Null for winget, which does not say.
    pub security: Option<bool>,
    /// True: a deployment refuses this name or the offered version. False: the text is accepted, never that the package exists.
    pub refused_by_deploy: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(untagged)]
pub enum ListedItem {
    Program(ProgramItem),
    Update(UpdateItem),
}


/// The lines of the newest complete run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SoftwareList {
    /// `apt` or `winget`, for the programs only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<&'static str>,
    /// Time of the run (RFC 3339, UTC).
    pub run_at: String,
    /// The outcome of a newer run that is not shown.
    pub newest_failed: Option<String>,
    pub newest_failed_at: Option<String>,
    /// The age of the package lists at the time of the run, when the machine told it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lists_age_seconds: Option<u64>,
    /// Lines the machine could not read.
    pub skipped: u64,
    /// Lines the machine left out at its own limit.
    pub truncated: u64,
    /// Lines the run counts that are not in the store: still arriving, or lost.
    pub missing: u64,
    /// Lines whose text is not one a package manager writes, left out here.
    pub refused: usize,
    pub items: Vec<ListedItem>,
}


/// Why a list is not shown: never the same as an empty one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SoftwareRefusal {
    /// `too_many`, `too_large`, `not_read` or `no_complete_run`.
    pub refused: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    pub newest_failed: Option<String>,
    pub newest_failed_at: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(untagged)]
pub enum SoftwareAnswer {
    Listed(SoftwareList),
    Refused(SoftwareRefusal),
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SoftwareView {
    pub agent: String,
    /// Null: no run in the last 8 days, which is not an empty list.
    pub programs: Option<SoftwareAnswer>,
    /// Null: no run in the last 8 days, which is not "nothing to update".
    pub updates: Option<SoftwareAnswer>,
}


/// One read: the machine, and the platform's clock in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareRequest {
    pub agent: String,
    pub now_ms: i64,
}


#[derive(Clone)]
pub struct SoftwareListState {
    pub settings: SettingsFn,
    pub permits: Arc<Semaphore>,
    pub now_ms: NowMsFn,
}


#[derive(OpenApi)]
#[openapi(
    paths(software_list_endpoint),
    components(schemas(SoftwareView, SoftwareAnswer, SoftwareList, SoftwareRefusal, ListedItem, ProgramItem, UpdateItem))
)]
pub struct SoftwareListDoc;


/// `back_seconds` before `now_ms` to the skew the lists of packages are allowed after it.
pub fn search_window(now_ms: i64, back_seconds: i64) -> Result<SeenWindow, EventsError> {
    (0..=MAX_NOW_MS).contains(&now_ms).then_some(()).ok_or(EventsError::Clock)?;
    Ok(SeenWindow {
        from_ms: (now_ms - back_seconds * MILLIS_PER_SECOND).max(0),
        to_ms: now_ms + CLOCK_SKEW_SECONDS * MILLIS_PER_SECOND,
    })
}


fn skip_sum(prefix: &str, reasons: &[&str]) -> String {
    let columns: Vec<String> = reasons.iter().map(|reason| format!("`{prefix}.skipped.{reason}`")).collect();
    columns.join(" + ")
}


/// The one search: of each summary dataset the newest run and the newest complete one. The gateway writes `agent.id`, so it is chosen before any text of a machine.
pub fn search_statement() -> String {
    let pins = pin_clause(&limits(), SEARCH_ROWS as u64);
    let packages = skip_sum("ostyr.package", &COUNTED_SKIPS);
    let software = skip_sum("ostyr.software", &SOFTWARE_SKIPS);
    let updates = skip_sum("ostyr.update", &UPDATE_SKIPS);
    let outcome_cut = MAX_OUTCOME_BYTES + 1;
    let of_kind = |package: &str, program: &str, update: &str| {
        format!("multiIf(a_dataset = '{SUMMARY_DATASET}', {package}, a_dataset = '{SOFTWARE_SUMMARY_DATASET}', {program}, {update})")
    };
    let run = of_kind("`ostyr.package.run_id`", "`ostyr.software.run_id`", "`ostyr.update.run_id`");
    let outcome = of_kind("`ostyr.package.outcome`", "`ostyr.software.outcome`", "`ostyr.update.outcome`");
    let count = of_kind("`ostyr.package.count`", "`ostyr.software.count`", "`ostyr.update.count`");
    let truncated = of_kind("`ostyr.package.truncated`", "`ostyr.software.truncated`", "`ostyr.update.truncated`");
    let skipped = of_kind(&packages, &software, &updates);
    format!(
        "SELECT
a_dataset AS out_dataset,
toString(toUnixTimestamp64Milli(max(a_time))) AS out_newest_ms,
toString(argMax(a_kept, a_order)) AS out_newest_kept,
toValidUTF8(substring(argMax(a_outcome, a_order), 1, {outcome_cut})) AS out_newest_outcome,
toString(argMax(a_complete, a_order)) AS out_newest_complete,
toString(countIf(a_complete = 1)) AS out_complete_runs,
toString(toUnixTimestamp64Milli(maxIf(a_time, a_complete = 1))) AS out_stamp_ms,
toString(argMaxIf(a_run, a_order, a_complete = 1)) AS out_run_id,
toString(argMaxIf(a_count, a_order, a_complete = 1)) AS out_count,
toString(argMaxIf(a_truncated, a_order, a_complete = 1)) AS out_truncated,
toString(argMaxIf(a_skipped, a_order, a_complete = 1)) AS out_skipped,
toString(argMaxIf(a_winget, a_order, a_complete = 1)) AS out_winget,
toString(argMaxIf(a_lists_age, a_order, a_complete = 1)) AS out_lists_age
FROM (
SELECT
`event.dataset` AS a_dataset,
`@timestamp` AS a_time,
{run} AS a_run,
{outcome} AS a_outcome,
{count} AS a_count,
{truncated} AS a_truncated,
{skipped} AS a_skipped,
(a_dataset = '{SOFTWARE_SUMMARY_DATASET}' OR `ostyr.update.origin` = 'winget') AS a_winget,
`ostyr.update.lists_age_seconds` AS a_lists_age,
`ostyr.sent_at` = toDateTime64(0, 3, 'UTC') AS a_kept,
(a_outcome = '{OUTCOME_OK}' AND a_kept = 1 AND (a_dataset = '{UPDATES_SUMMARY_DATASET}' OR a_count >= 1)) AS a_complete,
(a_time, a_run, a_count) AS a_order
FROM events
PREWHERE tenant = {{tenant:String}}
AND `@timestamp` >= fromUnixTimestamp64Milli({{from_ms:Int64}}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({{to_ms:Int64}}, 'UTC')
AND `agent.id` = {{agent:String}}
AND `event.dataset` IN ('{SUMMARY_DATASET}', '{SOFTWARE_SUMMARY_DATASET}', '{UPDATES_SUMMARY_DATASET}')
)
GROUP BY a_dataset
ORDER BY a_dataset{pins}{FORMAT_JSON}"
    )
}


pub fn most_items(kind: Kind) -> usize {
    match kind {
        Kind::Programs => MAX_PROGRAMS,
        Kind::Updates => MAX_UPDATES,
    }
}


/// The distinct lines of one run, a point read on its time: a line delivered twice is one, one row more than the list may hold.
pub fn items_statement(kind: Kind, manager: PackageManager) -> String {
    let (dataset, run_id, candidate, security) = match (kind, manager) {
        (Kind::Programs, PackageManager::Apt) => (PACKAGES_DATASET, "ostyr.package.run_id", "''", "0"),
        (Kind::Programs, PackageManager::Winget) => (SOFTWARE_DATASET, "ostyr.software.run_id", "''", "0"),
        (Kind::Updates, _) => (
            UPDATES_DATASET,
            "ostyr.update.run_id",
            "`ostyr.update.candidate_version`",
            "`ostyr.update.security` != 0",
        ),
    };
    let rows = most_items(kind) + 1;
    let pins = pin_clause(&limits(), rows as u64);
    let text_cut = MAX_ITEM_TEXT_BYTES + 1;
    let architecture_cut = MAX_ARCHITECTURE_BYTES + 1;
    format!(
        "SELECT DISTINCT
toValidUTF8(substring(`package.name`, 1, {text_cut})) AS out_name,
toValidUTF8(substring(`package.architecture`, 1, {architecture_cut})) AS out_architecture,
toValidUTF8(substring(`package.version`, 1, {text_cut})) AS out_version,
toValidUTF8(substring({candidate}, 1, {text_cut})) AS out_candidate,
toString({security}) AS out_security
FROM events
PREWHERE tenant = {{tenant:String}}
AND `@timestamp` = fromUnixTimestamp64Milli({{stamp_ms:Int64}}, 'UTC')
AND `agent.id` = {{agent:String}}
AND `event.dataset` = '{dataset}'
WHERE `{run_id}` = {{run_id:UInt64}}
AND `ostyr.sent_at` = toDateTime64(0, 3, 'UTC')
ORDER BY out_name, out_architecture, out_version, out_candidate, out_security
LIMIT {rows}{pins}{FORMAT_JSON}"
    )
}


/// `None` for a read over its limits, which concerns one list; any other failure is the whole answer's.
pub fn within_limits<Value>(read: Result<Value, EventsError>) -> Result<Option<Value>, EventsError> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(EventsError::ReadLimit(_)) => Ok(None),
        Err(error) => Err(error),
    }
}


fn number(text: &str) -> Result<u64, EventsError> {
    canonical(text, MAX_COUNT_DIGITS).ok_or(EventsError::Malformed)
}


/// A time inside the window that was asked for, or the reply is not the expected one.
fn time_in(text: &str, window: SeenWindow) -> Result<i64, EventsError> {
    canonical(text, MAX_TIME_DIGITS)
        .and_then(|millis| i64::try_from(millis).ok())
        .filter(|millis| (window.from_ms..=window.to_ms).contains(millis))
        .ok_or(EventsError::Malformed)
}


/// The word of a run that is not complete; a text that is no outcome word is `other`, never echoed.
pub fn failed_word(kept: bool, outcome: &str) -> String {
    let is_word = (1..=MAX_OUTCOME_BYTES).contains(&outcome.len())
        && outcome
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    let word = match (kept, outcome) {
        (false, _) => FAILED_MOVED,
        (true, OUTCOME_OK) => FAILED_EMPTY,
        (true, _) if is_word => outcome,
        _ => FAILED_OTHER,
    };
    word.to_owned()
}


/// One decoded line of the search.
pub fn summary_of(raw: &RawSummary, window: SeenWindow) -> Result<RunSummary, EventsError> {
    let newest_ms = time_in(&raw.out_newest_ms, window)?;
    let failed = (number(&raw.out_newest_complete)? == 0).then(|| FailedRun {
        stamp_ms: newest_ms,
        outcome: failed_word(raw.out_newest_kept == "1", &raw.out_newest_outcome),
    });
    let complete = if number(&raw.out_complete_runs)? > 0 {
        Some(CompleteRun {
            stamp_ms: time_in(&raw.out_stamp_ms, window)?,
            run_id: number(&raw.out_run_id)?,
            count: number(&raw.out_count)?,
            truncated: number(&raw.out_truncated)?,
            skipped: number(&raw.out_skipped)?,
            manager: if raw.out_winget == "1" {
                PackageManager::Winget
            } else {
                PackageManager::Apt
            },
            lists_age_seconds: Some(number(&raw.out_lists_age)?).filter(|age| *age > 0),
        })
    } else {
        None
    };
    Ok(RunSummary {
        dataset: raw.out_dataset.clone(),
        newest_ms,
        failed,
        complete,
    })
}


pub fn search_runs(ask: &AskFn<'_>, window: SeenWindow) -> Result<Vec<RunSummary>, EventsError> {
    let (from_ms, to_ms) = (window.from_ms.to_string(), window.to_ms.to_string());
    let own = [("from_ms", from_ms.as_str()), ("to_ms", to_ms.as_str())];
    let body = ask(&search_statement(), &own, MAX_SEARCH_BODY_BYTES)?;
    let rows: Vec<RawSummary> = parse_lines(&body, SEARCH_ROWS).map_err(|_source| EventsError::Malformed)?;
    rows.iter().map(|raw| summary_of(raw, window)).collect()
}


/// The runs of one kind; of a machine that changed its system, the ones it sent last.
pub fn newest_of(kind: Kind, runs: &[RunSummary]) -> Option<&RunSummary> {
    runs.iter()
        .filter(|run| (run.dataset == UPDATES_SUMMARY_DATASET) == (kind == Kind::Updates))
        .max_by_key(|run| run.newest_ms)
}


/// The first search settles a kind that has a complete run in it; the second speaks for the others.
pub fn found_of(kind: Kind, near: Option<&[RunSummary]>, wide: Option<&[RunSummary]>) -> Found {
    let settled = near
        .and_then(|runs| newest_of(kind, runs))
        .filter(|run| run.complete.is_some())
        .cloned()
        .map(Found::Run);
    settled.unwrap_or_else(|| wide.map_or(Found::NotRead, |runs| newest_of(kind, runs).cloned().map_or(Found::NoRun, Found::Run)))
}


/// The two lists of an answer, in the order they are read.
pub const KINDS: [Kind; 2] = [Kind::Programs, Kind::Updates];


/// The short window, then the 8 days only when one kind has no complete run in it.
pub fn find_runs(ask: &AskFn<'_>, now_ms: i64) -> Result<[Found; KINDS.len()], EventsError> {
    let near = within_limits(search_runs(ask, search_window(now_ms, NEAR_WINDOW_SECONDS)?))?;
    let open = |runs: &Vec<RunSummary>| KINDS.iter().any(|kind| newest_of(*kind, runs).is_none_or(|run| run.complete.is_none()));
    let wide = if near.as_ref().is_some_and(open) {
        within_limits(search_runs(ask, search_window(now_ms, WIDE_WINDOW_SECONDS)?))?
    } else {
        near.clone()
    };
    Ok(KINDS.map(|kind| found_of(kind, near.as_deref(), wide.as_deref())))
}


/// Printable ASCII of 1 to `most` bytes with no space at either end: what the agents let a package manager write.
pub fn is_shown_text(text: &str, most: usize) -> bool {
    (1..=most).contains(&text.len())
        && text.bytes().all(|byte| byte.is_ascii_graphic() || byte == b' ')
        && !text.starts_with(' ')
        && !text.ends_with(' ')
}


/// A text that may be absent: `None` when it is there and refused.
fn optional_text(text: String, most: usize) -> Option<Option<String>> {
    if text.is_empty() {
        Some(None)
    } else {
        is_shown_text(&text, most).then_some(Some(text))
    }
}


pub fn refused_by_deploy(manager: PackageManager, name: &str, version: &str) -> bool {
    validate_deploy_package(manager, name, version, None, 0).is_err()
}


/// One line of a run, or `None` when one of its texts is refused.
pub fn item_of(kind: Kind, manager: PackageManager, raw: RawItem) -> Option<ListedItem> {
    let name = Some(raw.out_name).filter(|text| is_shown_text(text, MAX_ITEM_TEXT_BYTES))?;
    let architecture = optional_text(raw.out_architecture, MAX_ARCHITECTURE_BYTES)?;
    let version = optional_text(raw.out_version, MAX_ITEM_TEXT_BYTES)?;
    match kind {
        Kind::Programs => Some(ListedItem::Program(ProgramItem {
            refused_by_deploy: refused_by_deploy(manager, &name, version.as_deref().unwrap_or("")),
            name,
            architecture,
            version,
        })),
        Kind::Updates => {
            let candidate = Some(raw.out_candidate).filter(|text| is_shown_text(text, MAX_ITEM_TEXT_BYTES))?;
            Some(ListedItem::Update(UpdateItem {
                refused_by_deploy: refused_by_deploy(manager, &name, &candidate),
                name,
                architecture,
                version,
                candidate,
                security: (manager == PackageManager::Apt).then_some(raw.out_security == "1"),
            }))
        }
    }
}


fn failed_parts(failed: Option<&FailedRun>) -> Result<(Option<String>, Option<String>), EventsError> {
    let at = failed.map(|run| time_text(run.stamp_ms)).transpose()?;
    Ok((failed.map(|run| run.outcome.clone()), at))
}


pub fn refusal(refused: &'static str, count: Option<u64>, failed: Option<&FailedRun>) -> Result<SoftwareAnswer, EventsError> {
    let (newest_failed, newest_failed_at) = failed_parts(failed)?;
    Ok(SoftwareAnswer::Refused(SoftwareRefusal {
        refused,
        count,
        newest_failed,
        newest_failed_at,
    }))
}


pub fn list_of(kind: Kind, run: &CompleteRun, failed: Option<&FailedRun>, rows: Vec<RawItem>) -> Result<SoftwareAnswer, EventsError> {
    let read = rows.len();
    let items: Vec<ListedItem> = rows.into_iter().filter_map(|raw| item_of(kind, run.manager, raw)).collect();
    let (newest_failed, newest_failed_at) = failed_parts(failed)?;
    let source = match run.manager {
        PackageManager::Apt => "apt",
        PackageManager::Winget => "winget",
    };
    Ok(SoftwareAnswer::Listed(SoftwareList {
        source: (kind == Kind::Programs).then_some(source),
        run_at: time_text(run.stamp_ms)?,
        newest_failed,
        newest_failed_at,
        lists_age_seconds: run.lists_age_seconds.filter(|_age| kind == Kind::Updates),
        skipped: run.skipped,
        truncated: run.truncated,
        missing: run.count.saturating_sub(read as u64),
        refused: read - items.len(),
        items,
    }))
}


/// The lines of a complete run, or the word that says why they are not shown.
pub fn read_run(ask: &AskFn<'_>, kind: Kind, run: &CompleteRun, failed: Option<&FailedRun>) -> Result<SoftwareAnswer, EventsError> {
    let most = most_items(kind);
    if run.count > most as u64 {
        refusal(REFUSED_TOO_MANY, Some(run.count), failed)
    } else {
        let (stamp_ms, run_id) = (run.stamp_ms.to_string(), run.run_id.to_string());
        let own = [("stamp_ms", stamp_ms.as_str()), ("run_id", run_id.as_str())];
        let statement = items_statement(kind, run.manager);
        match within_limits(ask(&statement, &own, (most + 1) * MAX_ITEM_LINE_BYTES))? {
            None => refusal(REFUSED_NOT_READ, None, failed),
            Some(body) => {
                let rows: Vec<RawItem> = parse_lines(&body, most + 1).map_err(|_source| EventsError::Malformed)?;
                if rows.len() > most {
                    refusal(REFUSED_TOO_MANY, Some(rows.len() as u64), failed)
                } else {
                    list_of(kind, run, failed, rows)
                }
            }
        }
    }
}


pub fn answer_of(ask: &AskFn<'_>, kind: Kind, found: &Found) -> Result<Option<SoftwareAnswer>, EventsError> {
    match found {
        Found::NoRun => Ok(None),
        Found::NotRead => refusal(REFUSED_NOT_READ, None, None).map(Some),
        Found::Run(summary) => summary
            .complete
            .as_ref()
            .map_or_else(
                || refusal(REFUSED_NO_COMPLETE_RUN, None, summary.failed.as_ref()),
                |run| read_run(ask, kind, run, summary.failed.as_ref()),
            )
            .map(Some),
    }
}


fn json_bytes(answer: Option<&SoftwareAnswer>) -> Result<usize, EventsError> {
    serde_json::to_vec(&answer)
        .map(|text| text.len())
        .map_err(|_source| EventsError::Malformed)
}


/// The answer as it is when its JSON takes at most `room` bytes, else `too_large` with the number of its lines.
pub fn fitted(answer: Option<SoftwareAnswer>, room: usize) -> Result<Option<SoftwareAnswer>, EventsError> {
    let fits = json_bytes(answer.as_ref())? <= room;
    Ok(match answer {
        Some(SoftwareAnswer::Listed(list)) if !fits => Some(SoftwareAnswer::Refused(SoftwareRefusal {
            refused: REFUSED_TOO_LARGE,
            count: Some(list.items.len() as u64),
            newest_failed: list.newest_failed,
            newest_failed_at: list.newest_failed_at,
        })),
        kept => kept,
    })
}


/// Each list stays under `MAX_KIND_BYTES` and the whole reply under `MAX_REPLY_BYTES`: the updates take what the programs left.
pub fn view_of(agent: String, programs: Option<SoftwareAnswer>, updates: Option<SoftwareAnswer>) -> Result<SoftwareView, EventsError> {
    let shown = fitted(programs, MAX_KIND_BYTES)?;
    let left = MAX_REPLY_BYTES - REPLY_FRAME_BYTES - json_bytes(shown.as_ref())?;
    Ok(SoftwareView {
        agent,
        programs: shown,
        updates: fitted(updates, left.min(MAX_KIND_BYTES))?,
    })
}


/// The search, then one read for each list that has a complete run.
pub fn read_software(ask: &AskFn<'_>, request: &SoftwareRequest) -> Result<SoftwareView, EventsError> {
    let [programs, updates] = find_runs(ask, request.now_ms)?;
    let listed = answer_of(ask, Kind::Programs, &programs)?;
    let offered = answer_of(ask, Kind::Updates, &updates)?;
    view_of(request.agent.clone(), listed, offered)
}


/// The settings check, the search, then one read for each list, under one deadline; the tenant is only the scope's.
pub fn fetch_software_timed(
    settings: &FetchSettings,
    scope: &TenantScope,
    request: &SoftwareRequest,
    elapsed: &dyn Fn() -> Duration,
) -> Result<SoftwareView, EventsError> {
    validate_events_settings(settings).map_err(|_source| EventsError::Setup)?;
    search_window(request.now_ms, WIDE_WINDOW_SECONDS)?;
    let client = agent_for(settings).map_err(|_source| EventsError::Setup)?;
    let password = read_key(settings).map_err(|_source| EventsError::Setup)?;
    let wait = longest_wait(settings, SETTINGS_WAIT);
    let budget = || wait.saturating_sub(elapsed());
    check_profile(&client, settings, &password, &limits(), left_of(&budget)?)?;
    let ask = |statement: &str, own: &[(&str, &str)], longest: usize| {
        let params: Vec<(&str, &str)> = [("tenant", tenant_of(scope)), ("agent", request.agent.as_str())]
            .into_iter()
            .chain(own.iter().copied())
            .collect();
        let response = send_statement(&client, settings, &password, statement, &params, left_of(&budget)?)?;
        let code = exception_code(response.headers());
        match classify_reply(response.status(), code) {
            Some(class) => Err(failure_of(code, class)),
            None => read_within(&mut response.into_body().into_reader(), longest),
        }
    };
    read_software(&ask, request)
}


/// The production read, on the real monotonic clock.
pub fn fetch_software(settings: &FetchSettings, scope: &TenantScope, request: &SoftwareRequest) -> Result<SoftwareView, EventsError> {
    let started = Instant::now();
    fetch_software_timed(settings, scope, request, &|| started.elapsed())
}


/// A read task that ended without a result (panic or cancellation) is the fixed `Join` error.
pub fn joined_software(outcome: JoinedSoftware) -> Result<SoftwareView, EventsError> {
    outcome.unwrap_or(Err(EventsError::Join))
}


/// The agent id of the path, or a refusal before any I/O; a query string is refused too, nothing can be chosen.
pub fn asked_agent(query: Option<&str>, path: Result<Path<String>, PathRejection>) -> Result<String, EventsError> {
    path.ok()
        .map(|Path(agent)| agent)
        .filter(|agent| query.is_none() && is_agent_id(agent, MAX_AGENT_BYTES))
        .ok_or(EventsError::BadRequest)
}


/// Both lists under one place of the events module, never waited for; the place moves into the blocking task until the last call ends.
pub async fn software_flow(identity: &ApiIdentity, state: &SoftwareListState, agent: String) -> Result<SoftwareView, EventsError> {
    let scope = tenant_scope(&identity.tenant).map_err(|_source| EventsError::Tenant)?;
    let admitted = Arc::clone(&state.permits).try_acquire_owned().map_err(|_full| EventsError::Unavailable)?;
    let settings = (state.settings)();
    let request = SoftwareRequest {
        agent,
        now_ms: (state.now_ms)(),
    };
    joined_software(
        tokio::task::spawn_blocking(move || {
            let _held = admitted;
            fetch_software(&settings, &scope, &request)
        })
        .await,
    )
}


/// The answer to a failed read; only the class of the error is logged.
pub fn software_failure(error: &EventsError) -> Response {
    let category = error_category(error);
    tracing::warn!(category, "software of a machine not read");
    refusal_of(error, LIMIT_TEXT)
}


#[utoipa::path(
    get,
    path = "/agents/{agent}/software",
    params(("agent" = String, Path, description = "The agent id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The last complete lists; null: no run in 8 days, or no such machine", body = SoftwareView),
        (status = 400, description = "The agent id or a query string is refused"),
        (status = 401, description = "No valid session"),
        (status = 403, description = "Permission denied"),
        (status = 502, description = "The event store gave an unusable reply or refused the read"),
        (status = 503, description = "The event store cannot be read now, or every place of the events module is taken")
    )
)]
pub async fn software_list_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(state): Extension<SoftwareListState>,
    RawQuery(query): RawQuery,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let answer = match asked_agent(query.as_deref(), path) {
        Ok(agent) => software_flow(&identity, &state, agent).await,
        Err(error) => Err(error),
    };
    answer.map_or_else(|error| software_failure(&error), |view| Json(view).into_response())
}


pub fn software_list_router(state: SoftwareListState) -> Router<SharedState> {
    Router::new()
        .route(SOFTWARE_LIST_PATH, get(software_list_endpoint))
        .layer(Extension(state))
}


pub fn software_list_mounted(runtime: &EventsRuntime, permits: &Arc<Semaphore>) -> Router<SharedState> {
    let engine = Arc::clone(&runtime.settings);
    software_list_router(SoftwareListState {
        settings: Arc::new(move || FetchSettings::clone(&current_config(&engine))),
        permits: Arc::clone(permits),
        now_ms: Arc::clone(&runtime.now_ms),
    })
}


/// `software.read`: what is installed is a map of what can be attacked, so a reader does not hold it.
pub fn software_list_access() -> AccessTable {
    [(
        route_key("GET", SOFTWARE_LIST_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_SOFTWARE_READ.to_owned()),
            sensitive: true,
        },
    )]
    .into_iter()
    .collect()
}


pub fn software_list_document() -> OpenApiDocument {
    SoftwareListDoc::openapi()
}
