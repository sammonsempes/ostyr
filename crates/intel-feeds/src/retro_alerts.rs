//! Retro-match groups as alerts of the alert store: one insert per run, ids derived by the store's own rule, text bounded.

use crate::limits::{MAX_NAMED_CUTS, MAX_RETRO_GROUPS_PER_INDICATOR_DAY, NANOS_PER_MICRO};
use crate::retro::{Direction, IndicatorCut, MatchGroup, RetroRun, RetroSettings, RetroSummary};
use crate::sample::bounded_text;
use crate::types::AlertInsertFn;
use alerts::entity::{entity_text, EntityText, ENTITY_CUT_OPEN};
use alerts::error::StoreError;
use alerts::id::{absorb, alert_id};
use alerts::model::{Alert, Severity};
use alerts::store::{check_alert, summarise};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime, UtcOffset};
use tracing::{info, warn};


pub const RETRO_RULE_ID: &str = "intel.retro_match.ip";


pub const TRUNCATED_RULE_ID: &str = "intel.retro_match.truncated";


pub const RETRO_TITLE: &str = "Threat intelligence indicator matched stored events";


pub const TRUNCATED_TITLE: &str = "Threat intelligence retro match truncated";


pub const REFUSED_TOO_LONG: &str = "too_long";


pub const REFUSED_MIXED: &str = "mixed";


pub const RETRO_SEVERITY: Severity = Severity::Medium;


#[derive(Debug, Error)]
pub enum BuildError {
    #[error("a time cannot be written as RFC 3339")]
    Time(#[source] time::error::Format),
    #[error("a time is outside the supported UTC range")]
    Range,
}


#[derive(Debug, Error)]
pub enum AlertsError {
    #[error("the retro tenant is not a valid tenant name")]
    Tenant(#[source] PgError),
    #[error("the clock is before the epoch or beyond the alert time range")]
    Clock,
    #[error("the alert insert failed")]
    Insert(#[source] StoreError),
}


/// `refused` alerts failed a build or `check_alert` and were skipped (`alert_refused`); `inserted` of `built` were new, the other `known` were already stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreReport {
    pub built: usize,
    pub refused: usize,
    pub entity_refused: usize,
    pub inserted: usize,
    pub known: usize,
    pub truncated_alert: bool,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub alerts: Vec<Alert>,
    pub refused: usize,
    pub entity_refused: usize,
}


pub fn direction_name(direction: Direction) -> &'static str {
    match direction {
        Direction::Source => "source",
        Direction::Destination => "destination",
    }
}


/// `retro:` plus SHA-256 over the length-prefixed tenant, indicator, matched IP text, direction, cut host and UTC event day: the same group on a rerun is the same alert.
pub fn event_id_of(group: &MatchGroup) -> String {
    let mut hasher = Sha256::new();
    let day = group.event_day.to_string();
    [
        group.tenant.as_str(),
        group.indicator.as_str(),
        group.matched_ip.as_str(),
        direction_name(group.direction),
        group.host.as_str(),
        day.as_str(),
    ]
    .into_iter()
    .for_each(|part| absorb(&mut hasher, part));
    format!("retro:{:x}", hasher.finalize())
}


/// The entity text of the source host and the refusal reason: a mixed group or a source over `MAX_ENTITY_SOURCE_CHARS` is no entity, named.
pub fn entity_outcome(group: &MatchGroup) -> (Option<String>, Option<&'static str>) {
    match (group.entity_mixed, entity_text(&group.entity_source)) {
        (true, _) => (None, Some(REFUSED_MIXED)),
        (false, EntityText::Named(text)) => (Some(text), None),
        (false, EntityText::Absent) => (None, None),
        (false, EntityText::TooLong) => (None, Some(REFUSED_TOO_LONG)),
    }
}


pub fn rfc3339(time: OffsetDateTime) -> Result<String, BuildError> {
    time.format(&Rfc3339).map_err(BuildError::Time)
}


/// The group as an alert: a fixed title, the indicator, feed, TLP, count and times only in the summary, the host as `entity_text` of the source host.
pub fn alert_of(group: &MatchGroup, now_micros: u64) -> Result<Alert, BuildError> {
    let first = rfc3339(group.first_time)?;
    let last = rfc3339(group.last_time)?;
    let (host, refused) = entity_outcome(group);
    let entity_cut = host.as_deref().is_some_and(|text| text.contains(ENTITY_CUT_OPEN));
    let event_ids = vec![event_id_of(group)];
    Ok(Alert {
        id: alert_id(&group.tenant, RETRO_RULE_ID, &event_ids),
        tenant: group.tenant.clone(),
        rule_id: RETRO_RULE_ID.to_owned(),
        rule_title: RETRO_TITLE.to_owned(),
        severity: RETRO_SEVERITY,
        event_time: first.clone(),
        created_micros: now_micros,
        host_name: host,
        user_name: None,
        event_ids,
        summary: summarise(&json!({
            "indicator": bounded_text(&group.indicator),
            "feed": bounded_text(&group.feed),
            "tlp": bounded_text(&group.tlp),
            "matched_ip": group.matched_ip,
            "direction": direction_name(group.direction),
            "matches": group.matches,
            "first_time": first,
            "last_time": last,
            "event_day": group.event_day.to_string(),
            "host_cut": group.host_cut,
            "entity_host_cut": entity_cut,
            "entity_host_refused": refused,
        })),
    })
}


/// A run that lost groups, by the total cap or by the cap per indicator, gets the truncation alert.
pub fn lost_groups(summary: &RetroSummary) -> bool {
    summary.truncated || !summary.cut.is_empty()
}


/// SHA-256 over the sorted, length-prefixed (indicator, event day) pairs: the same cuts in any order are one text.
pub fn cut_digest(cut: &[IndicatorCut]) -> String {
    let mut pairs: Vec<(&str, String)> = cut.iter().map(|entry| (entry.indicator.as_str(), entry.event_day.to_string())).collect();
    pairs.sort();
    let mut hasher = Sha256::new();
    pairs.iter().for_each(|(indicator, day)| {
        absorb(&mut hasher, indicator);
        absorb(&mut hasher, day);
    });
    format!("{:x}", hasher.finalize())
}


/// `retro-truncated:<day>` without a cut; a cut adds `full` or `cut` and the digest, so a truncated run is never hidden by an earlier cut-only alert.
pub fn truncated_event_id(summary: &RetroSummary, day: Date) -> String {
    if summary.cut.is_empty() {
        format!("retro-truncated:{day}")
    } else {
        let kind = if summary.truncated { "full" } else { "cut" };
        format!("retro-truncated:{day}:{kind}:{}", cut_digest(&summary.cut))
    }
}


/// The `MAX_NAMED_CUTS` cuts with the most groups, and how many are not named.
pub fn named_cuts(cut: &[IndicatorCut]) -> (Vec<Value>, usize) {
    let mut ordered: Vec<&IndicatorCut> = cut.iter().collect();
    ordered.sort_by_key(|entry| (Reverse(entry.groups), entry.indicator.as_str(), entry.event_day));
    let named = ordered
        .iter()
        .take(MAX_NAMED_CUTS)
        .map(|entry| json!({"indicator": bounded_text(&entry.indicator), "event_day": entry.event_day.to_string(), "groups": entry.groups}))
        .collect();
    (named, cut.len().saturating_sub(MAX_NAMED_CUTS))
}


/// The figures a scheduled run adds: indicators matched and shown, then the cuts when there are any; a hunt adds nothing.
pub fn loss_figures(summary: &RetroSummary) -> Vec<(&'static str, Value)> {
    let coverage = summary.indicators_matched.map(|matched| {
        vec![
            ("indicators_matched", json!(matched)),
            ("indicators_shown", json!(summary.indicators_shown)),
        ]
    });
    let cuts = (!summary.cut.is_empty()).then(|| {
        let (named, not_named) = named_cuts(&summary.cut);
        vec![
            ("cut_indicators", json!(summary.cut.len())),
            ("groups_kept_per_day", json!(MAX_RETRO_GROUPS_PER_INDICATOR_DAY)),
            ("cut", Value::Array(named)),
            ("cut_not_named", json!(not_named)),
        ]
    });
    coverage.into_iter().chain(cuts).flatten().collect()
}


/// One alert per UTC day of the window start, and with cuts one per distinct set of them (`truncated_event_id`; the first insert of an id wins).
pub fn truncated_alert(summary: &RetroSummary, now_micros: u64) -> Result<Alert, BuildError> {
    let start = summary.window_start.checked_to_offset(UtcOffset::UTC).ok_or(BuildError::Range)?;
    let event_ids = vec![truncated_event_id(summary, start.date())];
    let window = [
        ("more_than", json!(summary.more_than)),
        ("window_start", json!(rfc3339(summary.window_start)?)),
        ("window_end", json!(rfc3339(summary.window_end)?)),
    ];
    let figures: Map<String, Value> = window
        .into_iter()
        .chain(loss_figures(summary))
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
    Ok(Alert {
        id: alert_id(&summary.tenant, TRUNCATED_RULE_ID, &event_ids),
        tenant: summary.tenant.clone(),
        rule_id: TRUNCATED_RULE_ID.to_owned(),
        rule_title: TRUNCATED_TITLE.to_owned(),
        severity: RETRO_SEVERITY,
        event_time: rfc3339(start)?,
        created_micros: now_micros,
        host_name: None,
        user_name: None,
        event_ids,
        summary: summarise(&Value::Object(figures)),
    })
}


/// A build or `check_alert` refusal is the fixed text of its error, never alert content.
pub fn checked(scope: &TenantScope, candidate: Result<Alert, BuildError>) -> Result<Alert, String> {
    let alert = candidate.map_err(|error| error.to_string())?;
    check_alert(scope, &alert).map_err(|error| error.to_string())?;
    Ok(alert)
}


/// Every alert goes through `check_alert` first; a refused one is skipped, counted and logged by its error's fixed text, the rest are kept, sorted by id and distinct.
pub fn build_alerts(scope: &TenantScope, run: &RetroRun, now_micros: u64) -> Built {
    let candidates = run
        .groups
        .iter()
        .map(|group| alert_of(group, now_micros))
        .chain(lost_groups(&run.summary).then(|| truncated_alert(&run.summary, now_micros)));
    let results: Vec<Result<Alert, String>> = candidates.map(|candidate| checked(scope, candidate)).collect();
    let refused = results.iter().filter(|result| result.is_err()).count();
    results
        .iter()
        .filter_map(|result| result.as_ref().err())
        .for_each(|reason| warn!(reason, "alert_refused"));
    let mut alerts: Vec<Alert> = results.into_iter().filter_map(Result::ok).collect();
    alerts.sort_by(|left, right| left.id.cmp(&right.id));
    alerts.dedup_by(|right, left| right.id == left.id);
    let entity_refused = run.groups.iter().filter(|group| entity_outcome(group).1.is_some()).count();
    Built {
        alerts,
        refused,
        entity_refused,
    }
}


pub fn micros_of(now: OffsetDateTime) -> Result<u64, AlertsError> {
    u64::try_from(now.unix_timestamp_nanos() / NANOS_PER_MICRO).map_err(|_| AlertsError::Clock)
}


/// The whole run in one `insert` call under the scope of the run's own tenant ("inserted N of M, M-N already known"; the first insert of an id wins, a later larger count is not written back).
pub fn store_run(settings: &RetroSettings, run: &RetroRun, now: OffsetDateTime, insert: &AlertInsertFn) -> Result<StoreReport, AlertsError> {
    let scope = tenant_scope(&settings.reader.tenant).map_err(AlertsError::Tenant)?;
    let built = build_alerts(&scope, run, micros_of(now)?);
    let inserted = insert(&scope, &built.alerts).map_err(AlertsError::Insert)?;
    let report = StoreReport {
        built: built.alerts.len(),
        refused: built.refused,
        entity_refused: built.entity_refused,
        inserted,
        known: built.alerts.len().saturating_sub(inserted),
        truncated_alert: lost_groups(&run.summary),
    };
    let (built_count, refused, known, entity_refused) = (report.built, report.refused, report.known, report.entity_refused);
    info!(inserted, built_count, known, refused, entity_refused, "retro alerts stored");
    Ok(report)
}
