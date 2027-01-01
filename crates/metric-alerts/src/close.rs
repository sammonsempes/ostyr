//! The open alerts of a series in the store: closed when the series is back, or found again after a restart.

use crate::alerting::{stored_rule_id, Firing};
use crate::fingerprint::fingerprint;
use crate::recover::{micros, named_since, recovery_class, SERIES_PREFIX};
use crate::round::RoundStates;
use crate::types::{AskedSeries, Timestamp};
use alerts::error::StoreError;
use alerts::model::{TriageChange, TriageStatus};
use alerts::store::set_triage;
use alerts::types::{Executor, Row};
use chrono::{DateTime, SecondsFormat};
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::warn;


/// `$1` tenant, `$2` rule ids, `$3` series, `$4` the triage states that leave an alert out, three JSON lists: `(id, rule id, event ids)` of the oldest alerts, in one pass; the `CASE` keeps the long list of series away from the alerts of other rules.
pub const OPEN_SQL: &str = "SELECT alerts.id, alerts.rule_id, alerts.event_ids::text FROM alerts WHERE alerts.tenant = $1 \
                            AND CASE WHEN alerts.rule_id = ANY (ARRAY(SELECT jsonb_array_elements_text($2::text::jsonb))) \
                            THEN alerts.event_ids ?| ARRAY(SELECT jsonb_array_elements_text($3::text::jsonb)) ELSE false END \
                            AND NOT EXISTS (SELECT 1 FROM alert_triage WHERE alert_triage.tenant = $1 AND alert_triage.alert_id = alerts.id \
                            AND alert_triage.status = ANY (ARRAY(SELECT jsonb_array_elements_text($4::text::jsonb))) OFFSET 0) \
                            ORDER BY alerts.created, alerts.id LIMIT 1000";


/// Rows of one read, the `LIMIT` of `OPEN_SQL`, and series asked in one round.
pub const MAX_OPEN: usize = 1000;


pub const RULE_COLUMN: usize = 1;


pub const EVENTS_COLUMN: usize = 2;


/// The actor of a close, by which the on-call service knows that nobody read the alert.
pub const CLOSER: &str = "metric-alerts";


/// Any of them: a person was there, the alert stays as it is.
pub const TOUCHED: [TriageStatus; 3] = [TriageStatus::Acknowledged, TriageStatus::Closed, TriageStatus::FalsePositive];


/// Either of them ends an alert; an acknowledged one is still open.
pub const ENDED: [TriageStatus; 2] = [TriageStatus::Closed, TriageStatus::FalsePositive];


/// A series that has been back to normal for long enough, since `since`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Returned {
    pub key: String,
    pub rule_id: String,
    pub since: Timestamp,
}


pub fn list_text(items: impl Iterator<Item = String>) -> String {
    let distinct: BTreeSet<String> = items.collect();
    json!(distinct).to_string()
}


pub async fn read_open(exec: Executor<'_, '_>, scope: &TenantScope, asked: &AskedSeries, left_out: &[TriageStatus]) -> Result<Vec<Row>, PgError> {
    let params = vec![
        list_text(asked.values().map(|(rule_id, _)| stored_rule_id(rule_id))),
        list_text(asked.keys().map(|key| format!("{SERIES_PREFIX}{key}"))),
        list_text(left_out.iter().map(ToString::to_string)),
    ];
    exec(scope.clone(), OPEN_SQL, params).await
}


/// The alert id and the series of a row; `None` unless its rule and its events name one asked series, with a start that is not after the asked time.
pub fn open_of<'a>(asked: &'a AskedSeries, row: &Row) -> Option<(String, &'a str, Timestamp)> {
    let (id, stored, events) = (row.first()?, row.get(RULE_COLUMN)?, row.get(EVENTS_COLUMN)?);
    let event_ids: Vec<String> = serde_json::from_str(events).ok()?;
    let (key, (rule_id, latest)) = event_ids
        .iter()
        .filter_map(|event| event.strip_prefix(SERIES_PREFIX))
        .find_map(|series| asked.get_key_value(series))?;
    named_since(rule_id, key, events, *latest)
        .filter(|_| *stored == stored_rule_id(rule_id))
        .map(|_| (id.clone(), key.as_str(), *latest))
}


/// The fixed words of a close and its time in UTC; `None` past the years a date can hold.
pub fn note_of(since: Timestamp) -> Option<String> {
    let at = DateTime::from_timestamp(i64::try_from(since).ok()?, 0)?;
    let time = at.to_rfc3339_opts(SecondsFormat::Secs, true);
    Some(format!("the measure is back to normal since {time}"))
}


/// Closes one alert that nobody touched; `false` when a person was there first or the alert is gone.
pub async fn close_one(exec: Executor<'_, '_>, scope: &TenantScope, id: &str, note: String, now: Timestamp) -> Result<bool, &'static str> {
    let change = TriageChange {
        status: TriageStatus::Closed,
        actor: CLOSER.to_owned(),
        note: Some(note),
        now: micros(now),
    };
    match set_triage(exec, scope, id, &change, None).await {
        Ok(_) => Ok(true),
        Err(StoreError::Conflict | StoreError::NotFound) => Ok(false),
        Err(StoreError::Pg(fault)) => Err(recovery_class(&fault)),
        Err(_) => Err("other"),
    }
}


/// Closes the alerts of the series that are back, oldest first, at most `MAX_OPEN` series and alerts a round; the first failure ends the round. A series is asked for again after a failure or a full page. The next start of a series closed here does not wait for its hour. Answers how many were closed.
pub async fn close_returned(
    exec: Executor<'_, '_>,
    stop: &AtomicBool,
    scope: &TenantScope,
    returned: Vec<Returned>,
    now: Timestamp,
    states: &mut RoundStates,
) -> usize {
    let sorted: AskedSeries = returned.into_iter().map(|series| (series.key, (series.rule_id, series.since))).collect();
    let asked: AskedSeries = sorted.into_iter().take(MAX_OPEN).collect();
    let read = if asked.is_empty() || stop.load(Ordering::SeqCst) {
        Ok(Vec::new())
    } else {
        read_open(exec, scope, &asked, &TOUCHED).await
    };
    let mut fault = read.as_ref().err().map(recovery_class);
    let rows = read.unwrap_or_else(|_| Vec::new());
    let open: Vec<(String, &str, String)> = rows
        .iter()
        .filter_map(|row| open_of(&asked, row))
        .filter_map(|(id, key, since)| note_of(since).map(|note| (id, key, note)))
        .collect();
    let (count, refused) = (rows.len(), rows.len() - open.len());
    if refused > 0 {
        warn!(refused, "stored metric alerts refused for closing");
    }
    let full = count >= MAX_OPEN;
    if full {
        warn!(count, "open metric alerts to close, the rest in later rounds");
    }
    let again = full && !open.is_empty();
    let mut closed = 0;
    for (id, key, note) in open {
        if fault.is_none() && !stop.load(Ordering::SeqCst) {
            match close_one(exec, scope, &id, note, now).await {
                Ok(done) => {
                    closed += usize::from(done);
                    states
                        .told
                        .get_mut(key)
                        .filter(|_| done)
                        .into_iter()
                        .for_each(|told| told.returned = true);
                }
                Err(class) => fault = Some(class),
            }
        }
    }
    match fault {
        Some(class) => warn!(class, "closing failed, retrying next round"),
        None if again => {}
        None => states
            .quiet
            .iter_mut()
            .filter(|(key, _)| asked.contains_key(*key))
            .for_each(|(_, quiet)| quiet.asked = true),
    }
    closed
}


/// The key of the series of a firing.
pub fn firing_key(firing: &Firing) -> String {
    let pairs: Vec<(String, String)> = firing.labels.iter().map(|(name, value)| (name.clone(), value.clone())).collect();
    fingerprint(&firing.rule_id, &pairs)
}


/// The level series this process has to look up before it tells them, and those of them that an open alert tells already; none when the store does not answer, since a second alert is better than none.
pub async fn already_open(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    firings: &[Firing],
    now: Timestamp,
    unsure: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let asked: AskedSeries = firings
        .iter()
        .map(|firing| (firing_key(firing), (firing.rule_id.clone(), now)))
        .filter(|(key, _)| unsure.contains(key))
        .collect();
    let read = if asked.is_empty() {
        Ok(Vec::new())
    } else {
        read_open(exec, scope, &asked, &ENDED).await
    };
    let rows = read.unwrap_or_else(|fault| {
        let class = recovery_class(&fault);
        warn!(class, "open alerts not read, the levels are told again");
        Vec::new()
    });
    let open = rows
        .iter()
        .filter_map(|row| open_of(&asked, row))
        .map(|(_, key, _)| key.to_owned())
        .collect();
    (asked.into_keys().collect(), open)
}
