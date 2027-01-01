//! What a tenant is told in an hour: one alert for each series, `MAX_ALERTS_PER_HOST_HOUR` for each machine and rule, and one for each rule that cannot be judged.

use crate::alerting::{Cause, Detail, Firing};
use crate::fingerprint::fingerprint;
use crate::model::Rule;
use crate::sets::{crowded_labels, start_of_day};
use crate::types::{Failures, HostCounts, Labels, SeriesFirings, Timestamp, ToldSeries};
use core_pg::scope::TenantScope;
use metrics_ingest::host::HOST_LABEL;
use std::collections::{BTreeMap, BTreeSet};


/// A series with a new start is told again this long after its last alert, no sooner.
pub const REPEAT_AFTER_SECONDS: u64 = 3_600;


pub const MAX_ALERTS_PER_HOST_HOUR: usize = 32;


/// A rule that failed at every round for this long is told.
pub const FAILING_AFTER_SECONDS: u64 = 600;


/// The rule id of the alert of a rule that cannot be judged, stored as it is; no rule of a file may take it.
pub const RULE_FAILING_ID: &str = "metric-alerts.rule_failing";


pub const FAILING_RULE_LABEL: &str = "rule";


pub const FAILING_REASON_LABEL: &str = "reason";


/// The last alert of one series: its rule and machine, when it names one, its start, when it was first told, when the alerts before it were, within the hour, and whether the service closed it since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    pub place: Option<(String, String)>,
    pub since: Timestamp,
    pub at: Timestamp,
    pub earlier: Vec<Timestamp>,
    pub returned: bool,
}


/// A rule that failed at every round since `since`; `reason` is the class of its first failure, kept so that the alert has one id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failing {
    pub since: Timestamp,
    pub reason: &'static str,
}


/// What the limits let through, the table of the next round, and how many alerts wait.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Hour {
    pub told: ToldSeries,
    pub counts: HostCounts,
    pub limited: BTreeSet<(String, String)>,
    pub firings: Vec<Firing>,
    pub held: usize,
}


pub fn within_hour(at: Timestamp, now: Timestamp) -> bool {
    now.saturating_sub(at) < REPEAT_AFTER_SECONDS
}


/// When the series was told in the last hour.
pub fn told_times(told: &Told, now: Timestamp) -> Vec<Timestamp> {
    let times = told.earlier.iter().copied().chain([told.at]);
    times.filter(|at| within_hour(*at, now)).collect()
}


/// The table without the entries over an hour old whose series no longer fires; the time of one that fires does not move.
pub fn still_told(previous: &ToldSeries, firings: &SeriesFirings, now: Timestamp) -> ToldSeries {
    let firing: BTreeSet<&String> = firings.iter().map(|(key, _)| key).collect();
    let kept = previous.iter().filter(|(key, told)| within_hour(told.at, now) || firing.contains(key));
    kept.map(|(key, told)| (key.clone(), told.clone())).collect()
}


/// The alerts told in the last hour, by rule and machine; a series told twice counts twice.
pub fn counts_of(told: &ToldSeries, now: Timestamp) -> HostCounts {
    let placed = told.values().filter_map(|entry| entry.place.clone().map(|place| (place, entry)));
    placed.fold(HostCounts::new(), |mut counts, (place, entry)| {
        *counts.entry(place).or_default() += told_times(entry, now).len();
        counts
    })
}


/// Holds a new start of a machine at its limit or of a series told within the hour, and names the machine at its limit; a start already told always passes, so a failed insert is tried again. A series whose alert the service closed does not wait for its hour, once.
pub fn tell(mut hour: Hour, key: String, firing: Firing, now: Timestamp) -> Hour {
    let place = firing.labels.get(HOST_LABEL).map(|host| (firing.rule_id.clone(), host.clone()));
    let full = place
        .clone()
        .filter(|found| hour.counts.get(found).is_some_and(|count| *count >= MAX_ALERTS_PER_HOST_HOUR));
    let last = hour.told.get(&key);
    if last.is_some_and(|told| told.since == firing.since) {
        hour.firings.push(firing);
    } else if let Some(limited) = full {
        hour.held += 1;
        let labels = crowded_labels(&limited.1);
        if hour.limited.insert(limited) {
            let since = start_of_day(now);
            let detail = Detail::NotWatched(BTreeSet::from([Cause::HourLimit]));
            hour.firings.push(Firing {
                labels,
                since,
                detail,
                ..firing
            });
        }
    } else if last.is_some_and(|told| within_hour(told.at, now) && !told.returned) {
        hour.held += 1;
    } else {
        let told = Told {
            place: place.clone(),
            since: firing.since,
            at: now,
            earlier: last.map_or_else(Vec::new, |told| told_times(told, now)),
            returned: false,
        };
        hour.told.insert(key, told);
        place.into_iter().for_each(|found| *hour.counts.entry(found).or_default() += 1);
        hour.firings.push(firing);
    }
    hour
}


/// The firings of one round under the limits of the hour, in their order.
pub fn told_in_hour(previous: &ToldSeries, firings: SeriesFirings, now: Timestamp) -> Hour {
    let told = still_told(previous, &firings, now);
    let start = Hour {
        counts: counts_of(&told, now),
        told,
        ..Hour::default()
    };
    firings.into_iter().fold(start, |hour, (key, firing)| tell(hour, key, firing, now))
}


/// The rules that failed this round, each with the start of its run of failures; a rule that answered leaves.
pub fn failing_with(previous: &Failures, faults: &BTreeMap<String, &'static str>, now: Timestamp) -> Failures {
    let started = |id: &String, reason: &'static str| previous.get(id).copied().unwrap_or(Failing { since: now, reason });
    faults.iter().map(|(id, reason)| (id.clone(), started(id, reason))).collect()
}


/// One firing for each rule that failed for `FAILING_AFTER_SECONDS`, keyed by the rule alone.
pub fn failing_firings(rules: &[Rule], failing: &Failures, tenant: &TenantScope, now: Timestamp) -> SeriesFirings {
    let long = |rule: &Rule| {
        let found = failing.get(&rule.id).copied();
        found.filter(|run| now.saturating_sub(run.since) >= FAILING_AFTER_SECONDS)
    };
    rules
        .iter()
        .filter_map(|rule| long(rule).map(|run| (rule, run)))
        .map(|(rule, run)| {
            let named = (FAILING_RULE_LABEL.to_owned(), rule.id.clone());
            let key = fingerprint(RULE_FAILING_ID, std::slice::from_ref(&named));
            let firing = Firing {
                tenant: tenant.clone(),
                rule_id: RULE_FAILING_ID.to_owned(),
                labels: Labels::from([named, (FAILING_REASON_LABEL.to_owned(), run.reason.to_owned())]),
                severity: rule.severity,
                since: run.since,
                detail: Detail::Plain,
            };
            (key, firing)
        })
        .collect()
}
