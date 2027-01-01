//! Firing metric rules as alerts of the alert store.

use crate::fingerprint::fingerprint;
use crate::hourly::RULE_FAILING_ID;
use crate::model::Severity as RuleSeverity;
use crate::share::Figures;
use crate::token::{is_token, shown};
use crate::types::{Labels, Timestamp};
use alerts::entity::{entity_text, EntityText, ENTITY_CUT_OPEN};
use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::model::{Alert, Severity};
use alerts::store::{insert_alerts, summarise, MAX_ALERTS_PER_INSERT, MAX_CREATED_MICROS, MAX_TITLE_CHARS};
use alerts::types::Executor;
use core_pg::scope::{tenant_of, TenantScope};
use metrics_ingest::host::HOST_LABEL;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;


pub const RULE_ID_PREFIX: &str = "metric.";


pub const TITLE_PREFIX: &str = "Metric alert ";


pub const ASSET_LABEL: &str = "asset";


pub const MAX_LABELS: usize = 16;


pub const MORE_FIXED_CHARS: usize = 9;


pub const MAX_FIRING_LABELS: usize = 1000;


pub const MICROS_PER_SECOND: u64 = 1_000_000;


pub const REFUSED_TOO_LONG: &str = "too_long";


/// The shared entity text of the asset label, else of the `host.id` label, `Absent` when the firing has neither.
pub fn asset_entity(firing: &Firing) -> EntityText {
    firing
        .labels
        .get(ASSET_LABEL)
        .or_else(|| firing.labels.get(HOST_LABEL))
        .map_or(EntityText::Absent, |host| entity_text(host))
}


/// True when the firing names a host over the entity source bound.
pub fn host_refused(firing: &Firing) -> bool {
    asset_entity(firing) == EntityText::TooLong
}


/// Why sets of a machine or of a rule are not watched, or their alerts held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    TooMany,
    NoTotal,
    HourLimit,
}


/// What the summary of an alert says beside its labels, at its first round; never a part of its id.
#[derive(Debug, Clone, PartialEq)]
pub enum Detail {
    Plain,
    NotWatched(BTreeSet<Cause>),
    Share(Figures),
}


/// The fixed word of a cause, in the log and in the summary.
pub fn cause_word(cause: Cause) -> &'static str {
    match cause {
        Cause::TooMany => "too_many",
        Cause::NoTotal => "no_total",
        Cause::HourLimit => "hour_limit",
    }
}


pub fn detail_fields(detail: &Detail) -> Vec<(&'static str, Value)> {
    match detail {
        Detail::Plain => Vec::new(),
        Detail::NotWatched(causes) => {
            let words: Vec<&str> = causes.iter().copied().map(cause_word).collect();
            vec![("causes", json!(words))]
        }
        Detail::Share(figures) => vec![
            ("value", json!(figures.value)),
            ("total", json!(figures.total)),
            ("share", json!(figures.share)),
        ],
    }
}


/// One firing period of a rule on one series; `since` is the breach start in seconds.
#[derive(Debug, Clone, PartialEq)]
pub struct Firing {
    pub tenant: TenantScope,
    pub rule_id: String,
    pub labels: Labels,
    pub severity: RuleSeverity,
    pub since: Timestamp,
    pub detail: Detail,
}


pub fn severity_of(severity: RuleSeverity) -> Severity {
    match severity {
        RuleSeverity::Low => Severity::Low,
        RuleSeverity::Medium => Severity::Medium,
        RuleSeverity::High => Severity::High,
        RuleSeverity::Critical => Severity::Critical,
    }
}


/// The rule id of the stored alert: `metric.` and the id of the rule, but the alert of a rule that cannot be judged has its own.
pub fn stored_rule_id(rule_id: &str) -> String {
    if rule_id == RULE_FAILING_ID {
        rule_id.to_owned()
    } else {
        format!("{RULE_ID_PREFIX}{rule_id}")
    }
}


/// The rule id is a token, `since` fits in alert microseconds and there are at most `MAX_FIRING_LABELS` labels; label texts never invalidate a firing.
pub fn is_valid(firing: &Firing) -> bool {
    firing
        .since
        .checked_mul(MICROS_PER_SECOND)
        .is_some_and(|micros| micros <= MAX_CREATED_MICROS)
        && is_token(&firing.rule_id)
        && firing.labels.len() <= MAX_FIRING_LABELS
}


/// The prefix, the rule id, then the first `MAX_LABELS` `name=value` pieces that fit within `MAX_TITLE_CHARS`, each part shown as itself or as `#digest`; the rest is `(+N more)`.
pub fn title_of(rule_id: &str, labels: &Labels) -> String {
    let reserve = MORE_FIXED_CHARS + labels.len().to_string().len();
    let (listed, omitted) = labels.iter().enumerate().fold(
        (format!("{TITLE_PREFIX}{rule_id}"), usize::default()),
        |(text, count), (index, (name, value))| {
            let piece = format!(" {}={}", shown(name), shown(value));
            if index < MAX_LABELS && text.chars().count() + piece.chars().count() + reserve <= MAX_TITLE_CHARS {
                (text + &piece, count)
            } else {
                (text, count + 1)
            }
        },
    );
    if omitted > 0 {
        format!("{listed} (+{omitted} more)")
    } else {
        listed
    }
}


/// One alert, or `None` when the firing is of another tenant or its rule id, `since` or label count is outside its bounds.
pub fn alert_of(scope: &TenantScope, firing: &Firing, now: Timestamp) -> Option<Alert> {
    let tenant = tenant_of(scope).to_owned();
    let rule_id = stored_rule_id(&firing.rule_id);
    let pairs: Vec<(String, String)> = firing.labels.iter().map(|(name, value)| (name.clone(), value.clone())).collect();
    let event_ids = vec![
        format!("rule:{}", firing.rule_id),
        format!("series:{}", fingerprint(&firing.rule_id, &pairs)),
        format!("since:{}", firing.since),
    ];
    let entity = asset_entity(firing);
    let host_cut = matches!(&entity, EntityText::Named(host) if host.contains(ENTITY_CUT_OPEN));
    let host_refused = (entity == EntityText::TooLong).then_some(REFUSED_TOO_LONG);
    let host_name = match entity {
        EntityText::Named(host) => Some(host),
        EntityText::Absent | EntityText::TooLong => None,
    };
    let fields = [
        ("rule", json!(firing.rule_id)),
        ("labels", json!(firing.labels)),
        ("since", json!(firing.since)),
        ("host_cut", json!(host_cut)),
        ("host_refused", json!(host_refused)),
    ];
    let summary: Map<String, Value> = fields
        .into_iter()
        .chain(detail_fields(&firing.detail))
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
    let created_micros = now.saturating_mul(MICROS_PER_SECOND).min(MAX_CREATED_MICROS);
    (tenant_of(&firing.tenant) == tenant_of(scope) && is_valid(firing)).then(|| Alert {
        id: alert_id(&tenant, &rule_id, &event_ids),
        tenant,
        rule_id,
        rule_title: title_of(&firing.rule_id, &firing.labels),
        severity: severity_of(firing.severity),
        event_time: firing.since.saturating_mul(MICROS_PER_SECOND).to_string(),
        created_micros,
        host_name,
        user_name: None,
        event_ids,
        summary: summarise(&Value::Object(summary)),
    })
}


/// One alert per distinct firing of the tenant (sorted by id, duplicates merged); a firing of another tenant or outside the bounds is dropped and counted in a warning.
pub fn firing_alerts(scope: &TenantScope, firings: &[Firing], now: Timestamp) -> Vec<Alert> {
    let own: Vec<&Firing> = firings.iter().filter(|firing| tenant_of(&firing.tenant) == tenant_of(scope)).collect();
    let refused = own.iter().filter(|firing| host_refused(firing)).count();
    let foreign = firings.len().saturating_sub(own.len());
    let mut alerts: Vec<Alert> = own.into_iter().filter_map(|firing| alert_of(scope, firing, now)).collect();
    let rejected = firings.len().saturating_sub(foreign).saturating_sub(alerts.len());
    alerts.sort_by(|left, right| left.id.cmp(&right.id));
    alerts.dedup_by(|right, left| right.id == left.id);
    if refused > 0 {
        tracing::warn!(refused, "asset names over the entity source bound stored without a host");
    }
    if rejected > 0 || foreign > 0 {
        tracing::warn!(rejected, foreign, "firings dropped: bad rule id or time, or another tenant");
    }
    alerts
}


/// Stores the alerts in batches of `MAX_ALERTS_PER_INSERT` under the scope; answers how many were new.
pub async fn store_firing_alerts(exec: Executor<'_, '_>, scope: &TenantScope, alerts: &[Alert]) -> Result<usize, StoreError> {
    let mut inserted = 0;
    for batch in alerts.chunks(MAX_ALERTS_PER_INSERT) {
        inserted += insert_alerts(exec, scope, batch).await?;
    }
    Ok(inserted)
}
