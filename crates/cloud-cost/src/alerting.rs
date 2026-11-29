use crate::model::{AlertKind, CostAlert, MonthKey};
use crate::read::printable;
use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::model::{Alert, Severity};
use alerts::store::{check_alert, insert_alerts, summarise, MAX_ALERTS_PER_INSERT};
use alerts::types::Executor;
use core_pg::scope::{tenant_of, TenantScope};
use serde_json::json;
use sha2::{Digest, Sha256};


pub const RULE_THRESHOLD: &str = "cost.budget_threshold";


pub const RULE_ABNORMAL_DAY: &str = "cost.abnormal_day";


/// Hex characters of the budget name's SHA-256 kept in an event id (128 bits).
pub const NAME_DIGEST_CHARS: usize = 32;


/// Characters of the escaped budget name shown in a title; a longer name ends in `...` and its digest is in the event ids.
pub const TITLE_NAME_CHARS: usize = 64;


pub const CUT_MARK: &str = "...";


/// A threshold at or above this percent is high; the lower ones are medium.
pub const HIGH_FROM_PERCENT: u32 = 100;


/// The alerts of one evaluation that passed the store's checks, and how many were dropped alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetAlerts {
    pub alerts: Vec<Alert>,
    pub refused: usize,
}


/// The first `NAME_DIGEST_CHARS` hex characters of the SHA-256 of the budget name: stable under a change of amount, new under a rename.
pub fn name_digest(name: &str) -> String {
    format!("{:x}", Sha256::digest(name.as_bytes())).chars().take(NAME_DIGEST_CHARS).collect()
}


/// The name escaped like every printed label (control, bidi and non-ASCII as `\u{..}`), cut visibly to `TITLE_NAME_CHARS`.
pub fn title_name(name: &str) -> String {
    let escaped = printable(name);
    if escaped.chars().count() > TITLE_NAME_CHARS {
        let kept: String = escaped.chars().take(TITLE_NAME_CHARS).collect();
        format!("{kept}{CUT_MARK}")
    } else {
        escaped
    }
}


pub fn month_text(month: &MonthKey) -> String {
    format!("{}-{:02}", month.year, u8::from(month.month))
}


pub fn severity_of_percent(percent: u32) -> Severity {
    if percent >= HIGH_FROM_PERCENT {
        Severity::High
    } else {
        Severity::Medium
    }
}


/// The event ids that make the id: `cost.budget_threshold` is budget, month and percent; `cost.abnormal_day` is budget and day. No amount is in an id.
pub fn event_ids_of(alert: &CostAlert, month: &MonthKey) -> Vec<String> {
    let budget = format!("budget:{}", name_digest(&alert.budget));
    match &alert.kind {
        AlertKind::Threshold { percent, .. } => vec![budget, format!("month:{}", month_text(month)), format!("percent:{percent}")],
        AlertKind::AbnormalDay { day, .. } => vec![budget, format!("day:{day}")],
    }
}


/// One alert of the store for one evaluation result; the month is the evaluated one.
pub fn to_alert(alert: &CostAlert, month: &MonthKey, now_micros: u64) -> Alert {
    let tenant = tenant_of(&alert.tenant).to_owned();
    let event_ids = event_ids_of(alert, month);
    let name = title_name(&alert.budget);
    let (rule_id, rule_title, severity, summary) = match &alert.kind {
        AlertKind::Threshold { percent, spent, limit } => (
            RULE_THRESHOLD,
            format!("Budget {name} reached {percent}% of its monthly amount in {}", month_text(month)),
            severity_of_percent(*percent),
            json!({"budget": name, "month": month_text(month), "percent": percent, "spent": spent.to_string(), "limit": limit.to_string()}),
        ),
        AlertKind::AbnormalDay { day, cost, median } => (
            RULE_ABNORMAL_DAY,
            format!("Abnormal daily cost for budget {name} on {day}"),
            Severity::Medium,
            json!({"budget": name, "day": day.to_string(), "cost": cost.to_string(), "median": median.to_string()}),
        ),
    };
    Alert {
        id: alert_id(&tenant, rule_id, &event_ids),
        tenant,
        rule_id: rule_id.to_owned(),
        rule_title,
        severity,
        event_time: now_micros.to_string(),
        created_micros: now_micros,
        host_name: None,
        user_name: None,
        event_ids,
        summary: summarise(&summary),
    }
}


/// Every alert checked with the store's own `check_alert` before batching: a refused one is dropped alone and counted, the rest go on. Sorted by id, duplicates merged.
pub fn budget_alerts(scope: &TenantScope, found: &[CostAlert], month: &MonthKey, now_micros: u64) -> BudgetAlerts {
    let built: Vec<Alert> = found.iter().map(|alert| to_alert(alert, month, now_micros)).collect();
    let mut alerts: Vec<Alert> = built.iter().filter(|alert| check_alert(scope, alert).is_ok()).cloned().collect();
    let refused = built.len() - alerts.len();
    alerts.sort_by(|left, right| left.id.cmp(&right.id));
    alerts.dedup_by(|right, left| right.id == left.id);
    BudgetAlerts { alerts, refused }
}


/// Batches of at most `MAX_ALERTS_PER_INSERT`.
pub fn alert_batches(alerts: &[Alert]) -> Vec<&[Alert]> {
    alerts.chunks(MAX_ALERTS_PER_INSERT).collect()
}


/// How far the batches got: the alerts newly stored before the first failure, and that failure.
#[derive(Debug)]
pub struct StoredAlerts {
    pub inserted: usize,
    pub batches: usize,
    pub failure: Option<StoreError>,
}


/// Inserts the batches in order (`ON CONFLICT DO NOTHING` in the store, so a replay adds nothing); stops at the first failure and keeps what the finished batches stored.
pub async fn store_budget_alerts(exec: Executor<'_, '_>, scope: &TenantScope, alerts: &[Alert]) -> StoredAlerts {
    let mut stored = StoredAlerts {
        inserted: 0,
        batches: 0,
        failure: None,
    };
    for batch in alert_batches(alerts) {
        if stored.failure.is_none() {
            match insert_alerts(exec, scope, batch).await {
                Ok(count) => {
                    stored.inserted += count;
                    stored.batches += 1;
                }
                Err(error) => stored.failure = Some(error),
            }
        }
    }
    stored
}


/// Statements the evaluation sends: one insert per batch.
pub fn insert_count(alerts: usize) -> usize {
    alerts.div_ceil(MAX_ALERTS_PER_INSERT)
}
