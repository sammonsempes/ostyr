//! KEV findings and systems near their end of life as alerts of the alert store.

use crate::eol::{day_of, entries_of, stage_of};
use crate::model::{AssetFinding, EolEntry, EolStage};
use crate::priority::priority_of;
use crate::source::DeviceScan;
pub use crate::text::is_cve_id;
use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::model::{Alert, Severity};
use alerts::store::{insert_alerts, summarise, MAX_ALERTS_PER_INSERT};
use alerts::types::Executor;
use core_pg::scope::{tenant_of, TenantScope};
use serde_json::json;
use std::collections::BTreeSet;


pub const KEV_RULE_ID: &str = "vuln.kev";


pub const SYSTEM_EOL_RULE_ID: &str = "vuln.system_eol";


pub const SYSTEM_EOL_TITLE: &str = "The system of this machine reaches the end of its updates";


pub const MAX_TOKEN_CHARS: usize = 100;


pub const CRITICAL_FROM_PRIORITY: u32 = 15_000;


pub const HIGH_FROM_PRIORITY: u32 = 12_000;


pub const TOKEN_PUNCTUATION: &str = "._+-:@/~^";


/// Alphanumeric or `@` first (so never a leading `-`), then alphanumerics and `TOKEN_PUNCTUATION`, at most `MAX_TOKEN_CHARS` characters.
pub fn is_token(text: &str) -> bool {
    let mut characters = text.chars();
    text.chars().take(MAX_TOKEN_CHARS + 1).count() <= MAX_TOKEN_CHARS
        && characters.next().is_some_and(|first| first.is_ascii_alphanumeric() || first == '@')
        && characters.all(|next| next.is_ascii_alphanumeric() || TOKEN_PUNCTUATION.contains(next))
}


/// The valid CVE ids of the record id and aliases that are in `kev_ids`, sorted and distinct, so the result does not depend on alias order.
pub fn kev_cves_of<'a>(item: &'a AssetFinding, kev_ids: &BTreeSet<String>) -> Vec<&'a String> {
    let finding = &item.scored.finding;
    finding
        .cve_aliases
        .iter()
        .chain(std::iter::once(&finding.record_id))
        .filter(|id| is_cve_id(id) && kev_ids.contains(*id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}


/// KEV findings rank from 10 000: at least 15 000 is critical, at least 12 000 high, the rest medium; a KEV alert is never below medium.
pub fn severity_of(priority: u32) -> Severity {
    if priority >= CRITICAL_FROM_PRIORITY {
        Severity::Critical
    } else if priority >= HIGH_FROM_PRIORITY {
        Severity::High
    } else {
        Severity::Medium
    }
}


/// One alert for a KEV CVE of the finding, or `None` when the finding is not KEV or a field that reaches the alert is outside its grammar.
pub fn alert_of(scope: &TenantScope, item: &AssetFinding, cve: &str, now_micros: u64) -> Option<Alert> {
    let finding = &item.scored.finding;
    let fixed = finding.fixed_version.as_deref().filter(|version| is_token(version));
    let valid = item.scored.kev && is_token(&item.asset) && is_token(&finding.package) && is_token(&finding.installed_version);
    let tenant = tenant_of(scope).to_owned();
    let event_ids = vec![
        format!("asset:{}", item.asset),
        format!("package:{}", finding.package),
        format!("version:{}", finding.installed_version),
        format!("cve:{cve}"),
    ];
    valid.then(|| Alert {
        id: alert_id(&tenant, KEV_RULE_ID, &event_ids),
        tenant,
        rule_id: KEV_RULE_ID.to_owned(),
        rule_title: format!("Known exploited vulnerability {cve} in {}", finding.package),
        severity: severity_of(priority_of(&item.scored)),
        event_time: now_micros.to_string(),
        created_micros: now_micros,
        host_name: Some(item.asset.clone()),
        user_name: None,
        event_ids,
        summary: summarise(&json!({
            "cve": cve,
            "package": finding.package,
            "installed_version": finding.installed_version,
            "fixed_version": fixed,
        })),
    })
}


/// One alert per KEV CVE of each KEV finding of the tenant (sorted by id, duplicates merged); KEV findings without an alert are counted in a warning.
pub fn kev_alerts(scope: &TenantScope, findings: &[AssetFinding], kev_ids: &BTreeSet<String>, now_micros: u64) -> Vec<Alert> {
    let per_finding: Vec<Vec<Alert>> = findings
        .iter()
        .map(|item| {
            kev_cves_of(item, kev_ids)
                .into_iter()
                .filter_map(|cve| alert_of(scope, item, cve, now_micros))
                .collect()
        })
        .collect();
    let rejected = findings
        .iter()
        .zip(&per_finding)
        .filter(|(item, built)| item.scored.kev && built.is_empty())
        .count();
    let mut alerts: Vec<Alert> = per_finding.into_iter().flatten().collect();
    alerts.sort_by(|left, right| left.id.cmp(&right.id));
    alerts.dedup_by(|right, left| right.id == left.id);
    if rejected > 0 {
        tracing::warn!(rejected, "KEV findings outside the alert grammar were not turned into alerts");
    }
    alerts
}


/// Stores the alerts in batches of `MAX_ALERTS_PER_INSERT` under the scope; answers how many were new.
pub async fn store_kev_alerts(exec: Executor<'_, '_>, scope: &TenantScope, alerts: &[Alert]) -> Result<usize, StoreError> {
    let mut inserted = 0;
    for batch in alerts.chunks(MAX_ALERTS_PER_INSERT) {
        inserted += insert_alerts(exec, scope, batch).await?;
    }
    Ok(inserted)
}


/// What the table of end dates says of a round's machines: the alerts due, how many machines run a system it does not know and the first of them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SystemsJudged {
    pub alerts: Vec<Alert>,
    pub unknown: usize,
    pub first_unknown: Option<String>,
}


/// The alert of one machine, entry and stage; its id holds no date, so each stage is stored once for ever.
pub fn system_alert(scope: &TenantScope, asset: &str, entry: &EolEntry, stage: EolStage, now_micros: u64) -> Alert {
    let (stage_name, severity) = match stage {
        EolStage::Notice => ("notice", Severity::Medium),
        EolStage::Urgent => ("urgent", Severity::High),
    };
    let tenant = tenant_of(scope).to_owned();
    let event_ids = vec![
        format!("asset:{asset}"),
        format!("product:{}", entry.product),
        format!("cycle:{}", entry.cycle),
        format!("stage:{stage_name}"),
    ];
    Alert {
        id: alert_id(&tenant, SYSTEM_EOL_RULE_ID, &event_ids),
        tenant,
        rule_id: SYSTEM_EOL_RULE_ID.to_owned(),
        rule_title: SYSTEM_EOL_TITLE.to_owned(),
        severity,
        event_time: now_micros.to_string(),
        created_micros: now_micros,
        host_name: Some(asset.to_owned()),
        user_name: None,
        event_ids,
        summary: summarise(&json!({
            "product": entry.product,
            "cycle": entry.cycle,
            "end_date": entry.end_date.to_string(),
        })),
    }
}


/// Judges every machine that has a complete run; one with no entry, or whose name an alert cannot carry, is counted as unknown, never as supported.
pub fn judge_systems(scope: &TenantScope, devices: &[DeviceScan], entries: &[EolEntry], now_micros: u64) -> SystemsJudged {
    let today = day_of(now_micros);
    devices
        .iter()
        .filter_map(|device| device.system.as_ref().map(|system| (device, system)))
        .fold(SystemsJudged::default(), |mut judged, (device, system)| {
            let found = if is_token(&device.agent) {
                entries_of(system, entries)
            } else {
                Vec::new()
            };
            if found.is_empty() {
                judged.unknown += 1;
                judged.first_unknown.get_or_insert_with(|| device.agent.clone());
            }
            judged.alerts.extend(
                found
                    .into_iter()
                    .filter_map(|entry| stage_of(entry.end_date, today).map(|stage| system_alert(scope, &device.agent, entry, stage, now_micros))),
            );
            judged
        })
}
