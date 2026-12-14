//! One alert per stored report: fixed words and counts from the record, never message text.

use crate::auth::{CONFLICT, NO_TRUSTED_HEADER, OVERSIZED_HEADER, RESULTS};
use crate::model::Triage;
use crate::policy::is_strict_domain;
use crate::report_error::ReportError;
use crate::store::{insert_report, reporter_key, NewReport, Stored, UNVERIFIED_REPORTER};
use crate::triage::INLINE_FORWARD;
use alerts::entity::{entity_text, EntityText};
use alerts::id::alert_id;
use alerts::model::{Alert, Severity};
use alerts::store::{insert_alerts, summarise};
use alerts::types::Executor;
use core_pg::scope::TenantScope;
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


pub const RULE_VERIFIED: &str = "phishing.reported";


pub const TITLE_VERIFIED: &str = "Phishing report received";


pub const RULE_UNVERIFIED: &str = "phishing.reported_unverified";


pub const TITLE_UNVERIFIED: &str = "Phishing report received (unverified reporter)";


pub const REPORT_REASONS: [&str; 3] = [NO_TRUSTED_HEADER, OVERSIZED_HEADER, INLINE_FORWARD];


pub const OTHER: &str = "other";


pub const UNPARSED: &str = "unparsed";


pub const NANOS_PER_MICRO: i128 = 1_000;


/// `value` when it is one of the allowed words, else `other`: the record came from a child, so every word is checked again.
pub fn closed(value: &str, allowed: &[&'static str]) -> &'static str {
    allowed.iter().copied().find(|candidate| *candidate == value).unwrap_or(OTHER)
}


pub fn auth_word(value: &str) -> &'static str {
    RESULTS
        .iter()
        .copied()
        .chain(std::iter::once(CONFLICT))
        .find(|candidate| *candidate == value)
        .unwrap_or(OTHER)
}


/// The text after the last `@` of the sender, lower case, only when it is a strict ASCII LDH domain.
pub fn sender_domain(triage: &Triage) -> String {
    triage
        .sender
        .as_deref()
        .and_then(|sender| sender.rsplit_once('@'))
        .map(|(_local, domain)| domain.to_ascii_lowercase())
        .filter(|domain| is_strict_domain(domain))
        .unwrap_or_else(|| UNPARSED.to_owned())
}


pub fn named(text: EntityText) -> Option<String> {
    match text {
        EntityText::Named(name) => Some(name),
        EntityText::Absent | EntityText::TooLong => None,
    }
}


/// The verified reporter's address as an entity text; `None` for every other record.
pub fn reporter_entity(key: &str) -> Option<String> {
    (key != UNVERIFIED_REPORTER).then(|| entity_text(key)).and_then(named)
}


/// RFC 3339 UTC through checked conversions; a time outside the supported range is an error, never a panic.
pub fn event_time(micros: i64) -> Result<String, ReportError> {
    let nanos = i128::from(micros) * NANOS_PER_MICRO;
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|moment| moment.format(&Rfc3339).ok())
        .ok_or(ReportError::AlertBuild)
}


pub fn yes_no(flag: bool) -> &'static str {
    if flag {
        "yes"
    } else {
        "no"
    }
}


/// The alert of one record: tenant from the caller, rule by reporter trust, summary of fixed words and counts.
pub fn build_alert(tenant: &str, record_id: &str, triage: &Triage, received_micros: i64) -> Result<Alert, ReportError> {
    let key = reporter_key(triage);
    let verified = key != UNVERIFIED_REPORTER;
    let (rule_id, rule_title) = if verified {
        (RULE_VERIFIED, TITLE_VERIFIED)
    } else {
        (RULE_UNVERIFIED, TITLE_UNVERIFIED)
    };
    let event_ids = vec![record_id.to_owned()];
    let summary = json!({
        "record": record_id,
        "reporter_verified": yes_no(verified),
        "urls": triage.urls.len(),
        "attachments": triage.attachments.len(),
        "levels": triage.levels.len(),
        "original_uncertain": triage.original_uncertain,
        "spf": auth_word(&triage.auth.spf),
        "dkim": auth_word(&triage.auth.dkim),
        "dmarc": auth_word(&triage.auth.dmarc),
        "auth_reason": triage.auth.reason.as_deref().map(|reason| closed(reason, &REPORT_REASONS)),
        "sender_domain": sender_domain(triage),
    });
    Ok(Alert {
        id: alert_id(tenant, rule_id, &event_ids),
        tenant: tenant.to_owned(),
        rule_id: rule_id.to_owned(),
        rule_title: rule_title.to_owned(),
        severity: Severity::Medium,
        event_time: event_time(received_micros)?,
        created_micros: u64::try_from(received_micros).or(Err(ReportError::AlertBuild))?,
        host_name: None,
        user_name: reporter_entity(&key),
        event_ids,
        summary: summarise(&summary),
    })
}


/// The record first, then its alert on the same executor; the alert is inserted again for a record that already existed (idempotent on its id).
pub async fn store_and_raise(
    executor: Executor<'_, '_>,
    scope: &TenantScope,
    report: &NewReport,
    alert: Option<Alert>,
) -> Result<Stored, ReportError> {
    let stored = insert_report(executor, scope, report).await?;
    let raised = alert.ok_or(ReportError::AlertBuild)?;
    insert_alerts(executor, scope, &[raised]).await.map_err(ReportError::Alert)?;
    Ok(stored)
}
