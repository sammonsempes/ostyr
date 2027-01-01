//! IP, MAC and hostname lease history in PostgreSQL (spec section 14, DHCP module): one row per stay of a holder, caps enforced by the store.

use crate::alerting::{day_of, mac_of, micros_of, MAX_DAY_SECONDS};
use crate::error::{history_outcome, store_outcome, HistoryError};
use crate::row::{normalise_mac, valid_hostname, Converted, HOSTNAME_RAW_LABEL};
use alerts::id::alert_id;
use alerts::model::{Alert, Severity};
use alerts::store::{insert_alerts, summarise};
use alerts::types::Executor;
use core_pg::scope::{tenant_of, TenantScope};
use serde_json::json;
use std::net::IpAddr;
use std::str::FromStr;


pub const MAX_HISTORY_ROWS_PER_TENANT: u64 = 5_000_000;


pub const MAX_SOURCES_PER_TENANT: u64 = 20;


/// The agents an allowlist may name: every source of a tenant but `.local`.
pub const MAX_KEA_SOURCES: u64 = MAX_SOURCES_PER_TENANT - 1;


pub const MAX_ROWS_PER_SOURCE: u64 = 250_000;


pub const MAX_LEASE_SECONDS: i64 = 315_360_000;


/// The longest lease that may extend a row or be extended (the literal of migration 009, test-pinned): a forged long lease never swallows the later ones.
pub const MAX_MERGED_LEASE_SECONDS: i64 = 604_800;


pub const LOCAL_SOURCE: &str = ".local";


pub const MAX_SOURCE_CHARS: usize = 64;


pub const DEFAULT_RETENTION_DAYS: u32 = 400;


pub const MAX_RETENTION_DAYS: u32 = 3_650;


pub const MAX_HISTORY_BATCH: usize = 1_000;


/// The rows one call expires per source (the literal `max_expire` of migration 008, test-pinned); above `MAX_HISTORY_BATCH` so expiry outpaces inserts.
pub const MAX_EXPIRE_PER_SOURCE: u64 = 10_000;


pub const MAX_LOOKUP_ROWS: usize = 100;


pub const COUNT_COLUMNS: usize = 12;


pub const LOOKUP_COLUMNS: usize = 9;


pub const MAX_ACTION_CHARS: usize = 40;


pub const PRESSURE_RULE_ID: &str = "dhcp.history_pressure";


pub const STORE_SQL: &str = "SELECT n_expired::text, n_inserted::text, n_duplicate::text, n_refused_full::text, n_stale::text, n_evicted::text, \
                             n_pressure::text, n_clamped_end::text, n_refused_source::text, n_refused_late::text, n_expire_capped::text, \
                             n_extended::text \
                             FROM dhcp_history_store($1, $2, $3::text::jsonb, $4::text::bigint, $5::text::bigint, $6::text::bigint, \
                             $7::text::bigint, $8::text::bigint, $9::text::bigint)";


pub const AT_SQL: &str = "SELECT host(address), coalesce(mac, ''), coalesce(hostname, ''), hostname_refused::text, \
                          CASE WHEN isfinite(starts) THEN extract(epoch FROM starts)::bigint::text ELSE '' END, \
                          CASE WHEN isfinite(ends) THEN extract(epoch FROM ends)::bigint::text ELSE '' END, \
                          action, subnet_id::text, source FROM dhcp_lease_history \
                          WHERE tenant = $1 AND address = $2::text::inet AND starts <= to_timestamp($3::text::bigint) \
                          ORDER BY starts DESC LIMIT $4::text::bigint";


pub const MAC_SQL: &str = "SELECT host(address), coalesce(mac, ''), coalesce(hostname, ''), hostname_refused::text, \
                           CASE WHEN isfinite(starts) THEN extract(epoch FROM starts)::bigint::text ELSE '' END, \
                           CASE WHEN isfinite(ends) THEN extract(epoch FROM ends)::bigint::text ELSE '' END, \
                           action, subnet_id::text, source FROM dhcp_lease_history \
                           WHERE tenant = $1 AND mac = $2 AND starts < to_timestamp($3::text::bigint) \
                           ORDER BY starts DESC LIMIT $4::text::bigint";


/// The retention in days (a setting of the service) and the three row and source caps (consts, parameters so that tests inject small ones).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistorySettings {
    pub retention_days: u32,
    pub max_rows: u64,
    pub max_tenant_rows: u64,
    pub max_sources: u64,
}


impl Default for HistorySettings {
    fn default() -> Self {
        Self {
            retention_days: DEFAULT_RETENTION_DAYS,
            max_rows: MAX_ROWS_PER_SOURCE,
            max_tenant_rows: MAX_HISTORY_ROWS_PER_TENANT,
            max_sources: MAX_SOURCES_PER_TENANT,
        }
    }
}


/// The production caps with the operator's retention.
pub fn retained(retention_days: u32) -> HistorySettings {
    HistorySettings {
        retention_days,
        ..HistorySettings::default()
    }
}


/// What one call did with its batch; every lease is in exactly one of `inserted`, `extended`, `duplicate`, `stale`, `refused_full`, `refused`; `evicted` is the oldest rows dropped, `pressure` the evicted ones under half the retention.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HistoryCounts {
    pub inserted: u64,
    pub duplicate: u64,
    pub expired: u64,
    pub refused_full: u64,
    pub stale: u64,
    pub refused: u64,
    pub hostname_refused: u64,
    pub evicted: u64,
    pub pressure: u64,
    pub clamped_end: u64,
    pub refused_source: u64,
    pub expire_capped: u64,
    pub extended: u64,
}


/// One stored stay, times in Unix seconds: `starts` is the start of its first lease, `ends` the end of the last one that continued it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseInterval {
    pub address: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub hostname_refused: bool,
    pub starts: i64,
    pub ends: i64,
    pub action: String,
    pub subnet_id: i64,
    pub source: String,
}


/// A lookup answer: at most `MAX_LOOKUP_ROWS` intervals, newest first, the stored rows that could not be read, and whether more matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupResult {
    pub intervals: Vec<LeaseInterval>,
    pub skipped: usize,
    pub truncated: bool,
}


pub fn check_settings(settings: &HistorySettings) -> Result<(), HistoryError> {
    let valid = (1..=MAX_RETENTION_DAYS).contains(&settings.retention_days)
        && (1..=MAX_ROWS_PER_SOURCE).contains(&settings.max_rows)
        && (1..=MAX_HISTORY_ROWS_PER_TENANT).contains(&settings.max_tenant_rows)
        && (1..=MAX_SOURCES_PER_TENANT).contains(&settings.max_sources);
    let fits = settings
        .max_rows
        .checked_mul(settings.max_sources)
        .is_some_and(|product| product <= settings.max_tenant_rows);
    (valid && fits).then_some(()).ok_or(HistoryError::Settings)
}


/// `.local` or an agent id as the event gateway's NATS subject token allows: ASCII letters, digits, `_` and `-`, no leading `-`, at most 64.
pub fn valid_source(source: &str) -> bool {
    let token = !source.is_empty()
        && source.len() <= MAX_SOURCE_CHARS
        && !source.starts_with('-')
        && source.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    source == LOCAL_SOURCE || token
}


pub fn in_range(seconds: i64) -> bool {
    u64::try_from(seconds).is_ok_and(|found| found <= MAX_DAY_SECONDS)
}


fn valid_action(action: &str) -> bool {
    action.len() <= MAX_ACTION_CHARS && action.chars().all(|found| found.is_ascii_alphanumeric() || found == '-')
}


/// The JSON document of one lease, `None` when its address, times or action cannot be stored. Every value ends up a bound parameter.
pub fn lease_doc(lease: &Converted) -> Option<serde_json::Value> {
    let (starts, ends, key_address, key_mac, key_state) = &lease.key;
    let address = lease
        .event
        .source
        .as_ref()
        .and_then(|source| source.ip.as_deref())
        .and_then(|text| IpAddr::from_str(text).ok())?;
    let action = lease.event.event.action.as_deref().filter(|text| valid_action(text))?;
    let hostname = lease
        .event
        .host
        .as_ref()
        .and_then(|host| host.hostname.as_deref())
        .and_then(valid_hostname);
    let hostname_refused = lease.event.labels.iter().any(|(name, _value)| name.as_str() == HOSTNAME_RAW_LABEL);
    let times_fit = in_range(*starts) && in_range(*ends) && starts <= ends;
    let subnet_id = lease
        .event
        .labels
        .iter()
        .find(|(name, _value)| name.as_str() == "subnet_id")
        .and_then(|(_name, value)| value.parse::<i64>().ok())?;
    times_fit.then(|| {
        json!({
            "identity": format!("{starts}|{ends}|{key_address}|{key_mac}|{key_state}"),
            "address": address.to_string(),
            "mac": mac_of(lease),
            "hostname": hostname,
            "hostname_refused": hostname_refused,
            "starts": starts,
            "ends": ends,
            "action": action,
            "subnet_id": subnet_id,
        })
    })
}


fn parse_counts(rows: &[Vec<String>]) -> Result<[u64; COUNT_COLUMNS], HistoryError> {
    let row = rows.first().ok_or(HistoryError::Answer)?;
    let parsed: Vec<u64> = row.iter().filter_map(|text| text.parse::<u64>().ok()).collect();
    <[u64; COUNT_COLUMNS]>::try_from(parsed).map_err(|_bad| HistoryError::Answer)
}


fn add_counts(
    total: HistoryCounts,
    [expired, inserted, duplicate, refused_full, stale, evicted, pressure, clamped_end, refused_source, refused_late, expire_capped, extended]: [u64; COUNT_COLUMNS],
) -> HistoryCounts {
    HistoryCounts {
        inserted: total.inserted + inserted,
        duplicate: total.duplicate + duplicate,
        expired: total.expired + expired,
        refused_full: total.refused_full + refused_full,
        stale: total.stale + stale,
        refused: total.refused + refused_late,
        hostname_refused: total.hostname_refused,
        evicted: total.evicted + evicted,
        pressure: total.pressure + pressure,
        clamped_end: total.clamped_end + clamped_end,
        refused_source: total.refused_source + refused_source,
        expire_capped: total.expire_capped + expire_capped,
        extended: total.extended + extended,
    }
}


/// The leases the history took: a new row, or a later end of the row they continue.
pub fn stored_leases(counts: &HistoryCounts) -> u64 {
    counts.inserted + counts.extended
}


/// The pressure alert: one per tenant and UTC day, with the number of recent rows evicted by the run that first raised it.
pub fn pressure_alert(scope: &TenantScope, source: &str, pressure: u64, created_micros: u64) -> Alert {
    let tenant = tenant_of(scope).to_owned();
    let event_ids = vec![
        "history-pressure".to_owned(),
        format!("source:{source}"),
        format!("day:{}", day_of(created_micros)),
    ];
    Alert {
        id: alert_id(&tenant, PRESSURE_RULE_ID, &event_ids),
        tenant,
        rule_id: PRESSURE_RULE_ID.to_owned(),
        rule_title: format!("DHCP history full, {pressure} recent rows evicted"),
        severity: Severity::Medium,
        event_time: created_micros.to_string(),
        created_micros,
        host_name: None,
        user_name: None,
        event_ids,
        summary: summarise(&json!({ "evicted_recent": pressure, "source": source })),
    }
}


/// Stores a batch for the scope's tenant in groups of `MAX_HISTORY_BATCH`; `now` is Unix seconds. The store enforces the row cap (evicting the oldest rows) and the retention under a per-tenant lock.
pub async fn store_history(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    source: &str,
    settings: &HistorySettings,
    now: i64,
    batch: &[Converted],
) -> Result<HistoryCounts, HistoryError> {
    check_settings(settings)?;
    valid_source(source).then_some(()).ok_or(HistoryError::Source)?;
    let docs: Vec<serde_json::Value> = batch.iter().filter_map(lease_doc).collect();
    let refused = u64::try_from(batch.len() - docs.len()).map_err(|_bad| HistoryError::Answer)?;
    let marked_docs = docs
        .iter()
        .filter(|doc| doc.get("hostname_refused") == Some(&serde_json::Value::Bool(true)))
        .count();
    let marked_hostnames = u64::try_from(marked_docs).map_err(|_bad| HistoryError::Answer)?;
    let mut total = HistoryCounts {
        refused,
        hostname_refused: marked_hostnames,
        ..HistoryCounts::default()
    };
    let empty: [serde_json::Value; 0] = [];
    let groups: Vec<&[serde_json::Value]> = if docs.is_empty() {
        vec![&empty]
    } else {
        docs.chunks(MAX_HISTORY_BATCH).collect()
    };
    let mut failure: Option<HistoryError> = None;
    let mut committed = 0;
    for group in groups {
        if failure.is_none() {
            match store_group(exec, scope, source, (settings, now), group).await {
                Ok(counts) => {
                    total = add_counts(total, counts);
                    committed += group.len();
                }
                Err(error) => failure = Some(error),
            }
        }
    }
    match failure {
        Some(error) => {
            log_partial(&total, docs.len() - committed, history_outcome(&error));
            Err(error)
        }
        None => {
            warn_totals(&total, source);
            raise_pressure(exec, scope, source, &total, now).await;
            Ok(total)
        }
    }
}


/// A failed statement after earlier groups committed: their counts, and how many leases are in the failed and the unsent groups (their outcome is `outcome`).
pub fn log_partial(committed: &HistoryCounts, unknown: usize, outcome: &str) {
    let (inserted, duplicate, stale, refused) = (committed.inserted, committed.duplicate, committed.stale, committed.refused);
    let extended = committed.extended;
    let summary = format!("inserted={inserted} extended={extended} duplicate={duplicate} stale={stale} refused={refused} unknown={unknown}");
    tracing::warn!(summary, "dhcp history partly stored, the rest of the batch: {outcome}");
}


async fn store_group(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    source: &str,
    (settings, now): (&HistorySettings, i64),
    group: &[serde_json::Value],
) -> Result<[u64; COUNT_COLUMNS], HistoryError> {
    let params = vec![
        source.to_owned(),
        serde_json::Value::Array(group.to_vec()).to_string(),
        settings.max_rows.to_string(),
        settings.max_tenant_rows.to_string(),
        settings.max_sources.to_string(),
        MAX_LEASE_SECONDS.to_string(),
        settings.retention_days.to_string(),
        now.to_string(),
    ];
    let rows = exec(scope.clone(), STORE_SQL, params).await?;
    parse_counts(&rows)
}


/// One warning per cap or refusal the whole batch hit.
pub fn warn_totals(total: &HistoryCounts, source: &str) {
    let refused_full = total.refused_full;
    if refused_full > 0 {
        tracing::warn!(refused_full, "dhcp history cap reached, rows refused");
    }
    let hostname_refused = total.hostname_refused;
    if hostname_refused > 0 {
        tracing::warn!(hostname_refused, "dhcp client hostnames refused, marked");
    }
    let refused_source = total.refused_source;
    if refused_source > 0 {
        tracing::warn!(refused_source, source, "dhcp history source refused, too many sources");
    }
    let clamped_end = total.clamped_end;
    if clamped_end > 0 {
        tracing::warn!(clamped_end, source, "dhcp lease ends clamped");
    }
    let evicted = total.evicted;
    if evicted > 0 {
        tracing::warn!(evicted, source, "dhcp history full, oldest rows evicted");
    }
    let expire_capped = total.expire_capped;
    if expire_capped > 0 {
        tracing::warn!(expire_capped, "dhcp history expiry cap reached, the rest next call");
    }
}


async fn raise_pressure(exec: Executor<'_, '_>, scope: &TenantScope, source: &str, total: &HistoryCounts, now: i64) {
    if total.pressure > 0 {
        let alert = pressure_alert(scope, source, total.pressure, micros_of(now));
        if let Err(error) = insert_alerts(exec, scope, &[alert]).await {
            let outcome = store_outcome(&error);
            tracing::warn!(%error, "dhcp history pressure alert {outcome}");
        }
    }
}


fn interval_of(row: &[String]) -> Option<LeaseInterval> {
    let [address, mac, hostname, refused, starts, ends, action, subnet_id, source] = <&[String; LOOKUP_COLUMNS]>::try_from(row).ok()?;
    let optional = |text: &String| (!text.is_empty()).then(|| text.clone());
    Some(LeaseInterval {
        address: address.clone(),
        mac: optional(mac),
        hostname: optional(hostname),
        hostname_refused: refused == "true",
        starts: starts.parse().ok().filter(|found| in_range(*found))?,
        ends: ends.parse().ok().filter(|found| in_range(*found))?,
        action: action.clone(),
        subnet_id: subnet_id.parse().ok()?,
        source: source.clone(),
    })
}


/// The first `MAX_LOOKUP_ROWS` candidates (newest first, bounded by `starts` in SQL) that end after `after`; a row `interval_of` refuses is skipped and counted. With more candidates than the cap the answer is always `truncated`.
fn bounded(rows: &[Vec<String>], after: i64) -> LookupResult {
    let read: Vec<Option<LeaseInterval>> = rows.iter().take(MAX_LOOKUP_ROWS).map(|row| interval_of(row)).collect();
    let parsed: Vec<LeaseInterval> = read.iter().flatten().cloned().collect();
    let intervals: Vec<LeaseInterval> = parsed.iter().filter(|interval| interval.ends > after).cloned().collect();
    LookupResult {
        skipped: read.len() - parsed.len(),
        intervals,
        truncated: rows.len() > MAX_LOOKUP_ROWS,
    }
}


/// The intervals of the tenant's address with `starts <= at < ends` among the newest `MAX_LOOKUP_ROWS` candidates with `starts <= at`, newest first.
pub async fn lease_at(exec: Executor<'_, '_>, scope: &TenantScope, address: &str, at: i64) -> Result<LookupResult, HistoryError> {
    let parsed = IpAddr::from_str(address).map_err(|_bad| HistoryError::Address)?;
    in_range(at).then_some(()).ok_or(HistoryError::TimeRange)?;
    let limit = MAX_LOOKUP_ROWS + 1;
    let rows = exec(scope.clone(), AT_SQL, vec![parsed.to_string(), at.to_string(), limit.to_string()]).await?;
    Ok(bounded(&rows, at))
}


/// The intervals of the tenant's MAC overlapping `from..to` among the newest `MAX_LOOKUP_ROWS` candidates with `starts < to`, newest first.
pub async fn leases_of_mac(exec: Executor<'_, '_>, scope: &TenantScope, mac: &str, from: i64, to: i64) -> Result<LookupResult, HistoryError> {
    let normal = normalise_mac(mac).ok_or(HistoryError::Mac)?;
    (in_range(from) && in_range(to)).then_some(()).ok_or(HistoryError::TimeRange)?;
    let limit = MAX_LOOKUP_ROWS + 1;
    let rows = exec(scope.clone(), MAC_SQL, vec![normal, to.to_string(), limit.to_string()]).await?;
    Ok(bounded(&rows, from))
}
