use crate::capture::{Capture, ANCHOR};
use crate::types::TestResult;
use alert_meanings::model::{EventTime, Language, Meanings};
use alerts::id::alert_id;
use alerts::model::{Alert as SourceAlert, Severity, Summary};
use alerts::store::GET_SQL;
use alerts::types::RowFuture;
use chrono::{DateTime, Utc};
use core_config::heartbeat::{record_result, round_start, unreached_only, StoreName, Verdict, VerdictState, UNREACHED_RETRY_SECONDS};
use core_pg::error::PgError;
use core_pg::migrate::check_embedded;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use oncall::alert::{Cell, Param, Statement};
use oncall::alert_source::{
    add_counts, clean_text, count_answer, map_severity, named_id, parse_source_settings, poll_all, poll_tenant, purge_statements, purge_unpolled,
    purged_counts, record_alert, row_level, run_rounds, skip_backlog, source_details, take_lease, validate_source_settings, Round, RoundHooks,
    SourceSettings, TenantCounts, CONSUME_SQL, DETAILS_SQL, FINGERPRINT_PREFIX, INVALID_ID_TEXT, LEASE_SQL, PURGE_SQL, RECORD_SQL, SKIP_SQL,
    UNRECORDED_SQL,
};
use oncall::error::{OncallError, SourceError, StoreError};
use oncall::limits::{
    LEASE_FACTOR, MAX_PURGE_PER_ROUND, MAX_SKIP_PER_POLL, MAX_SOURCE_TEXT_CHARS, PURGE_CLIENT_DEADLINE_MILLIS, PURGE_IDLE_TIMEOUT_MILLIS,
    PURGE_SERVER_TIMEOUT_MILLIS,
};
use oncall::message::alert_notice;
use oncall::model::{Channel, ChannelKind, NoticeTime, Wording};
use oncall::render::render;
use oncall::store::MIGRATIONS;
use oncall::types::Row;
use std::cell::Cell as StdCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::{ready, Ready};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;


const P_SOURCE_ID: usize = 6;


const P_PURGE_LIMIT: usize = 1;


const P_PURGE_HOLDER: usize = 2;


const LIVE_CALLS_BEFORE_RELOAD: usize = 2;


const THREE_ROUNDS: usize = 3;


const P_PURGE_MARGIN: usize = 3;


const P_SEVERITY: usize = 2;


const P_TITLE: usize = 3;


const P_HOST: usize = 4;


const P_USER: usize = 5;


const BASE_CREATED: u64 = 1_000;


const FLOOD: u64 = 10;


const SUMMARY_BYTES: u64 = 2;


const TWICE: usize = 2;


const CAP: usize = 2;


const MILLIS_PER_SECOND: u64 = 1_000;


const THREE: usize = 3;


const ROUNDS: usize = 3;


const FAIL_ON_SECOND_RECORD: usize = 2;


const VALID_SETTINGS: &str = "tenants: [acme, other]\nmax_per_poll: 2\ninterval_seconds: 30\nseverity_map:\n  informational: info\n  low: info\n  medium: ticket\n  high: page\n  critical: page-now\n";


#[derive(Default)]
struct SourceDb {
    alerts: Mutex<Vec<(String, SourceAlert)>>,
    fail: Mutex<bool>,
    reads: Mutex<Vec<String>>,
    gone: Mutex<Vec<(String, String)>>,
    bad_count: Mutex<Option<Vec<Vec<String>>>>,
    purge_scopes: Mutex<Vec<String>>,
    purge_holders: Mutex<Vec<String>>,
    purge_margins: Mutex<Vec<String>>,
    purge_error: Mutex<Option<PgError>>,
    lease_lost_at_purge: Mutex<bool>,
    queued: Mutex<BTreeMap<String, i64>>,
    tamper: Mutex<BTreeMap<String, (usize, String)>>,
    consumed: Mutex<Vec<(String, String)>>,
    consume_fail: Mutex<bool>,
}


#[derive(Default)]
struct Db {
    alerts: Vec<(String, i64, String)>,
    details: Vec<(String, i64, Vec<Param>)>,
    calls: Vec<&'static str>,
    consumed: Vec<(String, String)>,
    fail_on_call: Option<usize>,
    lease: Option<String>,
    lease_expired: bool,
    lease_calls: usize,
    steal_on_lease: Option<usize>,
    record_rows: Option<Vec<Row>>,
    details_rows: Option<Vec<Row>>,
}


const UNKNOWN_TIME: NoticeTime = NoticeTime {
    event: EventTime::Unknown,
    seen: None,
    back: None,
};


fn lock<Guarded>(mutex: &Mutex<Guarded>) -> MutexGuard<'_, Guarded> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


const THIRD_MIGRATION: usize = 2;


const FOURTH_MIGRATION: usize = 3;


const LOAD_DAYS: i64 = 30_000;


fn load_time() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH + chrono::Duration::days(LOAD_DAYS)
}


fn queued_micros(db: &SourceDb, alert: &SourceAlert) -> i64 {
    lock(&db.queued)
        .get(&alert.id)
        .copied()
        .unwrap_or_else(|| i64::try_from(alert.created_micros).unwrap_or(i64::MAX))
}


fn requeue(db: &SourceDb, tenant: &str, name: &str, micros: i64) {
    lock(&db.queued).insert(alert_id(tenant, "rule", &[name.to_owned()]), micros);
}


fn poll_time() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH
}


fn quiet(_round: &Round) {}


fn instant(_interval: Duration) -> Pin<Box<dyn std::future::Future<Output = ()>>> {
    Box::pin(ready(()))
}


fn settings() -> Result<SourceSettings, OncallError> {
    parse_source_settings(VALID_SETTINGS, "source.yaml", load_time())
}


fn source_alert(tenant: &str, name: &str, created: u64, title: &str) -> SourceAlert {
    let event_ids = vec![name.to_owned()];
    SourceAlert {
        id: alert_id(tenant, "rule", &event_ids),
        tenant: tenant.to_owned(),
        rule_id: "rule".to_owned(),
        rule_title: title.to_owned(),
        severity: Severity::High,
        event_time: "2026-11-10T00:00:00Z".to_owned(),
        created_micros: created,
        host_name: Some("web-1".to_owned()),
        user_name: None,
        event_ids,
        summary: Summary {
            text: "{}".to_owned(),
            truncated: false,
            original_bytes: SUMMARY_BYTES,
        },
    }
}


fn source_row(alert: &SourceAlert) -> Vec<String> {
    vec![
        alert.id.clone(),
        alert.rule_id.clone(),
        alert.rule_title.clone(),
        alert.severity.to_string(),
        alert.event_time.clone(),
        alert.created_micros.to_string(),
        alert.host_name.as_deref().unwrap_or("").to_owned(),
        alert.user_name.as_deref().unwrap_or("").to_owned(),
        "[\"e\"]".to_owned(),
        alert.summary.text.clone(),
        "false".to_owned(),
        "2".to_owned(),
    ]
}


fn malformed() -> PgError {
    PgError::Server {
        code: "22P02".to_owned(),
        class: "data",
    }
}


fn visible(db: &SourceDb, recorded: &Arc<Mutex<Db>>, tenant: &str) -> Vec<SourceAlert> {
    let consumed: Vec<String> = lock(recorded)
        .consumed
        .iter()
        .filter(|(owner, _id)| owner == tenant)
        .map(|(_owner, id)| id.clone())
        .collect();
    let gone = lock(&db.gone).clone();
    lock(&db.alerts)
        .iter()
        .filter(|(owner, _alert)| owner == tenant)
        .map(|(_owner, alert)| alert.clone())
        .filter(|alert| !consumed.contains(&alert.id) && !gone.contains(&(tenant.to_owned(), alert.id.clone())))
        .collect()
}


fn limit_of(params: &[String]) -> Result<usize, PgError> {
    params.last().ok_or_else(malformed)?.parse::<usize>().map_err(|_bad| malformed())
}


fn purge_handle(db: &SourceDb, recorded: &Arc<Mutex<Db>>, scope: &TenantScope, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    lock(&db.purge_scopes).push(tenant_of(scope).to_owned());
    lock(&db.purge_holders).push(params.get(P_PURGE_HOLDER).ok_or_else(malformed)?.clone());
    lock(&db.purge_margins).push(params.get(P_PURGE_MARGIN).ok_or_else(malformed)?.clone());
    if let Some(error) = lock(&db.purge_error).take() {
        Err(error)
    } else if *lock(&db.lease_lost_at_purge) {
        Ok(vec![vec![String::new(), "0".to_owned()]])
    } else {
        purge_rows_of(db, recorded, scope, params)
    }
}


fn purge_rows_of(db: &SourceDb, recorded: &Arc<Mutex<Db>>, scope: &TenantScope, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let polled: Vec<String> = serde_json::from_str(params.first().ok_or_else(malformed)?).map_err(|_bad| malformed())?;
    let owners: BTreeSet<String> = lock(&db.alerts).iter().map(|(owner, _alert)| owner.clone()).collect();
    let victims: Vec<(String, String)> = owners
        .iter()
        .filter(|owner| !polled.contains(owner) && polled.iter().any(|name| name == tenant_of(scope)))
        .flat_map(|owner| visible(db, recorded, owner).into_iter().map(|alert| (owner.clone(), alert.id)))
        .take(
            params
                .get(P_PURGE_LIMIT)
                .ok_or_else(malformed)?
                .parse::<usize>()
                .map_err(|_bad| malformed())?,
        )
        .collect();
    lock(&db.gone).extend(victims.iter().cloned());
    let per_tenant: BTreeMap<&String, usize> = victims.iter().fold(BTreeMap::new(), |mut counts, (owner, _id)| {
        *counts.entry(owner).or_insert(0) += 1;
        counts
    });
    Ok(per_tenant
        .into_iter()
        .map(|(owner, count)| vec![owner.clone(), count.to_string()])
        .collect())
}


fn skip_handle(db: &SourceDb, recorded: &Arc<Mutex<Db>>, scope: &TenantScope, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let added = DateTime::parse_from_rfc3339(params.first().ok_or_else(malformed)?)
        .map_err(|_bad| malformed())?
        .timestamp_micros();
    let victims: Vec<(String, String)> = visible(db, recorded, tenant_of(scope))
        .into_iter()
        .filter(|alert| queued_micros(db, alert) < added)
        .take(limit_of(params)?)
        .map(|alert| (tenant_of(scope).to_owned(), alert.id))
        .collect();
    lock(&db.gone).extend(victims.iter().cloned());
    Ok(vec![vec![victims.len().to_string()]])
}


fn tampered_row(db: &SourceDb, alert: &SourceAlert) -> Vec<String> {
    let mut row = source_row(alert);
    if let Some((column, value)) = lock(&db.tamper).get(&alert.id) {
        if let Some(cell) = row.get_mut(*column) {
            cell.clone_from(value);
        }
    }
    row
}


fn consume_handle(db: &SourceDb, scope: &TenantScope, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let id = params.first().ok_or_else(malformed)?.clone();
    lock(&db.consumed).push((tenant_of(scope).to_owned(), id.clone()));
    if *lock(&db.consume_fail) {
        Err(PgError::InvalidTenant)
    } else {
        lock(&db.gone).push((tenant_of(scope).to_owned(), id));
        Ok(Vec::new())
    }
}


fn source_handle(
    db: &SourceDb,
    recorded: &Arc<Mutex<Db>>,
    scope: &TenantScope,
    sql: &'static str,
    params: &[String],
) -> Result<Vec<Vec<String>>, PgError> {
    if *lock(&db.fail) {
        Err(PgError::InvalidTenant)
    } else if let Some(rows) = lock(&db.bad_count).clone().filter(|_rows| sql != UNRECORDED_SQL) {
        Ok(rows)
    } else if sql == PURGE_SQL {
        purge_handle(db, recorded, scope, params)
    } else if sql == SKIP_SQL {
        skip_handle(db, recorded, scope, params)
    } else if sql == CONSUME_SQL {
        consume_handle(db, scope, params)
    } else {
        assert_eq!(sql, UNRECORDED_SQL);
        lock(&db.reads).push(tenant_of(scope).to_owned());
        let limit = params.first().ok_or_else(malformed)?.parse::<usize>().map_err(|_bad| malformed())?;
        let since = DateTime::parse_from_rfc3339(params.get(1).ok_or_else(malformed)?)
            .map_err(|_bad| malformed())?
            .timestamp_micros();
        Ok(visible(db, recorded, tenant_of(scope))
            .iter()
            .filter(|alert| queued_micros(db, alert) >= since)
            .take(limit)
            .map(|alert| tampered_row(db, alert))
            .collect())
    }
}


fn source_exec<'a>(db: &'a SourceDb, recorded: &'a Arc<Mutex<Db>>) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> { Box::pin(ready(source_handle(db, recorded, &scope, sql, &params))) }
}


fn text(params: &[Param], index: usize) -> String {
    match params.get(index) {
        Some(Param::Text(value)) => value.clone(),
        _ => String::new(),
    }
}


fn handle(db: &mut Db, tenant: &str, statement: &Statement) -> Result<Vec<Row>, StoreError> {
    db.calls.push(statement.sql);
    if db.fail_on_call == Some(db.calls.len()) {
        Err(StoreError::Conflict)
    } else if statement.sql == LEASE_SQL {
        let holder = text(&statement.params, 0);
        db.lease_calls += 1;
        if db.steal_on_lease == Some(db.lease_calls) {
            db.lease = Some("poller-thief".to_owned());
        }
        let free = db.lease.as_ref().is_none_or(|current| *current == holder) || db.lease_expired;
        db.lease_expired = false;
        Ok(if free {
            db.lease = Some(holder);
            vec![vec![Cell::Bool(true)]]
        } else {
            Vec::new()
        })
    } else if statement.sql == RECORD_SQL {
        let params = &statement.params;
        let fingerprint = text(params, 0);
        let source_id = text(params, P_SOURCE_ID);
        let recorded = db
            .details
            .iter()
            .any(|(owner, _id, detail)| owner == tenant && text(detail, P_SOURCE_ID) == source_id);
        let known = recorded || db.alerts.iter().any(|(owner, _id, key)| owner == tenant && *key == fingerprint);
        let id = i64::try_from(db.alerts.len()).map_err(|_bad| StoreError::NotFound)? + 1;
        db.consumed.push((tenant.to_owned(), source_id));
        if !known {
            db.alerts.push((tenant.to_owned(), id, fingerprint));
            db.details.push((tenant.to_owned(), id, params.clone()));
        }
        Ok(db
            .record_rows
            .clone()
            .unwrap_or_else(|| vec![vec![Cell::Int(i64::from(!known)), Cell::Int(i64::from(recorded))]]))
    } else if statement.sql == DETAILS_SQL {
        let wanted = match statement.params.first() {
            Some(Param::Int(value)) => Ok(*value),
            _ => Err(StoreError::NotFound),
        }?;
        Ok(db.details_rows.clone().unwrap_or_else(|| {
            db.details
                .iter()
                .filter(|(owner, id, _params)| owner == tenant && *id == wanted)
                .map(|(_owner, _id, params)| {
                    let optional = |index: usize| match params.get(index) {
                        Some(Param::OptText(Some(value))) => value.clone(),
                        _ => String::new(),
                    };
                    vec![
                        Cell::Text(text(params, P_SEVERITY)),
                        Cell::Text(text(params, P_TITLE)),
                        Cell::Text(optional(P_HOST)),
                        Cell::Text(optional(P_USER)),
                    ]
                })
                .collect()
        }))
    } else {
        Err(StoreError::NotFound)
    }
}


fn exec_for(db: &Arc<Mutex<Db>>) -> impl FnMut(&TenantScope, Statement) -> Ready<Result<Vec<Row>, StoreError>> {
    let shared = Arc::clone(db);
    move |scope, statement| {
        let result = match shared.try_lock() {
            Ok(mut guard) => handle(&mut guard, tenant_of(scope), &statement),
            Err(TryLockError::Poisoned(_)) | Err(TryLockError::WouldBlock) => Err(StoreError::NotFound),
        };
        ready(result)
    }
}


fn new_db() -> Arc<Mutex<Db>> {
    Arc::new(Mutex::new(Db::default()))
}


fn count_for(db: &Arc<Mutex<Db>>, tenant: &str) -> usize {
    lock(db).alerts.iter().filter(|(owner, _id, _key)| owner == tenant).count()
}


fn add(source: &SourceDb, tenant: &str, name: &str, created: u64, title: &str) {
    lock(&source.alerts).push((tenant.to_owned(), source_alert(tenant, name, created, title)));
}


fn opened(round: &Round, tenant: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let found = round.outcomes.iter().find(|(name, _result)| name == tenant).ok_or("tenant missing")?;
    match &found.1 {
        Ok(counts) => Ok(counts.opened),
        Err(error) => Err(error.to_string().into()),
    }
}


#[tokio::test]
async fn new_alerts_are_recorded_once_and_a_restart_continues_from_the_cursor() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    (0..THREE).for_each(|index| add(&source, "acme", &format!("e{index}"), BASE_CREATED + index as u64, "disk full"));
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let wide = SourceSettings {
        max_per_poll: THREE + 1,
        ..settings.clone()
    };
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &wide, "acme", poll_time()).await?.opened, THREE);
    assert_eq!(count_for(&db, "acme"), THREE);
    let records_before = lock(&db).calls.iter().filter(|sql| **sql == RECORD_SQL).count();
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &wide, "acme", poll_time()).await?.opened, 0);
    assert_eq!(lock(&db).calls.iter().filter(|sql| **sql == RECORD_SQL).count(), records_before);
    add(&source, "acme", "late", BASE_CREATED + FLOOD, "late one");
    let mut restarted = exec_for(&db);
    assert_eq!(poll_tenant(&alerts_exec, &mut restarted, &wide, "acme", poll_time()).await?.opened, 1);
    assert_eq!(count_for(&db, "acme"), THREE + 1);
    Ok(())
}


#[tokio::test]
async fn a_redelivered_alert_is_a_no_op() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "acme", "e1", BASE_CREATED, "t");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened, 1);
    let scope = tenant_scope("acme")?;
    let again = source_alert("acme", "e1", BASE_CREATED, "t");
    let redelivered = TenantCounts {
        already: 1,
        ..TenantCounts::default()
    };
    assert_eq!(record_alert(&mut exec, &scope, &settings, &again, poll_time()).await?, redelivered);
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened, 0);
    assert_eq!(count_for(&db, "acme"), 1);
    assert_eq!(lock(&db).details.len(), 1);
    Ok(())
}


#[tokio::test]
async fn one_poll_records_at_most_the_cap() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    (0..CAP + THREE).for_each(|index| add(&source, "acme", &format!("e{index}"), BASE_CREATED + index as u64, "t"));
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let first = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened;
    let second = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened;
    let third = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened;
    let fourth = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened;
    assert_eq!((first, second, third, fourth), (CAP, CAP, 1, 0));
    Ok(())
}


#[tokio::test]
async fn failures_leave_the_cursor_and_the_next_poll_resumes() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "acme", "e1", BASE_CREATED, "t");
    add(&source, "acme", "e2", BASE_CREATED + 1, "t");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    *lock(&source.fail) = true;
    assert!(matches!(
        poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await,
        Err(SourceError::Alerts(_))
    ));
    assert_eq!(count_for(&db, "acme"), 0);
    *lock(&source.fail) = false;
    lock(&db).calls.clear();
    lock(&db).fail_on_call = Some(1);
    assert!(matches!(
        poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await,
        Err(SourceError::Store(_))
    ));
    assert_eq!(count_for(&db, "acme"), 0);
    lock(&db).calls.clear();
    lock(&db).fail_on_call = Some(FAIL_ON_SECOND_RECORD);
    assert!(poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await.is_err());
    assert_eq!(count_for(&db, "acme"), 1);
    lock(&db).fail_on_call = None;
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened, 1);
    assert_eq!(count_for(&db, "acme"), CAP);
    Ok(())
}


#[tokio::test]
async fn an_alert_of_another_tenant_never_becomes_ours_and_a_flood_does_not_starve() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    (0..FLOOD).for_each(|index| add(&source, "acme", &format!("e{index}"), BASE_CREATED + index, "flood"));
    add(&source, "other", "x", BASE_CREATED, "theirs");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let outcomes = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    assert_eq!(opened(&outcomes, "acme")?, CAP);
    assert_eq!(opened(&outcomes, "other")?, 1);
    assert_eq!(count_for(&db, "other"), 1);
    let foreign_id = alert_id("other", "rule", &["x".to_owned()]);
    assert!(lock(&db)
        .alerts
        .iter()
        .filter(|(owner, _id, _key)| owner == "acme")
        .all(|(_o, _i, key)| *key != format!("{FINGERPRINT_PREFIX}{foreign_id}")));
    assert!(lock(&source.reads).iter().all(|tenant| tenant == "acme" || tenant == "other"));
    let only_acme = SourceSettings {
        tenants: vec!["acme".to_owned()],
        ..settings
    };
    let before = count_for(&db, "other");
    poll_all(&alerts_exec, &mut exec, &only_acme, "poller-a", poll_time, &|| only_acme.clone()).await;
    assert_eq!(count_for(&db, "other"), before);
    Ok(())
}


#[tokio::test]
async fn a_failing_tenant_does_not_stop_the_others() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = SourceSettings {
        tenants: vec!["acme".to_owned(), "bad name".to_owned()],
        ..settings()?
    };
    add(&source, "acme", "e1", BASE_CREATED, "t");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let outcomes = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    assert!(matches!(
        outcomes.outcomes.get(1).map(|(_n, result)| result),
        Some(Err(SourceError::Tenant(_)))
    ));
    assert_eq!(opened(&outcomes, "acme")?, 1);
    Ok(())
}


fn no_dispatch<'a>() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>> {
    Box::pin(async {})
}


#[tokio::test]
async fn rounds_poll_report_and_wait_the_given_number_of_times() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "acme", "e1", BASE_CREATED, "t");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let hooks = RoundHooks {
        now: poll_time,
        wait: instant,
        report: quiet,
        audit_purge: &|_counts| (),
        beat: &|| (),
        dispatch: &no_dispatch,
        record: &Mutex::new(round_start()),
        verdict: &StdCell::new(VerdictState::default()),
    };
    run_rounds(ROUNDS, &alerts_exec, &mut exec, "poller-a", &hooks, &|| settings.clone()).await;
    assert_eq!(lock(&source.reads).len(), ROUNDS * settings.tenants.len());
    assert_eq!(count_for(&db, "acme"), 1);
    Ok(())
}


#[tokio::test]
async fn alert_text_is_cleaned_stored_and_escaped_when_rendered() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let hostile = format!(
        "<!channel> <https://evil|x>\r\nforged\u{2028}line\u{0}{}",
        "z".repeat(MAX_SOURCE_TEXT_CHARS * TWICE)
    );
    add(&source, "acme", "e1", BASE_CREATED, &hostile);
    lock(&source.alerts)
        .iter_mut()
        .for_each(|(_owner, alert)| alert.user_name = Some("root\n".to_owned()));
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?;
    let scope = tenant_scope("acme")?;
    let details = source_details(&mut exec, &scope, 1).await?.ok_or("no details")?;
    assert_eq!(details.severity, "page");
    assert_eq!(details.host.as_deref(), Some("web-1"));
    assert_eq!(details.user.as_deref(), Some("root "));
    assert!(details.title.contains("[cut, ") && details.title.chars().count() < MAX_SOURCE_TEXT_CHARS + MAX_SOURCE_TEXT_CHARS / TWICE);
    assert!(!details.title.chars().any(|character| character.is_control() || character == '\u{2028}'));
    let words = Wording {
        language: Language::English,
        meanings: &Meanings::default(),
        public_url: None,
    };
    let notice = alert_notice("acme", &details, UNKNOWN_TIME, None, &words, false);
    let slack = Channel {
        name: "ops".to_owned(),
        tenant: "acme".to_owned(),
        kind: ChannelKind::Slack,
        target: "https://hooks.example.com/x".to_owned(),
        secret_file: None,
    };
    let message = render(&notice, &slack)?;
    assert!(message.subject.contains("&lt;!channel&gt;"));
    assert!(!message.subject.contains("<!channel>") && !message.subject.contains("<https"));
    assert_eq!(message.body, "Time: unknown\nMachine: web-1\nAccount: root ");
    assert!(source_details(&mut exec, &scope, FLOOD as i64 * FLOOD as i64).await?.is_none());
    Ok(())
}


#[tokio::test]
async fn malformed_store_answers_are_refused() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let scope = tenant_scope("acme")?;
    let mut exec = exec_for(&db);
    let mut hostile = source_alert("acme", "e1", BASE_CREATED, "t");
    hostile.id = "bad\nid".to_owned();
    assert!(matches!(
        record_alert(&mut exec, &scope, &settings, &hostile, poll_time()).await,
        Err(SourceError::Store(StoreError::InvalidFingerprint { .. }))
    ));
    let unmapped = SourceSettings {
        severity_map: BTreeMap::new(),
        ..settings.clone()
    };
    let fine = source_alert("acme", "e3", BASE_CREATED, "t");
    assert!(matches!(
        record_alert(&mut exec, &scope, &unmapped, &fine, poll_time()).await,
        Err(SourceError::Unmapped { .. })
    ));
    assert!(map_severity(&settings, Severity::Low).is_ok());
    lock(&db).record_rows = Some(Vec::new());
    assert!(matches!(
        record_alert(&mut exec, &scope, &settings, &fine, poll_time()).await,
        Err(SourceError::Store(StoreError::NotFound))
    ));
    assert!(matches!(
        poll_tenant(&source_exec(&source, &db), &mut exec, &settings, "bad name", poll_time()).await,
        Err(SourceError::Tenant(_))
    ));
    lock(&db).details_rows = Some(vec![vec![Cell::Bool(true)]]);
    assert!(source_details(&mut exec, &scope, 1).await.is_err());
    Ok(())
}


#[test]
fn the_settings_table_is_validated() -> TestResult {
    let valid = settings()?;
    assert_eq!(map_severity(&valid, Severity::Critical)?, "page-now");
    let bad = |edit: &dyn Fn(&mut SourceSettings)| -> Result<OncallError, Box<dyn std::error::Error>> {
        let mut copy = valid.clone();
        edit(&mut copy);
        validate_source_settings(&copy, load_time()).err().ok_or_else(|| "accepted".into())
    };
    bad(&|edited| {
        edited.severity_map.remove("low");
    })?;
    bad(&|edited| {
        edited.severity_map.remove("low");
        edited.severity_map.insert("urgent".to_owned(), "x".to_owned());
    })?;
    bad(&|edited| {
        edited.severity_map.insert("low".to_owned(), String::new());
    })?;
    bad(&|edited| {
        edited.severity_map.insert("low".to_owned(), "a\nb".to_owned());
    })?;
    bad(&|edited| edited.tenants.clear())?;
    bad(&|edited| edited.tenants.push("acme".to_owned()))?;
    bad(&|edited| edited.tenants.push("bad name".to_owned()))?;
    bad(&|edited| edited.max_per_poll = 0)?;
    bad(&|edited| edited.max_per_poll = alerts::store::MAX_PAGE_SIZE + 1)?;
    bad(&|edited| edited.interval_seconds = 0)?;
    bad(&|edited| {
        edited.added_at.insert("stranger".to_owned(), DateTime::<Utc>::UNIX_EPOCH);
    })?;
    let dated = parse_source_settings(
        &format!("{VALID_SETTINGS}added_at:\n  other: 2026-11-10T00:00:00Z\n"),
        "s.yaml",
        load_time(),
    )?;
    assert_eq!(dated.added_at.len(), 1);
    assert!(parse_source_settings(&format!("{VALID_SETTINGS}extra: 1\n"), "s.yaml", load_time()).is_err());
    assert_eq!(clean_text("a\u{85}b\u{2029}c"), "a b c");
    let long = "z".repeat(MAX_SOURCE_TEXT_CHARS + THREE);
    assert_eq!(
        clean_text(&long),
        format!("{}[cut, {} chars]", "z".repeat(MAX_SOURCE_TEXT_CHARS), MAX_SOURCE_TEXT_CHARS + THREE)
    );
    assert_eq!(clean_text(&"z".repeat(MAX_SOURCE_TEXT_CHARS)).chars().count(), MAX_SOURCE_TEXT_CHARS);
    assert_eq!(clean_text("x\u{202E}y\u{202A}\u{2066}z\u{2069}"), "x y  z ");
    assert_eq!(clean_text("\u{2029}\u{202F}\u{2065}\u{206A}"), " \u{202F}\u{2065}\u{206A}");
    assert_eq!(
        clean_text("a\u{200E}b\u{200F}c\u{061C}d\u{200B}e\u{200C}f\u{200D}g\u{FEFF}h"),
        "a b c d e f g h"
    );
    assert_eq!(
        clean_text("\u{200A}\u{2010}\u{0600}\u{FEFE}\u{FF00}"),
        "\u{200A}\u{2010}\u{0600}\u{FEFE}\u{FF00}"
    );
    Ok(())
}


#[test]
fn the_statements_are_tenant_scoped_and_the_migrations_valid() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert!(DETAILS_SQL.contains("WHERE tenant = $1"));
    assert!(UNRECORDED_SQL.contains(
        "FROM alert_outbox o CROSS JOIN LATERAL (SELECT * FROM alerts al WHERE al.tenant = o.tenant AND al.id = o.id LIMIT 1) a WHERE o.tenant = $1"
    ));
    assert!(UNRECORDED_SQL.contains("AND o.queued_at + interval '0 seconds' >= LEAST($3::text::timestamptz, now()) ORDER BY o.seq LIMIT"));
    assert!(!UNRECORDED_SQL.contains("NOT EXISTS") && !UNRECORDED_SQL.contains("(created, id)"));
    let selected = GET_SQL.split(" FROM ").next().ok_or("no select list")?;
    let columns = selected
        .strip_suffix(", COALESCE(agent_id, '')")
        .ok_or("the agent id is not the last column")?;
    assert!(UNRECORDED_SQL.replace("a.", "").starts_with(columns));
    assert!(
        SKIP_SQL.contains("DELETE FROM alert_outbox WHERE ctid = ANY(ARRAY(SELECT ctid FROM alert_outbox WHERE tenant = $1")
            && SKIP_SQL.contains("queued_at < LEAST($2::text::timestamptz, now())")
    );
    assert!(SKIP_SQL.contains("LIMIT $3::text::bigint") && PURGE_SQL.contains("LIMIT $3::text::bigint"));
    assert!(PURGE_SQL.contains("tenant <> ALL(") && PURGE_SQL.contains("$1::text = ANY(") && PURGE_SQL.contains("DELETE FROM alert_outbox"));
    assert!(!PURGE_SQL.contains("JOIN alerts") && !PURGE_SQL.contains("FROM alerts"));
    assert!(RECORD_SQL.contains("consumed AS (DELETE FROM alert_outbox WHERE tenant = $1 AND id = $8::text)"));
    assert!(RECORD_SQL.contains("ON CONFLICT (tenant, fingerprint) WHERE state <> 'resolved' DO NOTHING"));
    assert!(RECORD_SQL.contains("ON CONFLICT (tenant, source_alert) DO NOTHING"));
    assert!(!RECORD_SQL.contains("oncall_alert_cursors"));
    let third = MIGRATIONS.get(THIRD_MIGRATION).ok_or("no migration")?;
    assert!(third.sql.contains("UNIQUE (tenant, source_alert)") && third.sql.contains("SET NOT NULL"));
    let last = MIGRATIONS.get(FOURTH_MIGRATION).ok_or("no migration")?;
    assert!(last.sql.contains("CREATE TABLE oncall_poller_lease") && last.sql.contains("CHECK (singleton)"));
    assert!(
        LEASE_SQL.contains("ON CONFLICT (singleton) DO UPDATE") && LEASE_SQL.contains("lease.holder = EXCLUDED.holder OR lease.expires_at < now()")
    );
    assert!(
        PURGE_SQL.contains("seen(tenant) AS (SELECT min(tenant)")
            && PURGE_SQL.contains("min(o.tenant) FROM alert_outbox o WHERE o.tenant > seen.tenant")
    );
    Ok(())
}


#[tokio::test]
async fn an_alert_inserted_below_everything_recorded_is_recorded_on_the_next_poll() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    add(&source, "acme", "recent", BASE_CREATED * TWICE as u64, "recent");
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened, 1);
    add(&source, "acme", "late", BASE_CREATED / TWICE as u64, "late commit with an old stamp");
    add(&source, "acme", "newer", BASE_CREATED * THREE as u64, "newer");
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened, TWICE);
    assert_eq!(count_for(&db, "acme"), THREE);
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?.opened, 0);
    Ok(())
}


#[tokio::test]
async fn the_same_source_id_in_two_tenants_is_recorded_in_each() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let mut mine = source_alert("acme", "e1", BASE_CREATED, "t");
    let mut theirs = mine.clone();
    mine.id = "shared".to_owned();
    theirs.id = "shared".to_owned();
    lock(&source.alerts).push(("acme".to_owned(), mine));
    lock(&source.alerts).push(("other".to_owned(), theirs));
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let outcomes = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    assert_eq!((opened(&outcomes, "acme")?, opened(&outcomes, "other")?), (1, 1));
    assert_eq!((count_for(&db, "acme"), count_for(&db, "other")), (1, 1));
    Ok(())
}


#[tokio::test]
async fn the_alert_read_refuses_malformed_input_and_rows() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let alerts_exec = source_exec(&source, &db);
    let scope = tenant_scope("acme")?;
    assert!(
        alerts_exec(scope.clone(), UNRECORDED_SQL, vec!["many".to_owned(), "1970-01-01T00:00:00Z".to_owned()])
            .await
            .is_err()
    );
    assert!(alerts_exec(scope, UNRECORDED_SQL, Vec::new()).await.is_err());
    let broken = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'static> {
        Box::pin(ready(Ok(vec![vec!["only one column".to_owned()]])))
    };
    let mut exec = exec_for(&db);
    let counts = poll_tenant(&broken, &mut exec, &settings, "acme", poll_time()).await?;
    assert_eq!((counts.opened, counts.unreadable), (0, 1));
    Ok(())
}


#[tokio::test]
async fn a_held_key_is_consumed_not_stuck_and_the_queue_moves_on() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    add(&source, "acme", "held", BASE_CREATED, "held");
    add(&source, "acme", "next", BASE_CREATED + 1, "next");
    let held = alert_id("acme", "rule", &["held".to_owned()]);
    lock(&db).alerts.push(("acme".to_owned(), 1, format!("{FINGERPRINT_PREFIX}{held}")));
    let capped = SourceSettings { max_per_poll: 1, ..settings };
    let held_counts = poll_tenant(&alerts_exec, &mut exec, &capped, "acme", poll_time()).await?;
    assert_eq!((held_counts.opened, held_counts.already, held_counts.conflict), (0, 0, 1));
    assert_eq!(lock(&db).consumed.len(), 1);
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &capped, "acme", poll_time()).await?.opened, 1);
    assert_eq!(poll_tenant(&alerts_exec, &mut exec, &capped, "acme", poll_time()).await?.opened, 0);
    Ok(())
}


#[tokio::test]
async fn the_generic_open_refuses_the_source_fingerprint_prefix() -> TestResult {
    let db = new_db();
    let mut exec = exec_for(&db);
    let scope = tenant_scope("acme")?;
    let refused = oncall::store::open_alert(&mut exec, &scope, &format!("{FINGERPRINT_PREFIX}x"), poll_time()).await;
    assert!(matches!(refused, Err(StoreError::InvalidFingerprint { .. })));
    assert!(lock(&db).calls.is_empty());
    assert!(oncall::store::valid_fingerprint("manual:1") && !oncall::store::valid_fingerprint("") && !oncall::store::valid_fingerprint("alert:1"));
    assert!(!oncall::store::valid_fingerprint("a\u{2028}b") && !oncall::store::valid_fingerprint("a\u{202e}b"));
    assert!(!oncall::store::valid_fingerprint("a\u{3164}b"));
    Ok(())
}


const GHOST_EXTRA: usize = 5;


const GHOST_ROWS: usize = 2 * MAX_PURGE_PER_ROUND + GHOST_EXTRA;


const OLD_ALERTS: usize = 5;


const ANSWER: usize = 7;


#[tokio::test]
async fn the_outbox_of_an_unpolled_tenant_is_purged_in_bounded_rounds_while_polled_tenants_are_served() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    (0..GHOST_ROWS).for_each(|index| add(&source, "ghost", &format!("g{index}"), BASE_CREATED + index as u64, "ghost"));
    (0..FLOOD).for_each(|index| add(&source, "acme", &format!("a{index}"), BASE_CREATED + index, "mine"));
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let purged: Vec<usize> = {
        let mut rounds = Vec::new();
        for _round in 0..THREE {
            let round = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
            assert_eq!(opened(&round, "acme")?, CAP);
            rounds.push(round.purged?.get("ghost").copied().unwrap_or(0));
        }
        rounds
    };
    assert_eq!(purged, vec![MAX_PURGE_PER_ROUND, MAX_PURGE_PER_ROUND, GHOST_EXTRA]);
    assert_eq!(count_for(&db, "ghost"), 0);
    assert_eq!(count_for(&db, "acme"), CAP * THREE);
    assert!(lock(&source.purge_scopes).iter().all(|tenant| tenant == "acme"));
    assert!(lock(&source.reads).iter().all(|tenant| tenant != "ghost"));
    Ok(())
}


#[tokio::test]
async fn a_tenant_added_later_does_not_page_its_backlog() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let base = settings()?;
    let added = DateTime::<Utc>::UNIX_EPOCH + chrono::Duration::microseconds(BASE_CREATED as i64 + OLD_ALERTS as i64);
    let with_added = SourceSettings {
        added_at: BTreeMap::from([("other".to_owned(), added)]),
        ..base
    };
    (0..FLOOD).for_each(|index| add(&source, "other", &format!("o{index}"), BASE_CREATED + index, "old or new"));
    add(&source, "acme", "mine", 1, "older than any added_at but acme has none");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let first = poll_all(&alerts_exec, &mut exec, &with_added, "poller-a", poll_time, &|| with_added.clone()).await;
    let counts = first
        .outcomes
        .iter()
        .find(|(name, _result)| name == "other")
        .ok_or("missing")?
        .1
        .as_ref()
        .map_err(ToString::to_string)?;
    assert_eq!((counts.skipped_backlog, counts.opened), (OLD_ALERTS, CAP));
    assert_eq!(opened(&first, "acme")?, 1);
    let second = poll_all(&alerts_exec, &mut exec, &with_added, "poller-a", poll_time, &|| with_added.clone()).await;
    let again = second
        .outcomes
        .iter()
        .find(|(name, _result)| name == "other")
        .ok_or("missing")?
        .1
        .as_ref()
        .map_err(ToString::to_string)?;
    assert_eq!((again.skipped_backlog, again.opened), (0, CAP));
    assert_eq!(count_for(&db, "other"), CAP * TWICE);
    let ids: Vec<String> = lock(&db).details.iter().map(|(_owner, _id, params)| text(params, P_SOURCE_ID)).collect();
    assert!(!ids.contains(&alert_id("other", "rule", &["o0".to_owned()])));
    Ok(())
}


#[tokio::test]
async fn a_bad_count_answer_or_failing_store_is_reported_not_swallowed() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = SourceSettings {
        added_at: BTreeMap::from([("acme".to_owned(), DateTime::<Utc>::UNIX_EPOCH)]),
        ..settings()?
    };
    let alerts_exec = source_exec(&source, &db);
    let scope = tenant_scope("acme")?;
    assert!(matches!(count_answer(&[]), Err(alerts::error::StoreError::BadRow { .. })));
    assert!(matches!(count_answer(&[Vec::new()]), Err(alerts::error::StoreError::BadRow { .. })));
    assert!(count_answer(&[vec!["many".to_owned()]]).is_err());
    assert_eq!(count_answer(&[vec![ANSWER.to_string()]])?, ANSWER);
    *lock(&source.bad_count) = Some(vec![vec!["many".to_owned()]]);
    assert!(matches!(
        purge_unpolled(&alerts_exec, &settings, "poller-a").await,
        Err(SourceError::Alerts(_))
    ));
    assert!(matches!(
        skip_backlog(&alerts_exec, &settings, &scope, "acme").await,
        Err(SourceError::Alerts(_))
    ));
    let mut exec = exec_for(&db);
    assert!(poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await.is_err());
    *lock(&source.bad_count) = None;
    *lock(&source.fail) = true;
    assert!(matches!(
        purge_unpolled(&alerts_exec, &settings, "poller-a").await,
        Err(SourceError::Alerts(_))
    ));
    assert!(matches!(
        skip_backlog(&alerts_exec, &settings, &scope, "acme").await,
        Err(SourceError::Alerts(_))
    ));
    let round = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    assert!(round.purged.is_err() && round.outcomes.iter().all(|(_tenant, outcome)| outcome.is_err()));
    let empty = SourceSettings {
        tenants: Vec::new(),
        ..settings.clone()
    };
    assert!(matches!(
        purge_unpolled(&alerts_exec, &empty, "poller-a").await,
        Err(SourceError::NoTenants)
    ));
    let unnamed = SourceSettings {
        tenants: vec!["bad name".to_owned()],
        ..settings
    };
    assert!(matches!(
        purge_unpolled(&alerts_exec, &unnamed, "poller-a").await,
        Err(SourceError::Tenant(_))
    ));
    Ok(())
}


#[tokio::test]
async fn a_fresh_alert_is_paged_in_the_first_round_whatever_backlog_is_left_to_skip() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let added = DateTime::<Utc>::UNIX_EPOCH + chrono::Duration::microseconds((BASE_CREATED + MAX_SKIP_PER_POLL as u64 + GHOST_EXTRA as u64) as i64);
    let with_added = SourceSettings {
        added_at: BTreeMap::from([("acme".to_owned(), added)]),
        ..settings()?
    };
    (0..MAX_SKIP_PER_POLL + GHOST_EXTRA).for_each(|index| add(&source, "acme", &format!("old{index}"), BASE_CREATED + index as u64, "old"));
    add(&source, "acme", "fresh", 1, "fresh");
    requeue(&source, "acme", "fresh", added.timestamp_micros() + 1);
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let first = poll_tenant(&alerts_exec, &mut exec, &with_added, "acme", poll_time()).await?;
    assert_eq!((first.skipped_backlog, first.opened), (MAX_SKIP_PER_POLL, 1));
    let second = poll_tenant(&alerts_exec, &mut exec, &with_added, "acme", poll_time()).await?;
    assert_eq!((second.skipped_backlog, second.opened), (GHOST_EXTRA, 0));
    assert_eq!(count_for(&db, "acme"), 1);
    let ids: Vec<String> = lock(&db).details.iter().map(|(_owner, _id, params)| text(params, P_SOURCE_ID)).collect();
    assert_eq!(ids, vec![alert_id("acme", "rule", &["fresh".to_owned()])]);
    Ok(())
}


#[test]
fn an_added_at_later_than_the_load_time_is_refused() -> TestResult {
    let at = |offset: i64| {
        format!(
            "{VALID_SETTINGS}added_at:\n  other: {}\n",
            (load_time() + chrono::Duration::seconds(offset)).to_rfc3339()
        )
    };
    assert!(parse_source_settings(&at(0), "s.yaml", load_time()).is_ok());
    assert!(matches!(
        parse_source_settings(&at(1), "s.yaml", load_time()),
        Err(OncallError::InvalidSetting { field: "added_at" })
    ));
    assert!(parse_source_settings(&at(LOAD_DAYS), "s.yaml", load_time()).is_err());
    Ok(())
}


#[tokio::test]
async fn one_poller_holds_the_lease_and_the_other_does_nothing_until_it_expires() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let for_a = SourceSettings {
        tenants: vec!["acme".to_owned()],
        ..settings()?
    };
    let for_b = SourceSettings {
        tenants: vec!["beta".to_owned()],
        ..settings()?
    };
    add(&source, "beta", "b1", BASE_CREATED, "b");
    let first = poll_all(&alerts_exec, &mut exec, &for_b, "poller-b", poll_time, &|| for_b.clone()).await;
    assert!(matches!(first.leased, Ok(true)) && opened(&first, "beta")? == 1);
    assert!(matches!(
        poll_all(&alerts_exec, &mut exec, &for_b, "poller-b", poll_time, &|| for_b.clone())
            .await
            .leased,
        Ok(true)
    ));
    add(&source, "acme", "a1", BASE_CREATED, "a");
    let refused = poll_all(&alerts_exec, &mut exec, &for_a, "poller-a", poll_time, &|| for_a.clone()).await;
    assert!(matches!(refused.leased, Ok(false)) && matches!(&refused.purged, Ok(counts) if counts.is_empty()) && refused.outcomes.is_empty());
    assert_eq!((count_for(&db, "acme"), count_for(&db, "beta")), (0, 1));
    assert!(lock(&source.purge_scopes).iter().all(|tenant| tenant == "beta"));
    lock(&db).lease_expired = true;
    let taken = poll_all(&alerts_exec, &mut exec, &for_a, "poller-a", poll_time, &|| for_a.clone()).await;
    assert!(matches!(taken.leased, Ok(true)) && opened(&taken, "acme")? == 1);
    assert_eq!(lock(&db).lease.as_deref(), Some("poller-a"));
    Ok(())
}


#[tokio::test]
async fn rounds_without_the_lease_report_it_and_page_nothing() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "acme", "e1", BASE_CREATED, "t");
    lock(&db).lease = Some("poller-b".to_owned());
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let hooks = RoundHooks {
        now: poll_time,
        wait: instant,
        report: quiet,
        audit_purge: &|_counts| (),
        beat: &|| (),
        dispatch: &no_dispatch,
        record: &Mutex::new(round_start()),
        verdict: &StdCell::new(VerdictState::default()),
    };
    run_rounds(ROUNDS, &alerts_exec, &mut exec, "poller-a", &hooks, &|| settings.clone()).await;
    assert!(lock(&source.reads).is_empty() && count_for(&db, "acme") == 0);
    lock(&db).lease_expired = true;
    run_rounds(1, &alerts_exec, &mut exec, "poller-a", &hooks, &|| settings.clone()).await;
    assert_eq!(count_for(&db, "acme"), 1);
    Ok(())
}


#[tokio::test]
async fn a_failing_lease_statement_is_reported_and_nothing_runs() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "acme", "e1", BASE_CREATED, "t");
    lock(&db).fail_on_call = Some(1);
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let round = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    assert!(matches!(round.leased, Err(SourceError::Store(_))) && round.outcomes.is_empty());
    let empty = SourceSettings {
        tenants: Vec::new(),
        ..settings.clone()
    };
    assert!(matches!(take_lease(&mut exec, &empty, "poller-a").await, Err(SourceError::NoTenants)));
    let unnamed = SourceSettings {
        tenants: vec!["bad name".to_owned()],
        ..settings.clone()
    };
    assert!(matches!(take_lease(&mut exec, &unnamed, "poller-a").await, Err(SourceError::Tenant(_))));
    let endless = SourceSettings {
        interval_seconds: u64::MAX,
        ..settings
    };
    assert!(matches!(take_lease(&mut exec, &endless, "poller-a").await, Err(SourceError::Store(_))));
    Ok(())
}


fn lease_calls(db: &Arc<Mutex<Db>>) -> usize {
    lock(db).calls.iter().filter(|sql| **sql == LEASE_SQL).count()
}


#[tokio::test]
async fn the_lease_is_renewed_before_every_further_tenant_and_before_the_purge() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let round = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    assert!(matches!(round.leased, Ok(true)) && round.outcomes.len() == settings.tenants.len());
    assert_eq!(lease_calls(&db), settings.tenants.len() + 1);
    Ok(())
}


#[tokio::test]
async fn a_round_that_loses_the_lease_midway_stops_before_the_next_tenant_and_the_purge() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "ghost", "g", BASE_CREATED, "ghost");
    add(&source, "other", "o", BASE_CREATED, "other");
    lock(&db).steal_on_lease = Some(TWICE);
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let round = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    assert!(matches!(round.leased, Ok(false)) && round.outcomes.len() == 1);
    assert!(matches!(&round.purged, Ok(counts) if counts.is_empty()));
    assert!(lock(&source.purge_scopes).is_empty() && count_for(&db, "other") == 0);
    assert_eq!(lease_calls(&db), TWICE);
    Ok(())
}


#[tokio::test]
async fn purged_rows_are_reported_per_tenant_and_audited_once_per_round() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    (0..THREE).for_each(|index| add(&source, "ghost", &format!("g{index}"), BASE_CREATED + index as u64, "ghost"));
    add(&source, "phantom", "p", BASE_CREATED, "phantom");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let audited = Mutex::new(Vec::new());
    let record = |counts: &oncall::types::PurgedCounts| lock(&audited).push(counts.clone());
    let hooks = RoundHooks {
        now: poll_time,
        wait: instant,
        report: quiet,
        audit_purge: &record,
        beat: &|| (),
        dispatch: &no_dispatch,
        record: &Mutex::new(round_start()),
        verdict: &StdCell::new(VerdictState::default()),
    };
    run_rounds(TWICE, &alerts_exec, &mut exec, "poller-a", &hooks, &|| settings.clone()).await;
    let expected = BTreeMap::from([("ghost".to_owned(), THREE), ("phantom".to_owned(), 1)]);
    assert_eq!(*lock(&audited), vec![expected]);
    Ok(())
}


#[test]
fn purge_rows_with_a_foreign_tenant_name_or_a_bad_count_are_refused() -> TestResult {
    assert!(purged_counts(&[vec!["bad name".to_owned(), "1".to_owned()]]).is_err());
    assert!(purged_counts(&[vec!["acme".to_owned()]]).is_err());
    assert!(purged_counts(&[vec!["acme".to_owned(), "many".to_owned()]]).is_err());
    assert!(purged_counts(&[Vec::new()]).is_err());
    assert_eq!(purged_counts(&[vec!["acme".to_owned(), "2".to_owned()]])?.get("acme"), Some(&TWICE));
    Ok(())
}


#[tokio::test]
async fn an_unusable_holder_id_never_reaches_the_lease_statement() -> TestResult {
    let db = new_db();
    let settings = settings()?;
    let mut exec = exec_for(&db);
    assert!(matches!(take_lease(&mut exec, &settings, "").await, Err(SourceError::Holder(_))));
    assert!(matches!(take_lease(&mut exec, &settings, "a b").await, Err(SourceError::Holder(_))));
    assert!(lock(&db).calls.is_empty());
    Ok(())
}


#[test]
fn the_purge_statement_carries_the_lease_guard_and_the_server_timeout_is_below_the_client_deadline() -> TestResult {
    assert!(PURGE_SQL.contains("held AS (SELECT 1 FROM oncall_poller_lease WHERE holder = $4::text"));
    assert!(PURGE_SQL.contains("AND expires_at > clock_timestamp() + ($5::text::bigint * interval '1 millisecond') FOR SHARE), seen"));
    assert!(PURGE_SQL.contains("DELETE FROM alert_outbox WHERE EXISTS (SELECT 1 FROM held) AND ctid IN"));
    assert!(PURGE_SQL.contains("AND EXISTS (SELECT 1 FROM held)), gone AS"));
    assert!(PURGE_SQL.contains("WHERE NOT EXISTS (SELECT 1 FROM held)"));
    let margin = PURGE_CLIENT_DEADLINE_MILLIS.checked_sub(PURGE_SERVER_TIMEOUT_MILLIS);
    assert!(margin.is_some_and(|gap| gap > 0));
    assert!(PURGE_SQL.contains("LIMIT $3::text::bigint FOR UPDATE SKIP LOCKED) o"));
    let shortest_lease = LEASE_FACTOR * MILLIS_PER_SECOND;
    assert!(PURGE_SERVER_TIMEOUT_MILLIS.checked_add(1).is_some_and(|above| above <= shortest_lease));
    assert!(purge_statements().0.ends_with(" = 2000"));
    Ok(())
}


#[tokio::test]
async fn a_lease_lost_between_the_last_renewal_and_the_purge_purges_nothing_and_reports_not_leased() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "ghost", "g", BASE_CREATED, "ghost");
    *lock(&source.lease_lost_at_purge) = true;
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let round = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    assert!(matches!(round.leased, Ok(false)));
    assert!(matches!(&round.purged, Ok(counts) if counts.is_empty()));
    assert!(lock(&source.gone).is_empty());
    assert_eq!(*lock(&source.purge_holders), vec!["poller-a".to_owned()]);
    assert!(matches!(purge_unpolled(&alerts_exec, &settings, "poller-a").await, Ok(None)));
    assert!(matches!(
        purge_unpolled(&alerts_exec, &settings, "bad holder").await,
        Err(SourceError::Holder(_))
    ));
    Ok(())
}


#[tokio::test]
async fn a_tenant_added_to_the_live_snapshot_after_the_round_started_is_not_purged() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let started = settings()?;
    let live = SourceSettings {
        tenants: vec!["acme".to_owned(), "other".to_owned(), "gamma".to_owned()],
        ..started.clone()
    };
    add(&source, "gamma", "g1", BASE_CREATED, "gamma");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let round = poll_all(&alerts_exec, &mut exec, &started, "poller-a", poll_time, &|| live.clone()).await;
    assert!(matches!(&round.purged, Ok(counts) if counts.is_empty()));
    assert!(lock(&source.gone).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_purge_sends_the_server_timeout_as_its_lease_margin() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let alerts_exec = source_exec(&source, &db);
    purge_unpolled(&alerts_exec, &settings, "poller-a").await?;
    assert_eq!(*lock(&source.purge_margins), vec![PURGE_SERVER_TIMEOUT_MILLIS.to_string()]);
    Ok(())
}


#[tokio::test]
async fn a_purge_past_its_deadline_has_its_own_fixed_text() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let alerts_exec = source_exec(&source, &db);
    *lock(&source.purge_error) = Some(PgError::Server {
        code: "57014".to_owned(),
        class: "other",
    });
    let cancelled = purge_unpolled(&alerts_exec, &settings, "poller-a").await.err().ok_or("no error")?;
    assert!(matches!(cancelled, SourceError::PurgeDeadline));
    assert_eq!(cancelled.to_string(), "the purge ran past its deadline");
    *lock(&source.purge_error) = Some(PgError::StatementTimeout { seconds: 1 });
    assert!(matches!(
        purge_unpolled(&alerts_exec, &settings, "poller-a").await,
        Err(SourceError::PurgeDeadline)
    ));
    *lock(&source.purge_error) = Some(PgError::Server {
        code: "40001".to_owned(),
        class: "other",
    });
    let other = purge_unpolled(&alerts_exec, &settings, "poller-a").await.err().ok_or("no error")?;
    assert_eq!(other.to_string(), "the alert store failed");
    Ok(())
}


#[test]
fn the_purge_statements_are_the_timeout_then_the_purge() -> TestResult {
    let (timeout, idle, purge) = purge_statements();
    assert_eq!(timeout, format!("SET LOCAL statement_timeout = {PURGE_SERVER_TIMEOUT_MILLIS}"));
    assert_eq!(
        idle,
        format!("SET LOCAL idle_in_transaction_session_timeout = {PURGE_IDLE_TIMEOUT_MILLIS}")
    );
    assert!(PURGE_SERVER_TIMEOUT_MILLIS.checked_sub(PURGE_IDLE_TIMEOUT_MILLIS).is_some());
    assert!(PURGE_IDLE_TIMEOUT_MILLIS.checked_sub(1).is_some());
    assert!(PURGE_IDLE_TIMEOUT_MILLIS
        .checked_add(1)
        .is_some_and(|above| above <= LEASE_FACTOR * MILLIS_PER_SECOND));
    assert_eq!(purge, PURGE_SQL);
    Ok(())
}


#[tokio::test]
async fn a_tenant_added_after_the_first_round_is_polled_from_the_second() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let started = settings()?;
    let grown = SourceSettings {
        tenants: vec!["acme".to_owned(), "other".to_owned(), "gamma".to_owned()],
        ..started.clone()
    };
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let hooks = RoundHooks {
        now: poll_time,
        wait: instant,
        report: quiet,
        audit_purge: &|_counts| (),
        beat: &|| (),
        dispatch: &no_dispatch,
        record: &Mutex::new(round_start()),
        verdict: &StdCell::new(VerdictState::default()),
    };
    let calls = AtomicUsize::new(0);
    let live = || {
        if calls.fetch_add(1, Ordering::SeqCst) >= LIVE_CALLS_BEFORE_RELOAD {
            grown.clone()
        } else {
            started.clone()
        }
    };
    run_rounds(THREE_ROUNDS, &alerts_exec, &mut exec, "poller-a", &hooks, &live).await;
    let gamma_reads = lock(&source.reads).iter().filter(|tenant| tenant.as_str() == "gamma").count();
    assert_eq!(gamma_reads, THREE_ROUNDS - 1);
    Ok(())
}


const BEAT_PERIOD_SECONDS: u64 = 60;


const HANG_GUARD: Duration = Duration::from_secs(60);


const WAIT_STEPS: usize = 3;


const LONG_INTERVAL: &str = "interval_seconds: 150";


fn short_waits_only(interval: Duration) -> Pin<Box<dyn std::future::Future<Output = ()>>> {
    if interval > Duration::from_secs(BEAT_PERIOD_SECONDS) {
        Box::pin(std::future::pending())
    } else {
        Box::pin(ready(()))
    }
}


fn events_of(log: &Mutex<Vec<&'static str>>) -> Vec<&'static str> {
    lock(log).clone()
}


fn note(log: &Mutex<Vec<&'static str>>, event: &'static str) {
    lock(log).push(event);
}


#[tokio::test]
async fn the_heartbeat_is_touched_after_the_round_and_after_every_wait_step_and_never_during_the_round() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let long = parse_source_settings(&VALID_SETTINGS.replace("interval_seconds: 30", LONG_INTERVAL), "source.yaml", load_time())?;
    add(&source, "acme", "e1", BASE_CREATED, "t");
    let alerts_exec = source_exec(&source, &db);
    let mut inner = exec_for(&db);
    let log = Mutex::new(Vec::new());
    let mut exec = |scope: &TenantScope, statement: Statement| {
        note(&log, "statement");
        inner(scope, statement)
    };
    let beat = || note(&log, "beat");
    let hooks = RoundHooks {
        now: poll_time,
        wait: short_waits_only,
        report: quiet,
        audit_purge: &|_counts| (),
        beat: &beat,
        dispatch: &no_dispatch,
        record: &Mutex::new(round_start()),
        verdict: &StdCell::new(VerdictState::default()),
    };
    tokio::time::timeout(HANG_GUARD, run_rounds(1, &alerts_exec, &mut exec, "poller-a", &hooks, &|| long.clone())).await?;
    let events = events_of(&log);
    let beats = events.iter().filter(|event| **event == "beat").count();
    assert_eq!(beats, 1 + WAIT_STEPS, "{events:?}");
    assert!(
        events.iter().rev().take(beats).all(|event| *event == "beat"),
        "a beat came before the round ended: {events:?}"
    );
    assert!(events.contains(&"statement"));
    Ok(())
}


#[tokio::test]
async fn a_zero_interval_still_waits_and_beats_once() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let zero = SourceSettings {
        interval_seconds: 0,
        ..settings()?
    };
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let log = Mutex::new(Vec::new());
    let beat = || note(&log, "beat");
    let hooks = RoundHooks {
        now: poll_time,
        wait: instant,
        report: quiet,
        audit_purge: &|_counts| (),
        beat: &beat,
        dispatch: &no_dispatch,
        record: &Mutex::new(round_start()),
        verdict: &StdCell::new(VerdictState::default()),
    };
    run_rounds(1, &alerts_exec, &mut exec, "poller-a", &hooks, &|| zero.clone()).await;
    assert_eq!(events_of(&log), vec!["beat", "beat"]);
    Ok(())
}


const HOUR_INTERVAL: &str = "interval_seconds: 3600";


const RETRY_STEPS: usize = 5;


#[tokio::test]
async fn an_unreached_round_waits_at_most_the_retry_cap_and_the_verdict_follows_the_statements() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let hour = parse_source_settings(&VALID_SETTINGS.replace("interval_seconds: 30", HOUR_INTERVAL), "source.yaml", load_time())?;
    let alerts_exec = source_exec(&source, &db);
    let record = Mutex::new(round_start());
    let verdict = StdCell::new(VerdictState::default());
    let mut refused = |_scope: &TenantScope, _statement: Statement| {
        let result: Result<Vec<Row>, StoreError> = Err(StoreError::NotFound);
        record_result(&mut lock(&record), StoreName::Pg, &result);
        ready(result)
    };
    let log = Mutex::new(Vec::new());
    let beat = || note(&log, "beat");
    let hooks = RoundHooks {
        now: poll_time,
        wait: instant,
        report: quiet,
        audit_purge: &|_counts| (),
        beat: &beat,
        dispatch: &no_dispatch,
        record: &record,
        verdict: &verdict,
    };
    run_rounds(1, &alerts_exec, &mut refused, "poller-a", &hooks, &|| hour.clone()).await;
    assert_eq!(verdict.get().verdict, unreached_only(StoreName::Pg));
    assert_eq!(verdict.get().changes, 1);
    assert_eq!(events_of(&log).len(), 1 + RETRY_STEPS);
    assert_eq!(u64::try_from(RETRY_STEPS)? * BEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS);
    let mut healthy = exec_for(&db);
    let mut noted = |scope: &TenantScope, statement: Statement| {
        let result = healthy(scope, statement).into_inner();
        record_result(&mut lock(&record), StoreName::Pg, &result);
        ready(result)
    };
    run_rounds(1, &alerts_exec, &mut noted, "poller-a", &hooks, &|| hour.clone()).await;
    assert_eq!(
        verdict.get(),
        VerdictState {
            verdict: Verdict::Reached,
            changes: TWO_CHANGES
        }
    );
    Ok(())
}


#[tokio::test]
async fn a_round_that_calls_no_store_keeps_the_previous_verdict() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let record = Mutex::new(round_start());
    let unreached = VerdictState {
        verdict: unreached_only(StoreName::Pg),
        changes: 1,
    };
    let verdict = StdCell::new(unreached);
    let hooks = RoundHooks {
        now: poll_time,
        wait: instant,
        report: quiet,
        audit_purge: &|_counts| (),
        beat: &|| (),
        dispatch: &no_dispatch,
        record: &record,
        verdict: &verdict,
    };
    run_rounds(1, &alerts_exec, &mut exec, "poller-a", &hooks, &|| settings.clone()).await;
    assert_eq!(verdict.get(), unreached);
    Ok(())
}


const TWO_CHANGES: u64 = 2;


#[tokio::test]
async fn a_reached_round_does_not_carry_into_the_next_round_on_the_same_record() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    let alerts_exec = source_exec(&source, &db);
    let record = Mutex::new(round_start());
    let verdict = StdCell::new(VerdictState::default());
    let hooks = RoundHooks {
        now: poll_time,
        wait: instant,
        report: quiet,
        audit_purge: &|_counts| (),
        beat: &|| (),
        dispatch: &no_dispatch,
        record: &record,
        verdict: &verdict,
    };
    let mut healthy = exec_for(&db);
    let mut noted = |scope: &TenantScope, statement: Statement| {
        let result = healthy(scope, statement).into_inner();
        record_result(&mut lock(&record), StoreName::Pg, &result);
        ready(result)
    };
    run_rounds(1, &alerts_exec, &mut noted, "poller-a", &hooks, &|| settings.clone()).await;
    assert_eq!(verdict.get().verdict, Verdict::Reached);
    let mut refused = |_scope: &TenantScope, _statement: Statement| {
        let result: Result<Vec<Row>, StoreError> = Err(StoreError::NotFound);
        record_result(&mut lock(&record), StoreName::Pg, &result);
        ready(result)
    };
    run_rounds(1, &alerts_exec, &mut refused, "poller-a", &hooks, &|| settings.clone()).await;
    assert_eq!(verdict.get().verdict, unreached_only(StoreName::Pg));
    Ok(())
}


const COLUMN_EVENT_IDS: usize = 8;


const COLUMN_ORIGINAL_BYTES: usize = 11;


const WIDE_PAGE: usize = 3;


const BAD_CELLS: [(usize, &str); 6] = [
    (3, "bogus"),
    (5, "-1"),
    (5, "99999999999999999999"),
    (10, "maybe"),
    (COLUMN_EVENT_IDS, "[1]"),
    (COLUMN_EVENT_IDS, "\"x\""),
];


fn tamper(source: &SourceDb, tenant: &str, name: &str, column: usize, value: &str) {
    lock(&source.tamper).insert(alert_id(tenant, "rule", &[name.to_owned()]), (column, value.to_owned()));
}


fn wide_settings() -> Result<SourceSettings, OncallError> {
    Ok(SourceSettings {
        max_per_poll: WIDE_PAGE,
        ..settings()?
    })
}


async fn bad_row_between_good(column: usize, value: &str) -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = wide_settings()?;
    add(&source, "acme", "e1", BASE_CREATED, "t");
    add(&source, "acme", "e2", BASE_CREATED + 1, "t");
    add(&source, "acme", "e3", BASE_CREATED + TWICE as u64, "t");
    tamper(&source, "acme", "e2", column, value);
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let counts = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?;
    assert_eq!((counts.opened, counts.unreadable), (CAP, 1));
    assert_eq!(count_for(&db, "acme"), CAP);
    assert!(visible(&source, &db, "acme").is_empty());
    assert_eq!(lock(&source.consumed).len(), 1);
    let again = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?;
    assert_eq!(again, TenantCounts::default());
    Ok(())
}


#[tokio::test]
async fn every_unreadable_column_is_refused_alone() -> TestResult {
    for (column, value) in BAD_CELLS {
        bad_row_between_good(column, value).await?;
    }
    Ok(())
}


#[tokio::test]
async fn an_event_list_that_is_an_object_is_refused_alone() -> TestResult {
    bad_row_between_good(COLUMN_EVENT_IDS, "{}").await
}


#[tokio::test]
async fn a_negative_original_size_is_refused_alone() -> TestResult {
    bad_row_between_good(COLUMN_ORIGINAL_BYTES, "-1").await
}


#[tokio::test]
async fn an_id_that_cannot_be_a_fingerprint_is_refused_alone() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = wide_settings()?;
    add(&source, "acme", "e1", BASE_CREATED, "t");
    let mut spaced = source_alert("acme", "e2", BASE_CREATED + 1, "t");
    spaced.id = "bad  id".to_owned();
    lock(&source.alerts).push(("acme".to_owned(), spaced));
    add(&source, "acme", "e3", BASE_CREATED + TWICE as u64, "t");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let counts = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?;
    assert_eq!((counts.opened, counts.unreadable), (CAP, 1));
    assert_eq!(lock(&source.consumed).clone(), vec![("acme".to_owned(), "bad  id".to_owned())]);
    assert!(visible(&source, &db, "acme").is_empty());
    Ok(())
}


#[tokio::test]
async fn a_page_of_bad_rows_is_drained_and_the_good_row_behind_is_paged_next_round() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "acme", "b1", BASE_CREATED, "t");
    add(&source, "acme", "b2", BASE_CREATED + 1, "t");
    add(&source, "acme", "good", BASE_CREATED + TWICE as u64, "t");
    tamper(&source, "acme", "b1", COLUMN_EVENT_IDS, "{}");
    tamper(&source, "acme", "b2", COLUMN_EVENT_IDS, "[1]");
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let first = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?;
    assert_eq!((first.opened, first.unreadable), (0, settings.max_per_poll));
    let second = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time()).await?;
    assert_eq!((second.opened, second.unreadable), (1, 0));
    Ok(())
}


async fn other_tenant_run(poison: bool) -> Result<(TenantCounts, Vec<(String, String)>, usize), Box<dyn std::error::Error>> {
    let source = SourceDb::default();
    let db = new_db();
    let settings = settings()?;
    add(&source, "acme", "a1", BASE_CREATED, "t");
    add(&source, "other", "o1", BASE_CREATED, "t");
    add(&source, "other", "o2", BASE_CREATED + 1, "t");
    if poison {
        tamper(&source, "acme", "a1", COLUMN_EVENT_IDS, "{}");
    }
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let round = poll_all(&alerts_exec, &mut exec, &settings, "poller-a", poll_time, &|| settings.clone()).await;
    let other = round
        .outcomes
        .iter()
        .find(|(name, _outcome)| name == "other")
        .and_then(|(_name, outcome)| outcome.as_ref().ok().copied())
        .ok_or("other tenant missing")?;
    let consumed = lock(&source.consumed).clone();
    Ok((other, consumed, count_for(&db, "other")))
}


#[tokio::test]
async fn a_poisoned_tenant_leaves_the_other_tenants_counts_unchanged() -> TestResult {
    let (clean, clean_consumed, clean_recorded) = other_tenant_run(false).await?;
    let (poisoned, consumed, recorded) = other_tenant_run(true).await?;
    assert_eq!(clean, poisoned);
    assert_eq!((clean_recorded, recorded), (CAP, CAP));
    assert!(clean_consumed.is_empty());
    assert!(consumed.iter().all(|(tenant, _id)| tenant == "acme"));
    assert_eq!(consumed.len(), 1);
    Ok(())
}


#[test]
fn the_consume_statement_is_the_one_row_delete_of_the_polled_tenant() -> TestResult {
    assert_eq!(CONSUME_SQL, "DELETE FROM alert_outbox WHERE tenant = $1 AND id = $2::text");
    assert!(!CONSUME_SQL.contains(';'));
    Ok(())
}


#[tokio::test]
async fn an_unmapped_severity_and_a_failing_consume_are_still_the_tenants_error() -> TestResult {
    let source = SourceDb::default();
    let db = new_db();
    add(&source, "acme", "e1", BASE_CREATED, "t");
    let unmapped = SourceSettings {
        severity_map: BTreeMap::new(),
        ..settings()?
    };
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    assert!(matches!(
        poll_tenant(&alerts_exec, &mut exec, &unmapped, "acme", poll_time()).await,
        Err(SourceError::Unmapped { .. })
    ));
    assert!(lock(&source.consumed).is_empty());
    tamper(&source, "acme", "e1", COLUMN_EVENT_IDS, "{}");
    *lock(&source.consume_fail) = true;
    assert!(matches!(
        poll_tenant(&alerts_exec, &mut exec, &settings()?, "acme", poll_time()).await,
        Err(SourceError::Alerts(_))
    ));
    assert_eq!(lock(&source.consumed).len(), 1);
    Ok(())
}


fn empty_row_exec(_scope: TenantScope, sql: &'static str, _params: Vec<String>) -> RowFuture<'static> {
    let rows = if sql == UNRECORDED_SQL {
        vec![Vec::new()]
    } else {
        vec![vec!["0".to_owned()]]
    };
    Box::pin(ready(Ok(rows)))
}


#[tokio::test]
async fn a_row_without_an_id_column_is_the_tenants_error() -> TestResult {
    let db = new_db();
    let mut exec = exec_for(&db);
    assert!(poll_tenant(&empty_row_exec, &mut exec, &settings()?, "acme", poll_time()).await.is_err());
    Ok(())
}


#[test]
fn only_an_alert_id_is_named_and_only_a_fingerprint_refusal_is_row_level() -> TestResult {
    let id = alert_id("acme", "rule", &["e".to_owned()]);
    assert_eq!(named_id(&id), id);
    assert_eq!(named_id("MARKER  x"), INVALID_ID_TEXT);
    let refused = row_level(Err(StoreError::InvalidFingerprint { max: 1 }.into()))?;
    assert!(refused.is_none());
    assert!(row_level(Err(StoreError::Conflict.into())).is_err());
    assert_eq!(row_level(Ok(TenantCounts::default()))?, Some(TenantCounts::default()));
    let more = TenantCounts {
        unreadable: TWICE,
        ..TenantCounts::default()
    };
    assert_eq!(add_counts(TenantCounts::default(), more).unreadable, TWICE);
    Ok(())
}


#[tokio::test]
async fn a_refused_row_is_named_by_count_and_id_only() -> TestResult {
    let named = refused_logs(false).await?;
    assert!(named.contains("acme") && named.contains("count 2"), "{named}");
    assert!(named.contains(&alert_id("acme", "rule", &["MARKER".to_owned()])), "{named}");
    assert!(!named.contains("MARKER"), "{named}");
    let unnamed = refused_logs(true).await?;
    assert!(unnamed.contains("count 2") && unnamed.contains("first id invalid"), "{unnamed}");
    assert!(!unnamed.contains("MARKER"), "{unnamed}");
    Ok(())
}


async fn refused_logs(spaced_first: bool) -> Result<String, Box<dyn std::error::Error>> {
    let source = SourceDb::default();
    let db = new_db();
    let settings = wide_settings()?;
    let mut spaced = source_alert("acme", "e2", BASE_CREATED, "t");
    spaced.id = "MARKER  x".to_owned();
    if spaced_first {
        lock(&source.alerts).push(("acme".to_owned(), spaced.clone()));
    }
    add(&source, "acme", "MARKER", BASE_CREATED + 1, "t");
    tamper(&source, "acme", "MARKER", COLUMN_EVENT_IDS, "\"MARKER\"");
    if !spaced_first {
        lock(&source.alerts).push((
            "acme".to_owned(),
            SourceAlert {
                created_micros: BASE_CREATED + TWICE as u64,
                ..spaced
            },
        ));
    }
    let capture = Capture(Arc::default());
    LazyLock::force(&ANCHOR);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer({
                let sink = capture.clone();
                move || sink.clone()
            })
            .finish(),
    );
    let alerts_exec = source_exec(&source, &db);
    let mut exec = exec_for(&db);
    let counts = poll_tenant(&alerts_exec, &mut exec, &settings, "acme", poll_time())
        .with_subscriber(dispatch)
        .await?;
    assert_eq!(counts.unreadable, CAP);
    let bytes = capture.0.lock().map_err(|error| error.to_string())?.clone();
    Ok(String::from_utf8(bytes)?)
}


#[test]
fn the_plan_pinned_statements_keep_their_exact_text() -> TestResult {
    assert_eq!(
        UNRECORDED_SQL,
        "SELECT a.id, a.rule_id, a.rule_title, a.severity, a.event_time, a.created::text, COALESCE(a.host_name, ''), \
    COALESCE(a.user_name, ''), a.event_ids::text, a.summary, a.summary_truncated::text, a.summary_original_bytes::text \
    FROM alert_outbox o CROSS JOIN LATERAL (SELECT * FROM alerts al WHERE al.tenant = o.tenant AND al.id = o.id LIMIT 1) a \
    WHERE o.tenant = $1 AND o.queued_at + interval '0 seconds' >= LEAST($3::text::timestamptz, now()) ORDER BY o.seq LIMIT $2::text::bigint"
    );
    assert_eq!(
        SKIP_SQL,
        "WITH gone AS (DELETE FROM alert_outbox WHERE ctid = ANY(ARRAY(SELECT ctid FROM alert_outbox \
    WHERE tenant = $1 AND queued_at < LEAST($2::text::timestamptz, now()) ORDER BY queued_at LIMIT $3::text::bigint)) RETURNING 1) \
    SELECT count(*)::text FROM gone"
    );
    assert!(!UNRECORDED_SQL.contains("JOIN alerts a ON") && !SKIP_SQL.contains("id IN ("));
    Ok(())
}
