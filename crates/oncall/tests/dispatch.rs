#[path = "common/capture.rs"]
mod capture;
#[path = "outage/closed.rs"]
mod closed;
#[path = "outage/line.rs"]
mod line;
#[path = "common/localhost.rs"]
mod localhost;
#[path = "outage/peer.rs"]
mod peer;
#[path = "outage/types.rs"]
mod peer_types;
#[path = "common/sink.rs"]
mod sink;
#[path = "outage/state.rs"]
mod state;
#[path = "outage/turns.rs"]
mod turns;
#[path = "common/types.rs"]
mod types;


use alert_meanings::model::{EventTime, Language, Meanings};
use alerts::model::Severity;
use capture::{Capture, ANCHOR};
use chrono::{DateTime, TimeDelta, Utc};
use core_audit::error::AuditError;
use core_audit::model::NewEntry;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use localhost::test_pki;
use oncall::alert::{Cell, Param, Statement};
use oncall::alert_source::{SourceSettings, LEASE_SQL};
#[cfg(unix)]
use oncall::dispatch::read_channel;
use oncall::dispatch::{
    attempt, cause_of, counts_line, dispatch_round, due_of_row, gave_up_entry, is_one_name, load_channels, validate_notify, Attempt, Cause,
    DispatchContext, DispatchCounts, NotifySettings, CLOSED_SQL, DUE_NEWEST_SQL, DUE_SQL, GAVE_UP_ACTION, LATE_SQL, PLATFORM_ACTOR, START_SQL,
};
use oncall::error::{StoreError, TransportError, TransportKind};
use oncall::limits::{MAX_ATTEMPTS_CAP, MAX_NOTIFY_CHANNELS, MAX_PER_ROUND_CAP, MAX_SEND_NAMES};
use oncall::model::{AlertNotice, Channel, ChannelKind, Message, Wording};
use oncall::outage::Absence;
use oncall::settings::TransportSettings;
use oncall::store::NOTIFY_SQL;
use oncall::types::{AppendFn, DispatchMemory, Row, SendFn};
use sink::spawn_sink;
use std::cell::{Cell as StdCell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::future::{ready, Ready};
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
use std::sync::{Arc, LazyLock};
use tempfile::tempdir;
use tracing::Dispatch;
use types::TestResult;


static SUBSCRIBER: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(std::io::sink).finish()).is_ok());


const SECOND: i64 = 2;


const TWO: usize = 2;


const SEVEN: i64 = 7;


const SIX: usize = 6;


const HOLDER: &str = "poller-a";


const TIMEOUT_MILLIS: u64 = 1_000;


const INTERVAL_SECONDS: u64 = 10;


const ROUND_BUDGET: usize = 5;


const ATTEMPTS: usize = 2;


const MANY: i64 = 25;


const FIRST_PAGE_ID: i64 = 100;


const FOUR: usize = 4;


const FIVE: usize = 5;


const EIGHT: usize = 8;


const OVER_BUDGET: usize = 11;


const SMALL_BUDGET: usize = 1;


const THREE: usize = 3;


const STATUS_OK: u16 = 204;


#[cfg(unix)]
const OVERSIZE: usize = 300_000;


const NEGATIVE: i64 = -1;


/// The id of the row of `alerts` of every stored alert that has one.
const SOURCE_ID: &str = "00000000000000000000000000000000000000000000000000000000000000ff";


static NO_TABLE: Meanings = Meanings { entries: Vec::new() };


const ENGLISH: Wording<'static> = Wording {
    language: Language::English,
    meanings: &NO_TABLE,
    public_url: None,
};


/// 2026-12-24 10:09 UTC.
const OPENED_MICROS: i64 = 1_798_106_940_000_000;


#[derive(Clone)]
struct StoredAlert {
    tenant: &'static str,
    id: i64,
    severity: &'static str,
    title: String,
    resolved: bool,
    unreadable: bool,
    opened: DateTime<Utc>,
    event: &'static str,
    created: i64,
    triage: Option<(&'static str, &'static str, DateTime<Utc>)>,
    raised: Option<(&'static str, &'static str)>,
}


struct Note {
    alert: i64,
    channel: String,
    outcome: String,
    at: DateTime<Utc>,
}


#[derive(Default)]
struct Db {
    alerts: Vec<StoredAlert>,
    notes: Vec<Note>,
    lease_lost: bool,
    fail_notify: bool,
    fail_due: bool,
    negative_failed: bool,
    fail_late: bool,
    negative_late: bool,
    fail_start: bool,
    fail_closed: bool,
    negative_closed: bool,
    leases: Option<usize>,
    events: Vec<&'static str>,
}


/// Opened at the end of time: never late, so a test about something else sees no line about late alerts.
fn alert(id: i64, severity: &'static str, title: &str) -> StoredAlert {
    StoredAlert {
        tenant: "acme",
        id,
        severity,
        title: title.to_owned(),
        resolved: false,
        unreadable: false,
        opened: DateTime::<Utc>::MAX_UTC,
        event: "",
        created: 0,
        triage: None,
        raised: None,
    }
}


fn count_notes(db: &Db, alert_id: i64, channel: &str, outcome: &str) -> i64 {
    db.notes
        .iter()
        .filter(|note| note.alert == alert_id && note.channel == channel && note.outcome == outcome)
        .count() as i64
}


fn text_param(statement: &Statement, index: usize) -> String {
    match statement.params.get(index) {
        Some(Param::Text(text)) => text.clone(),
        _ => String::new(),
    }
}


fn int_param(statement: &Statement, index: usize) -> i64 {
    match statement.params.get(index) {
        Some(Param::Int(value)) => *value,
        _ => 0,
    }
}


fn time_param(statement: &Statement, index: usize) -> DateTime<Utc> {
    match statement.params.get(index) {
        Some(Param::Time(Some(value))) => *value,
        _ => DateTime::<Utc>::MIN_UTC,
    }
}


fn is_closed(stored: &StoredAlert) -> bool {
    stored
        .triage
        .is_some_and(|(status, _actor, _at)| ["closed", "false_positive"].contains(&status))
        && platform_close(stored).is_none()
}


/// When the platform itself closed the alert, as the statements read it.
fn platform_close(stored: &StoredAlert) -> Option<DateTime<Utc>> {
    stored
        .triage
        .filter(|(status, actor, _at)| (*status, *actor) == ("closed", PLATFORM_ACTOR))
        .map(|(_status, _actor, at)| at)
}


/// The conditions that every read of the due alerts shares.
fn is_due(db: &Db, scope: &TenantScope, statement: &Statement, stored: &StoredAlert) -> bool {
    is_unsent(db, scope, statement, stored) && !is_closed(stored)
}


fn closed_row(db: &Db, scope: &TenantScope, statement: &Statement) -> Row {
    let since = int_param(statement, P_BOUND);
    let limit = usize::try_from(int_param(statement, 0)).unwrap_or(0);
    let count = db
        .alerts
        .iter()
        .filter(|stored| is_unsent(db, scope, statement, stored) && is_closed(stored))
        .filter(|stored| stored.triage.is_some_and(|(_status, _actor, at)| at.timestamp_micros() >= since))
        .take(limit)
        .count();
    vec![Cell::Int(count as i64)]
}


fn is_unsent(db: &Db, scope: &TenantScope, statement: &Statement, stored: &StoredAlert) -> bool {
    let names: Vec<String> = serde_json::from_str(&text_param(statement, P_NAMES)).unwrap_or_else(|_bad| Vec::new());
    let channel = text_param(statement, P_CHANNEL);
    stored.tenant == tenant_of(scope)
        && !stored.resolved
        && names.iter().any(|name| name == stored.severity)
        && count_notes(db, stored.id, &channel, "sent") == 0
        && count_notes(db, stored.id, &channel, "failed") < int_param(statement, P_ATTEMPTS)
}


fn late_row(db: &Db, scope: &TenantScope, statement: &Statement) -> Row {
    let bound = time_param(statement, P_BOUND);
    let limit = usize::try_from(int_param(statement, 0)).unwrap_or(0);
    let late: Vec<DateTime<Utc>> = db
        .alerts
        .iter()
        .filter(|stored| stored.opened <= bound && is_due(db, scope, statement, stored))
        .map(|stored| stored.opened)
        .take(limit)
        .collect();
    vec![Cell::Int(late.len() as i64), Cell::Time(late.iter().min().copied())]
}


fn start_row(db: &Db, scope: &TenantScope, statement: &Statement) -> Row {
    let channel = text_param(statement, P_CHANNEL);
    let last = db.notes.iter().rfind(|note| note.channel == channel && note.outcome == "sent");
    let oldest = db.alerts.iter().find(|stored| is_due(db, scope, statement, stored));
    vec![Cell::Time(last.map(|note| note.at)), Cell::Time(oldest.map(|stored| stored.opened))]
}


fn due_rows(db: &Db, scope: &TenantScope, statement: &Statement) -> Vec<Row> {
    let channel = text_param(statement, P_CHANNEL);
    let limit = usize::try_from(int_param(statement, 0)).unwrap_or(0);
    let picked: Vec<i64> = serde_json::from_str(&text_param(statement, P_PICKED)).unwrap_or_else(|_bad| Vec::new());
    let only = int_param(statement, P_ONLY) == 1;
    let ids = int_param(statement, P_AFTER).saturating_add(1)..=int_param(statement, P_UP_TO);
    let mut ordered: Vec<&StoredAlert> = db.alerts.iter().collect();
    if statement.sql == DUE_NEWEST_SQL {
        ordered.reverse();
    }
    ordered
        .into_iter()
        .filter(|stored| ids.contains(&stored.id))
        .filter(|stored| picked.contains(&stored.id) == only)
        .filter(|stored| is_due(db, scope, statement, stored))
        .take(limit)
        .map(|stored| {
            let failed = if db.negative_failed {
                NEGATIVE
            } else {
                count_notes(db, stored.id, &channel, "failed")
            };
            vec![
                Cell::Int(stored.id),
                if stored.unreadable {
                    Cell::Unreadable
                } else {
                    Cell::Text(stored.severity.to_owned())
                },
                Cell::Text(stored.title.clone()),
                Cell::Text(String::new()),
                Cell::Text("root".to_owned()),
                Cell::Int(failed),
                Cell::Time(Some(stored.opened)),
                Cell::Text(stored.event.to_owned()),
                Cell::Int(stored.created),
                Cell::Int(platform_close(stored).map_or(0, |at| at.timestamp_micros())),
                Cell::Text(stored.raised.map_or_else(String::new, |_row| SOURCE_ID.to_owned())),
                Cell::Text(stored.raised.map_or("", |(rule, _level)| rule).to_owned()),
                Cell::Text(stored.raised.map_or("", |(_rule, level)| level).to_owned()),
            ]
        })
        .collect()
}


const THREE_INDEX: usize = 3;


const P_CHANNEL: usize = 1;


const P_ATTEMPTS: usize = 2;


const P_NAMES: usize = 3;


const P_PICKED: usize = 4;


const P_ONLY: usize = 5;


const P_AFTER: usize = 6;


const P_UP_TO: usize = 7;


const P_OUTCOME: usize = 2;


const P_AT: usize = 4;


const P_BOUND: usize = 4;


fn answer(db: &mut Db, scope: &TenantScope, statement: &Statement) -> Result<Vec<Row>, StoreError> {
    if statement.sql == LEASE_SQL {
        db.events.push("lease");
        let taken = db.events.iter().filter(|event| **event == "lease").count();
        Ok(if db.lease_lost || db.leases.is_some_and(|granted| taken > granted) {
            Vec::new()
        } else {
            vec![vec![Cell::Bool(true)]]
        })
    } else if statement.sql == DUE_SQL || statement.sql == DUE_NEWEST_SQL {
        db.events.push("due");
        if db.fail_due {
            Err(StoreError::NotFound)
        } else {
            Ok(due_rows(db, scope, statement))
        }
    } else if statement.sql == LATE_SQL {
        db.events.push("late");
        if db.fail_late {
            Err(StoreError::NotFound)
        } else if db.negative_late {
            Ok(vec![vec![Cell::Int(NEGATIVE), Cell::Time(None)]])
        } else {
            Ok(vec![late_row(db, scope, statement)])
        }
    } else if statement.sql == CLOSED_SQL {
        db.events.push("closed");
        if db.fail_closed {
            Err(StoreError::NotFound)
        } else if db.negative_closed {
            Ok(vec![vec![Cell::Int(NEGATIVE)]])
        } else {
            Ok(vec![closed_row(db, scope, statement)])
        }
    } else if statement.sql == START_SQL {
        db.events.push("start");
        if db.fail_start {
            Err(StoreError::NotFound)
        } else {
            Ok(vec![start_row(db, scope, statement)])
        }
    } else if statement.sql == NOTIFY_SQL {
        db.events.push("notify");
        if db.fail_notify {
            Err(StoreError::NotFound)
        } else {
            db.notes.push(Note {
                alert: int_param(statement, 0),
                channel: text_param(statement, P_CHANNEL),
                outcome: text_param(statement, P_OUTCOME),
                at: time_param(statement, P_AT),
            });
            Ok(vec![vec![Cell::Int(db.notes.len() as i64)]])
        }
    } else {
        Err(StoreError::NotFound)
    }
}


fn exec_for(db: &RefCell<Db>) -> impl FnMut(&TenantScope, Statement) -> Ready<Result<Vec<Row>, StoreError>> + '_ {
    move |scope: &TenantScope, statement: Statement| ready(answer(&mut db.borrow_mut(), scope, &statement))
}


fn ok_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Ok(())
}


fn fail_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Status)
}


fn limited_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::RateLimited)
}


fn timeout_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Request(TransportKind::Timeout))
}


fn unwinding_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    std::panic::resume_unwind(Box::new("the send unwound"))
}


fn real_send(transport: &TransportSettings, channel: &Channel, message: &Message) -> Result<(), TransportError> {
    oncall::transport::send_one(transport, channel, message)
}


fn source() -> SourceSettings {
    SourceSettings {
        tenants: vec!["acme".to_owned(), "beta".to_owned()],
        max_per_poll: ROUND_BUDGET,
        interval_seconds: INTERVAL_SECONDS,
        severity_map: ["informational", "low", "medium", "high", "critical"]
            .into_iter()
            .zip(["info", "info", "ticket", "page", "page-now"])
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
        added_at: BTreeMap::new(),
    }
}


fn transport(ca_file: Option<String>) -> TransportSettings {
    TransportSettings {
        timeout_millis: TIMEOUT_MILLIS,
        ca_file,
        secret_dirs: BTreeMap::new(),
        smtp: None,
    }
}


fn settings(dir: &Path, files: &[&str]) -> NotifySettings {
    NotifySettings {
        enabled: true,
        channels_dir: dir.to_path_buf(),
        channels: files.iter().map(|file| (*file).to_owned()).collect(),
        send_names: vec!["page".to_owned(), "page-now".to_owned()],
        max_per_round: ROUND_BUDGET,
        max_attempts: ATTEMPTS,
        transport: transport(None),
    }
}


fn write_channel(dir: &Path, file: &str, name: &str, tenant: &str, kind: &str, port: u16) -> TestResult {
    fs::write(
        dir.join(file),
        format!("name: {name}\ntenant: {tenant}\nkind: {kind}\ntarget: https://localhost:{port}/hook\n"),
    )?;
    Ok(())
}


struct Run {
    notify: NotifySettings,
    send: SendFn,
}


async fn round_with(db: &RefCell<Db>, run: &Run, enabled: &dyn Fn() -> bool, audit: AppendFn<'_>) -> DispatchCounts {
    let source = source();
    let context = DispatchContext {
        notify: &run.notify,
        source: &source,
        wording: ENGLISH,
        holder: HOLDER,
        send: run.send,
        now: &Utc::now,
        rounds: &StdCell::new(0),
        memory: &RefCell::new(DispatchMemory::new()),
        still_enabled: enabled,
        explain: false,
        audit,
    };
    let mut exec = exec_for(db);
    dispatch_round(&mut exec, &context).await
}


async fn round(db: &RefCell<Db>, run: &Run) -> DispatchCounts {
    round_with(db, run, &|| true, &|_entry| Ok(())).await
}


fn one_channel(send: SendFn) -> Result<(tempfile::TempDir, Run), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    write_channel(dir.path(), "discord.yaml", "pager", "acme", "webhook", 1)?;
    let notify = settings(dir.path(), &["discord.yaml"]);
    Ok((dir, Run { notify, send }))
}


fn db_with(alerts: Vec<StoredAlert>) -> RefCell<Db> {
    RefCell::new(Db { alerts, ..Db::default() })
}


#[tokio::test]
async fn an_alert_is_sent_once_and_a_second_round_or_a_restart_sends_nothing() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(ok_send)?;
    let db = db_with(vec![alert(1, "page", "disk"), alert(SECOND, "page-now", "cpu")]);
    let first = round(&db, &run).await;
    assert_eq!((first.sent, first.failed), (TWO, 0));
    let second = round(&db, &run).await;
    assert_eq!(second, DispatchCounts::default());
    assert_eq!(db.borrow().notes.len(), TWO);
    assert_eq!(db.borrow().events.first(), Some(&"due"));
    Ok(())
}


#[tokio::test]
async fn low_severity_alerts_never_fill_the_page_of_a_paging_alert() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(ok_send)?;
    let mut alerts: Vec<StoredAlert> = (1..=MANY).map(|id| alert(id, "info", "noise")).collect();
    alerts.push(alert(FIRST_PAGE_ID, "page", "real"));
    alerts.push(alert(FIRST_PAGE_ID + 1, "ticket", "ticket"));
    let db = db_with(alerts);
    let counts = round(&db, &run).await;
    assert_eq!(counts.sent, 1);
    assert_eq!(db.borrow().notes.iter().map(|note| note.alert).collect::<Vec<_>>(), vec![FIRST_PAGE_ID]);
    Ok(())
}


#[tokio::test]
async fn a_failing_channel_is_retried_once_then_given_up_with_one_audit_entry() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(fail_send)?;
    let db = db_with(vec![alert(1, "page", "disk")]);
    let entries: RefCell<Vec<NewEntry>> = RefCell::new(Vec::new());
    let audit = |entry: NewEntry| {
        entries.borrow_mut().push(entry);
        Ok(())
    };
    let first = round_with(&db, &run, &|| true, &audit).await;
    assert_eq!((first.failed, first.gave_up), (1, 0));
    let second = round_with(&db, &run, &|| true, &audit).await;
    assert_eq!((second.failed, second.gave_up), (1, 1));
    let third = round_with(&db, &run, &|| true, &audit).await;
    assert_eq!(third, DispatchCounts::default());
    let held = entries.borrow();
    assert_eq!(held.len(), 1);
    let entry = held.first().ok_or("no entry")?;
    assert_eq!(entry.action, GAVE_UP_ACTION);
    assert_eq!(entry.parameters.get("channel").map(String::as_str), Some("discord.yaml"));
    assert_eq!(entry.parameters.get("alert").map(String::as_str), Some("1"));
    assert!(!format!("{:?}", entry.parameters).contains("disk"));
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_never_stops_the_dispatch() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(fail_send)?;
    let db = db_with(vec![alert(1, "page", "disk")]);
    let audit = |_entry: NewEntry| Err(AuditError::Io(std::io::Error::other("closed")));
    round_with(&db, &run, &|| true, &audit).await;
    let second = round_with(&db, &run, &|| true, &audit).await;
    assert_eq!(second.gave_up, 1);
    Ok(())
}


#[tokio::test]
async fn a_channel_added_later_gets_the_old_alerts_bounded_by_the_round_budget() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "first", "acme", "webhook", 1)?;
    write_channel(dir.path(), "b.yaml", "second", "acme", "webhook", 1)?;
    let db = db_with((1..=MANY).map(|id| alert(id, "page", "disk")).collect());
    let alone = Run {
        notify: settings(dir.path(), &["a.yaml"]),
        send: ok_send,
    };
    for _round in 0..=(MANY as usize / ROUND_BUDGET) {
        round(&db, &alone).await;
    }
    assert_eq!(db.borrow().notes.len(), MANY as usize);
    let both = Run {
        notify: settings(dir.path(), &["a.yaml", "b.yaml"]),
        send: ok_send,
    };
    let counts = round(&db, &both).await;
    assert_eq!(counts.sent, ROUND_BUDGET);
    assert_eq!(db.borrow().notes.iter().filter(|note| note.channel == "second").count(), ROUND_BUDGET);
    Ok(())
}


#[tokio::test]
async fn a_rate_limit_writes_no_row_stops_the_channel_and_never_gives_up() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "first", "acme", "webhook", 1)?;
    let db = db_with((1..=THREE as i64).map(|id| alert(id, "page", "disk")).collect());
    let limited = Run {
        notify: settings(dir.path(), &["a.yaml"]),
        send: limited_send,
    };
    for _round in 0..=ATTEMPTS * THREE {
        let counts = round(&db, &limited).await;
        assert_eq!((counts.rate_limited, counts.sent, counts.failed, counts.gave_up), (1, 0, 0, 0));
    }
    assert!(db.borrow().notes.is_empty());
    let open = Run {
        notify: settings(dir.path(), &["a.yaml"]),
        send: ok_send,
    };
    assert_eq!(round(&db, &open).await.sent, THREE);
    assert_eq!(round(&db, &open).await, DispatchCounts::default());
    Ok(())
}


#[tokio::test]
async fn a_send_that_unwinds_is_one_failed_attempt() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(unwinding_send)?;
    let db = db_with(vec![alert(1, "page", "disk")]);
    let counts = round(&db, &run).await;
    assert_eq!((counts.failed, counts.sent), (1, 0));
    assert_eq!(db.borrow().notes.first().map(|note| note.outcome.as_str()), Some("failed"));
    Ok(())
}


#[tokio::test]
async fn a_lost_lease_stops_the_dispatch_before_any_send() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(ok_send)?;
    let db = db_with(vec![alert(1, "page", "disk")]);
    db.borrow_mut().lease_lost = true;
    let counts = round(&db, &run).await;
    assert_eq!(counts, DispatchCounts::default());
    assert!(db.borrow().notes.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_switch_turned_off_during_the_round_starts_no_new_send() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(ok_send)?;
    let db = db_with(vec![alert(1, "page", "a"), alert(SECOND, "page", "b")]);
    let calls = StdCell::new(0);
    let enabled = || {
        calls.set(calls.get() + 1);
        calls.get() == 1
    };
    let counts = round_with(&db, &run, &enabled, &|_entry| Ok(())).await;
    assert_eq!(counts.sent, 1);
    Ok(())
}


#[tokio::test]
async fn a_failed_ledger_write_leaves_the_others_and_a_failed_read_stops_the_round() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "first", "acme", "webhook", 1)?;
    write_channel(dir.path(), "b.yaml", "second", "acme", "webhook", 1)?;
    let run = Run {
        notify: settings(dir.path(), &["a.yaml", "b.yaml"]),
        send: ok_send,
    };
    let db = db_with(vec![alert(1, "page", "a"), alert(SECOND, "page", "b")]);
    db.borrow_mut().fail_notify = true;
    let counts = round(&db, &run).await;
    assert_eq!(counts.sent, 0);
    assert_eq!(db.borrow().events.iter().filter(|event| **event == "notify").count(), FOUR);
    let unread = db_with(vec![alert(1, "page", "a")]);
    unread.borrow_mut().fail_due = true;
    assert_eq!(round(&unread, &run).await, DispatchCounts::default());
    assert_eq!(unread.borrow().events.iter().filter(|event| **event == "due").count(), 1);
    Ok(())
}


#[tokio::test]
async fn a_lost_lease_is_asked_for_once_and_no_channel_sends() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "first", "acme", "webhook", 1)?;
    write_channel(dir.path(), "b.yaml", "second", "acme", "webhook", 1)?;
    let run = Run {
        notify: settings(dir.path(), &["a.yaml", "b.yaml"]),
        send: ok_send,
    };
    let db = db_with(vec![alert(1, "page", "a")]);
    db.borrow_mut().lease_lost = true;
    assert_eq!(round(&db, &run).await, DispatchCounts::default());
    assert_eq!(db.borrow().events, ["due", "due", "lease"]);
    Ok(())
}


#[tokio::test]
async fn the_budget_counts_sends_across_channels() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "first", "acme", "webhook", 1)?;
    write_channel(dir.path(), "b.yaml", "second", "acme", "webhook", 1)?;
    let mut notify = settings(dir.path(), &["a.yaml", "b.yaml"]);
    notify.max_per_round = SMALL_BUDGET;
    let run = Run { notify, send: ok_send };
    let db = db_with(vec![alert(1, "page", "a"), alert(SECOND, "page", "b")]);
    assert_eq!(round(&db, &run).await.sent, 1);
    assert_eq!(db.borrow().events.iter().filter(|event| **event == "due").count(), TWO);
    Ok(())
}


#[tokio::test]
async fn an_unreadable_row_is_counted_alone_and_the_others_are_sent() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(ok_send)?;
    let mut bad = alert(1, "page", "bad");
    bad.unreadable = true;
    let db = db_with(vec![bad, alert(SECOND, "page", "good")]);
    let counts = round(&db, &run).await;
    assert_eq!((counts.unreadable, counts.sent), (1, 1));
    let negative = db_with(vec![alert(1, "page", "a")]);
    negative.borrow_mut().negative_failed = true;
    assert_eq!(round(&negative, &run).await.unreadable, 1);
    Ok(())
}


#[tokio::test]
async fn an_alert_of_another_tenant_is_never_sent_on_this_tenants_channel() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(ok_send)?;
    let mut foreign = alert(1, "page", "other");
    foreign.tenant = "beta";
    let db = db_with(vec![foreign]);
    assert_eq!(round(&db, &run).await, DispatchCounts::default());
    Ok(())
}


#[tokio::test]
async fn a_resolved_alert_is_not_due() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(ok_send)?;
    let mut done = alert(1, "page", "done");
    done.resolved = true;
    assert_eq!(round(&db_with(vec![done]), &run).await, DispatchCounts::default());
    Ok(())
}


#[tokio::test]
async fn a_hostile_title_reaches_the_receiver_escaped_and_the_ledger_follows_the_send() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let pki = test_pki()?;
    let receiver = spawn_sink(pki.server_config.clone(), vec![(STATUS_OK, String::new())])?;
    let dir = tempdir()?;
    write_channel(dir.path(), "slack.yaml", "pager", "acme", "slack", receiver.port)?;
    let ca = dir.path().join("ca.pem");
    fs::write(&ca, &pki.ca_pem)?;
    let mut notify = settings(dir.path(), &["slack.yaml"]);
    notify.transport = transport(Some(ca.display().to_string()));
    let run = Run { notify, send: real_send };
    let db = db_with(vec![alert(1, "page", "<!channel> @everyone <https://evil|x>")]);
    let counts = round(&db, &run).await;
    assert_eq!(counts.sent, 1);
    let seen = receiver.seen.join().map_err(|_panic| "stub panicked")??;
    let body = &seen.first().ok_or("nothing received")?.body;
    assert!(
        body.contains("&lt;!channel&gt;") && !body.contains("<!channel>") && !body.contains("<https"),
        "{body}"
    );
    assert_eq!(db.borrow().events, vec!["due", "lease", "start", "notify"]);
    Ok(())
}


#[test]
fn the_causes_and_attempts_follow_the_transport_error() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    assert_eq!(cause_of(&TransportError::RateLimited), Cause::RateLimited);
    assert_eq!(cause_of(&TransportError::Status), Cause::Refused);
    let channel = Channel {
        name: "pager".to_owned(),
        tenant: "acme".to_owned(),
        kind: ChannelKind::Webhook,
        target: "https://localhost/hook".to_owned(),
        secret_file: None,
    };
    let notice = AlertNotice {
        tenant: "acme".to_owned(),
        name: "disk".to_owned(),
        ..AlertNotice::default()
    };
    let outcome = |send: SendFn| attempt(send, &transport(None), &channel, &notice);
    assert_eq!(outcome(ok_send), Attempt::Sent);
    assert_eq!(outcome(limited_send), Attempt::RateLimited);
    let (absent, quiet) = capturing(|| outcome(timeout_send));
    assert_eq!((absent, quiet.as_str()), (Attempt::Away(Absence::Unanswered), ""));
    assert!(capturing(|| outcome(fail_send)).1.contains("notification failed"));
    assert!(matches!(outcome(fail_send), Attempt::Failed(_)));
    let foreign = AlertNotice {
        tenant: "beta".to_owned(),
        ..notice
    };
    assert!(matches!(attempt(ok_send, &transport(None), &channel, &foreign), Attempt::Failed(_)));
    Ok(())
}


#[test]
fn a_due_row_needs_every_column_and_a_non_negative_count() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let full: Row = vec![
        Cell::Int(1),
        Cell::Text("page".to_owned()),
        Cell::Text("t".to_owned()),
        Cell::Text("h".to_owned()),
        Cell::Text(String::new()),
        Cell::Int(1),
        Cell::Time(Some(DateTime::<Utc>::MIN_UTC)),
        Cell::Text("2026-12-24T10:02:00Z".to_owned()),
        Cell::Int(OPENED_MICROS),
        Cell::Int(OPENED_MICROS),
        Cell::Text(SOURCE_ID.to_owned()),
        Cell::Text("vuln.kev".to_owned()),
        Cell::Text("critical".to_owned()),
    ];
    let due = due_of_row(&full)?;
    assert_eq!(
        (due.alert, due.failed, due.details.host.as_deref(), due.details.user),
        (1, 1, Some("h"), None)
    );
    let event = DateTime::from_timestamp_micros(OPENED_MICROS).ok_or("no time")? - TimeDelta::minutes(SEVEN);
    assert_eq!(due.time.event, EventTime::At(event));
    assert_eq!(due.time.seen, DateTime::from_timestamp_micros(OPENED_MICROS));
    assert_eq!(due.time.back, DateTime::from_timestamp_micros(OPENED_MICROS));
    let row = due.raised.ok_or("no row")?;
    assert_eq!(
        (row.id.as_str(), row.rule.as_str(), row.level),
        (SOURCE_ID, "vuln.kev", Some(Severity::Critical))
    );
    assert!(due_of_row(&full.iter().take(THREE_INDEX).cloned().collect()).is_err());
    (0..full.len()).for_each(|column| {
        let mut broken = full.clone();
        broken
            .iter_mut()
            .enumerate()
            .filter(|(index, _cell)| *index == column)
            .for_each(|(_index, cell)| *cell = Cell::Unreadable);
        assert!(due_of_row(&broken).is_err(), "column {column}");
    });
    for (column, cell) in [(FIVE, Cell::Int(NEGATIVE)), (SIX, Cell::Time(None))] {
        let mut wrong = full.clone();
        *wrong.get_mut(column).ok_or("no column")? = cell;
        assert!(due_of_row(&wrong).is_err(), "column {column}");
    }
    Ok(())
}


#[test]
fn the_give_up_entry_names_the_file_and_the_alert_only() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let entry = gave_up_entry("acme", "discord.yaml", SEVEN);
    assert_eq!((entry.tenant.as_str(), entry.target.as_str()), ("acme", "7"));
    assert_eq!(entry.parameters.len(), TWO);
    Ok(())
}


#[test]
fn the_due_statement_is_tenant_scoped_filters_severity_before_the_limit_and_uses_the_ledger() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    assert!(DUE_SQL.contains("WHERE a.tenant = $1") && DUE_SQL.contains("n.tenant = a.tenant AND n.alert = a.id AND n.channel = $3::text"));
    let severity = DUE_SQL.find("d.severity = ANY").ok_or("no severity filter")?;
    let limit = DUE_SQL.find("LIMIT $2").ok_or("no limit")?;
    assert!(severity < limit);
    assert!(!DUE_SQL.contains("UPDATE") && !DUE_SQL.contains("DELETE"));
    assert!(DUE_SQL.contains("AND (a.id = ANY(ARRAY(SELECT jsonb_array_elements_text($6::text::jsonb)::bigint))) = ($7::bigint = 1)"));
    assert!(DUE_SQL.contains("AND l.sent = 0 AND l.failed < $4::bigint"));
    assert!(DUE_SQL.ends_with("AND a.id > $8::bigint AND a.id <= $9::bigint ORDER BY a.id LIMIT $2::bigint"));
    let event =
        " LEFT JOIN LATERAL (SELECT s.id, s.rule_id, s.severity, s.event_time, s.created FROM alerts s WHERE s.tenant = a.tenant AND s.id = d.source_alert LIMIT 1) s ON true";
    assert_eq!(DUE_SQL.matches(event).count(), 1);
    let platform = "(t.status = 'closed' AND t.actor = 'metric-alerts')";
    assert_eq!(PLATFORM_ACTOR, "metric-alerts");
    let key = "FROM alert_triage t WHERE t.tenant = a.tenant AND t.alert_id = d.source_alert";
    assert!(DUE_SQL.contains(&format!(
        "a.opened_at, left(COALESCE(s.event_time, ''), 65), COALESCE(s.created, 0), \
         COALESCE((SELECT t.updated_at {key} AND {platform}), 0), COALESCE(s.id, ''), COALESCE(s.rule_id, ''), COALESCE(s.severity, '') \
         FROM oncall_alerts a"
    )));
    let plain = DUE_SQL.replace(event, "");
    let start = plain.find("FROM oncall_alerts a").ok_or("no table")?;
    let end = plain.find(" AND (a.id = ANY").ok_or("no list of held alerts")?;
    let shared = plain.get(start..end).ok_or("no shared text")?;
    let state = format!("{key} AND l.sent = 0");
    let open = format!(" AND COALESCE((SELECT t.status {state} AND NOT {platform}), '') NOT IN ('closed', 'false_positive')");
    let unsent = shared.strip_suffix(open.as_str()).ok_or("the closed alerts are not left out")?;
    assert_eq!(
        CLOSED_SQL,
        format!(
            "SELECT count(*) FROM (SELECT a.id {unsent} AND (SELECT t.updated_at {state} \
             AND t.status IN ('closed', 'false_positive') AND NOT {platform}) >= $6::bigint LIMIT $2::bigint) closed"
        )
    );
    assert!(LATE_SQL.ends_with(&format!(
        "(SELECT a.opened_at {shared} AND a.opened_at <= $6::timestamptz LIMIT $2::bigint) late"
    )));
    assert!(START_SQL.ends_with(&format!("(SELECT a.opened_at {shared} ORDER BY a.id LIMIT $2::bigint)")));
    assert!(START_SQL.contains("WHERE s.tenant = $1 AND s.channel = $3::text AND s.outcome = 'sent' ORDER BY s.seq DESC LIMIT $2::bigint"));
    assert_eq!(DUE_NEWEST_SQL, DUE_SQL.replace("ORDER BY a.id", "ORDER BY a.id DESC"));
    Ok(())
}


#[test]
fn the_settings_are_bounded_and_refuse_a_duplicate_a_path_and_an_unmapped_name() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    let good = settings(dir.path(), &["a.yaml", "b.yaml"]);
    let refused = |change: &dyn Fn(&mut NotifySettings)| {
        let mut copy = good.clone();
        change(&mut copy);
        validate_notify(&copy, &source()).is_err()
    };
    assert!(validate_notify(&good, &source()).is_ok());
    assert!(refused(&|copy| copy.channels_dir = "relative".into()));
    assert!(refused(&|copy| copy.channels = vec!["../x".to_owned()]));
    assert!(refused(&|copy| copy.channels = vec!["/etc/x".to_owned()]));
    assert!(refused(&|copy| copy.channels = vec!["a/b".to_owned()]));
    assert!(refused(&|copy| copy.channels = Vec::new()));
    assert!(refused(
        &|copy| copy.channels = (0..=MAX_NOTIFY_CHANNELS).map(|index| format!("c{index}.yaml")).collect()
    ));
    assert!(refused(&|copy| copy.channels = vec!["a.yaml".to_owned(), "a.yaml".to_owned()]));
    assert!(refused(&|copy| copy.send_names = Vec::new()));
    assert!(refused(
        &|copy| copy.send_names = (0..=MAX_SEND_NAMES).map(|index| format!("n{index}")).collect()
    ));
    assert!(refused(&|copy| copy.send_names = vec!["urgent".to_owned()]));
    assert!(refused(&|copy| copy.max_per_round = 0));
    assert!(refused(&|copy| copy.max_per_round = MAX_PER_ROUND_CAP as usize + 1));
    assert!(refused(&|copy| copy.max_attempts = 0));
    assert!(refused(&|copy| copy.max_attempts = MAX_ATTEMPTS_CAP as usize + 1));
    assert!(refused(&|copy| copy.transport.timeout_millis = 0));
    assert!(refused(&|copy| copy.max_per_round = OVER_BUDGET));
    assert!(!is_one_name("") && !is_one_name("..") && is_one_name("a.yaml"));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_channel_is_opened_without_following_a_symlink_a_fifo_or_a_directory() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "real.yaml", "pager", "acme", "webhook", 1)?;
    std::os::unix::fs::symlink(dir.path().join("real.yaml"), dir.path().join("link.yaml"))?;
    assert!(Command::new("mkfifo").arg(dir.path().join("fifo.yaml")).status()?.success());
    fs::create_dir(dir.path().join("dir.yaml"))?;
    fs::write(dir.path().join("big.yaml"), vec![b'a'; OVERSIZE])?;
    fs::write(dir.path().join("bad.yaml"), "name: [\n")?;
    let loaded = load_channels(
        &settings(
            dir.path(),
            &["real.yaml", "link.yaml", "fifo.yaml", "dir.yaml", "big.yaml", "bad.yaml", "absent.yaml"],
        ),
        &source().tenants,
    );
    assert_eq!(loaded.channels.len(), 1);
    assert_eq!(loaded.refused, SIX);
    let cap = cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority())?;
    assert!(read_channel(&cap, "real.yaml").is_ok() && read_channel(&cap, "link.yaml").is_err());
    Ok(())
}


#[test]
fn a_foreign_tenant_and_a_shared_name_refuse_those_files_alone() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "ok.yaml", "fine", "acme", "webhook", 1)?;
    write_channel(dir.path(), "foreign.yaml", "other", "gamma", "webhook", 1)?;
    write_channel(dir.path(), "one.yaml", "same", "acme", "webhook", 1)?;
    write_channel(dir.path(), "two.yaml", "same", "beta", "webhook", 1)?;
    let loaded = load_channels(
        &settings(dir.path(), &["ok.yaml", "foreign.yaml", "one.yaml", "two.yaml"]),
        &source().tenants,
    );
    assert_eq!(loaded.channels.iter().map(|item| item.file.as_str()).collect::<Vec<_>>(), vec!["ok.yaml"]);
    assert_eq!(loaded.refused, THREE);
    assert!(tenant_scope("acme").is_ok());
    Ok(())
}


#[test]
fn a_missing_channel_directory_refuses_every_listed_file() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    let missing = dir.path().join("absent");
    let loaded = load_channels(&settings(&missing, &["a.yaml", "b.yaml"]), &source().tenants);
    assert_eq!((loaded.channels.len(), loaded.refused), (0, TWO));
    Ok(())
}


fn capturing<Output>(work: impl FnOnce() -> Output) -> (Output, String) {
    let capture = Capture(Arc::default());
    LazyLock::force(&ANCHOR);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer({
                let sink = capture.clone();
                move || sink.clone()
            })
            .finish(),
    );
    let output = tracing::dispatcher::with_default(&dispatch, work);
    let bytes = capture
        .0
        .lock()
        .map(|held| held.clone())
        .unwrap_or_else(|poisoned| poisoned.into_inner().clone());
    (output, String::from_utf8_lossy(&bytes).into_owned())
}


#[test]
fn each_refusal_of_a_listed_file_is_logged_with_its_own_reason() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "foreign.yaml", "other", "gamma", "webhook", 1)?;
    let (_first, foreign) = capturing(|| load_channels(&settings(dir.path(), &["foreign.yaml"]), &source().tenants));
    assert!(
        foreign.contains("its tenant is not polled") && !foreign.contains("used by another"),
        "{foreign}"
    );
    write_channel(dir.path(), "one.yaml", "same", "acme", "webhook", 1)?;
    write_channel(dir.path(), "two.yaml", "same", "beta", "webhook", 1)?;
    let (_second, shared) = capturing(|| load_channels(&settings(dir.path(), &["one.yaml", "two.yaml"]), &source().tenants));
    assert!(shared.contains("used by another") && !shared.contains("not polled"), "{shared}");
    Ok(())
}


#[test]
fn a_foreign_tenant_file_alone_and_a_shared_name_alone_are_each_refused() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "foreign.yaml", "other", "gamma", "webhook", 1)?;
    assert!(load_channels(&settings(dir.path(), &["foreign.yaml"]), &source().tenants)
        .channels
        .is_empty());
    write_channel(dir.path(), "one.yaml", "same", "acme", "webhook", 1)?;
    write_channel(dir.path(), "two.yaml", "same", "acme", "webhook", 1)?;
    assert!(load_channels(&settings(dir.path(), &["one.yaml", "two.yaml"]), &source().tenants)
        .channels
        .is_empty());
    Ok(())
}


#[test]
fn the_round_line_names_every_count_and_a_refused_file_is_counted_by_the_round() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let counts = DispatchCounts {
        sent: 1,
        failed: TWO,
        gave_up: THREE,
        rate_limited: FOUR,
        unreachable: FIVE,
        unanswered: SIX,
        channel_refused: SEVEN as usize,
        unreadable: EIGHT,
    };
    assert_eq!(
        counts_line(&counts),
        "notify: sent:1 failed:2 gave_up:3 rate_limited:4 unreachable:5 unanswered:6 channel_refused:7 unreadable:8"
    );
    Ok(())
}


#[tokio::test]
async fn the_round_counts_a_refused_file_and_logs_its_line_without_a_title() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "first", "acme", "webhook", 1)?;
    let run = Run {
        notify: settings(dir.path(), &["a.yaml", "absent.yaml"]),
        send: fail_send,
    };
    let db = db_with(vec![alert(1, "page", "SECRET-TITLE")]);
    let capture = Capture(Arc::default());
    LazyLock::force(&ANCHOR);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer({
                let sink = capture.clone();
                move || sink.clone()
            })
            .finish(),
    );
    let counts = tracing::instrument::WithSubscriber::with_subscriber(round(&db, &run), dispatch).await;
    assert_eq!((counts.channel_refused, counts.failed), (1, 1));
    let text = String::from_utf8(capture.0.lock().map_err(|error| error.to_string())?.clone())?;
    assert!(text.contains("notify: sent:0 failed:1") && text.contains("channel_refused:1"), "{text}");
    assert!(!text.contains("SECRET-TITLE"), "{text}");
    Ok(())
}


fn named_send(_transport: &TransportSettings, channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    if channel.name == "bad" {
        Err(TransportError::Status)
    } else {
        Ok(())
    }
}


async fn round_n(db: &RefCell<Db>, run: &Run, rounds: &StdCell<usize>) -> DispatchCounts {
    let source = source();
    let context = DispatchContext {
        notify: &run.notify,
        source: &source,
        wording: ENGLISH,
        holder: HOLDER,
        send: run.send,
        now: &Utc::now,
        rounds,
        memory: &RefCell::new(DispatchMemory::new()),
        still_enabled: &|| true,
        explain: false,
        audit: &|_entry| Ok(()),
    };
    let mut exec = exec_for(db);
    dispatch_round(&mut exec, &context).await
}


fn sent_by(db: &RefCell<Db>, channel: &str) -> usize {
    db.borrow()
        .notes
        .iter()
        .filter(|note| note.channel == channel && note.outcome == "sent")
        .count()
}


#[tokio::test]
async fn a_flood_of_one_tenant_never_starves_the_channel_of_another_tenant() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "flood", "acme", "webhook", 1)?;
    write_channel(dir.path(), "b.yaml", "quiet", "beta", "webhook", 1)?;
    let run = Run {
        notify: settings(dir.path(), &["a.yaml", "b.yaml"]),
        send: ok_send,
    };
    let mut alerts: Vec<StoredAlert> = (1..=MANY).map(|id| alert(id, "page", "flood")).collect();
    alerts.push(StoredAlert {
        tenant: "beta",
        ..alert(MANY + 1, "page", "quiet")
    });
    let db = db_with(alerts);
    let counts = round_n(&db, &run, &StdCell::new(0)).await;
    assert_eq!(counts.sent, ROUND_BUDGET);
    assert_eq!(sent_by(&db, "quiet"), 1);
    assert_eq!(sent_by(&db, "flood"), FOUR);
    Ok(())
}


#[tokio::test]
async fn a_failing_channel_listed_first_never_starves_a_healthy_one() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "bad", "acme", "webhook", 1)?;
    write_channel(dir.path(), "b.yaml", "good", "acme", "webhook", 1)?;
    let run = Run {
        notify: settings(dir.path(), &["a.yaml", "b.yaml"]),
        send: named_send,
    };
    let db = db_with((1..=MANY).map(|id| alert(id, "page", "disk")).collect());
    let counts = round_n(&db, &run, &StdCell::new(0)).await;
    assert_eq!(counts.sent, TWO);
    assert_eq!(counts.failed, THREE);
    assert_eq!(sent_by(&db, "good"), TWO);
    Ok(())
}


fn channel_order(db: &RefCell<Db>) -> Vec<String> {
    db.borrow().notes.iter().map(|note| note.channel.clone()).collect()
}


#[tokio::test]
async fn the_first_channel_alternates_with_the_round_counter_not_the_clock() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "first", "acme", "webhook", 1)?;
    write_channel(dir.path(), "b.yaml", "second", "acme", "webhook", 1)?;
    let mut notify = settings(dir.path(), &["a.yaml", "b.yaml"]);
    notify.max_per_round = SMALL_BUDGET;
    let run = Run { notify, send: ok_send };
    let rounds = StdCell::new(0);
    let db = db_with((1..=FOUR as i64).map(|id| alert(id, "page", "a")).collect());
    for _round in 0..FOUR {
        round_n(&db, &run, &rounds).await;
    }
    assert_eq!(channel_order(&db), ["first", "second", "first", "second"]);
    assert_eq!(rounds.get(), FOUR);
    Ok(())
}


#[tokio::test]
async fn four_channels_each_go_first_once_in_four_rounds() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    let files = ["a.yaml", "b.yaml", "c.yaml", "d.yaml"];
    let names = ["w", "x", "y", "z"];
    for (file, name) in files.iter().zip(names) {
        write_channel(dir.path(), file, name, "acme", "webhook", 1)?;
    }
    let mut notify = settings(dir.path(), &files);
    notify.max_per_round = SMALL_BUDGET;
    let run = Run { notify, send: ok_send };
    let rounds = StdCell::new(0);
    let db = db_with(vec![alert(1, "page", "a"), alert(TWO as i64, "page", "b")]);
    for _round in 0..FOUR {
        round_n(&db, &run, &rounds).await;
    }
    assert_eq!(channel_order(&db), ["w", "x", "y", "z"]);
    Ok(())
}


fn hang_on_acme(_transport: &TransportSettings, channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    if channel.name == "hang" {
        Err(TransportError::Request(TransportKind::Timeout))
    } else {
        Ok(())
    }
}


#[tokio::test]
async fn a_hanging_channel_never_starves_the_other_tenant_when_rounds_are_long() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let dir = tempdir()?;
    write_channel(dir.path(), "a.yaml", "hang", "acme", "webhook", 1)?;
    write_channel(dir.path(), "b.yaml", "beta", "beta", "webhook", 1)?;
    let mut notify = settings(dir.path(), &["a.yaml", "b.yaml"]);
    notify.max_per_round = SMALL_BUDGET;
    let run = Run { notify, send: hang_on_acme };
    let mut alerts: Vec<StoredAlert> = (1..=MANY).map(|id| alert(id, "page", "hang")).collect();
    alerts.extend((1..=SIX as i64).map(|id| StoredAlert {
        tenant: "beta",
        ..alert(MANY + id, "page", "beta")
    }));
    let db = db_with(alerts);
    let rounds = StdCell::new(0);
    for _round in 0..TWO {
        round_n(&db, &run, &rounds).await;
    }
    assert!(sent_by(&db, "beta") >= 1);
    assert_eq!(sent_by(&db, "hang"), 0);
    Ok(())
}


#[tokio::test]
async fn a_pass_that_sends_nothing_ends_the_round() -> TestResult {
    LazyLock::force(&SUBSCRIBER);
    let (_dir, run) = one_channel(ok_send)?;
    let db = db_with((1..=THREE as i64).map(|id| alert(id, "page", "disk")).collect());
    let asked = StdCell::new(usize::default());
    let counting = || {
        asked.set(asked.get() + 1);
        false
    };
    let counts = round_with(&db, &run, &counting, &|_entry| Ok(())).await;
    assert_eq!(counts.sent, 0);
    assert_eq!(asked.get(), 1);
    Ok(())
}
