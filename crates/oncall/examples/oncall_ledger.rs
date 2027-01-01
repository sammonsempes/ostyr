use alert_meanings::model::{Language, Meanings};
use alerts::store::{MIGRATIONS as ALERT_MIGRATIONS, MIGRATION_NAMESPACE as ALERT_NAMESPACE};
use chrono::{DateTime, Utc};
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use oncall::alert::{Cell, FailureReason, Outcome, Param, Statement};
use oncall::alert_source::SourceSettings;
use oncall::backend::execute;
use oncall::dispatch::{dispatch_round, DispatchContext, DispatchCounts, NotifySettings, CLOSED_SQL, FOLD_SQL, PLATFORM_ACTOR};
use oncall::error::{StoreError, TransportError, TransportKind};
use oncall::late::Cut;
use oncall::limits::{DEFAULT_SAME_PER_HOUR, MAX_COUNTED_ALERTS, MAX_HELD_ALERTS};
use oncall::model::{Channel, Message, Wording};
use oncall::outage::Held;
use oncall::rows::cell_int;
use oncall::settings::TransportSettings;
use oncall::store::{record_notification, MIGRATIONS, MIGRATION_NAMESPACE};
use oncall::types::{DispatchMemory, SendFn};
use std::cell::{Cell as Counter, RefCell};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tempfile::tempdir;
use tokio_postgres::Client;


const USAGE: &str = "usage: oncall_ledger <pg.yaml>";


const LEDGER_HOLDER: &str = "ledger-proof";


const DEADLINE: Duration = Duration::from_secs(30);


const ATTEMPTS: usize = 2;


const PAGE: usize = 5;


const INTERVAL_SECONDS: u64 = 10;


const TIMEOUT_MILLIS: u64 = 1_000;


const OPEN_SQL: &str = "INSERT INTO oncall_alerts (tenant, fingerprint, state, opened_at) VALUES ($1, $2, 'open', $3) RETURNING id";


const DETAILS_SQL: &str = "INSERT INTO oncall_alert_details (tenant, alert, severity, title, source_alert) VALUES ($1, $2, 'page', 'disk', $3)";


const SOURCE_SQL: &str =
    "INSERT INTO alerts (tenant, id, rule_id, rule_title, severity, event_time, created, event_ids, summary, summary_truncated, \
    summary_original_bytes) VALUES ($1, $2, 'rule', 'disk', 'high', $3, $4, '[]', '{}', false, 2)";


const TRIAGE_SQL: &str = "INSERT INTO alert_triage (tenant, alert_id, status, actor, updated_at, version) VALUES ($1, $2, $3, $5, $4, 1) \
    ON CONFLICT (tenant, alert_id) DO UPDATE SET status = EXCLUDED.status, actor = EXCLUDED.actor, updated_at = EXCLUDED.updated_at";


/// 2026-12-24 10:02 UTC.
const EVENT_MICROS_TEXT: &str = "1798106520000000";


/// 2026-12-24 10:09 UTC.
const CREATED_MICROS: i64 = 1_798_106_940_000_000;


/// 2026-12-24 11:30 UTC.
const CLOSED_MICROS: i64 = 1_798_111_800_000_000;


const PERSON: &str = "lab";


const BACK_WORDS: &str = "Back to normal";


const HOURS_AGO: i64 = 2;


const LATE_WORDS: &str = "Messages were held";


const SECOND_FILE: &str = "second.yaml";


const BURST_SQL: &str = "INSERT INTO alerts (tenant, id, rule_id, rule_title, severity, event_time, created, event_ids, summary, summary_truncated, \
    summary_original_bytes, agent_id, host_name) VALUES ($1, $2, 'rule', 'disk', $3, $4, 0, '[]', '{}', false, 2, NULLIF($5, ''), NULLIF($6, ''))";


/// Alerts whose numbers go from the first parameter to the second, in one statement, each 500 of another rule: the store takes 1 000 an hour of one.
const MANY_SQL: &str = "WITH numbers AS (SELECT 'burst-' || i AS id, i FROM generate_series($2::bigint, $3::bigint) i), \
    sources AS (INSERT INTO alerts (tenant, id, rule_id, rule_title, severity, event_time, created, event_ids, summary, summary_truncated, \
    summary_original_bytes, agent_id) SELECT $1, id, 'rule' || i / 500, 'disk', 'high', '', 0, '[]', '{}', false, 2, 'pc1' FROM numbers), \
    opened AS (INSERT INTO oncall_alerts (tenant, fingerprint, state, opened_at) SELECT $1, 'alert:' || id, 'open', $4 FROM numbers ORDER BY i \
    RETURNING id, fingerprint) \
    INSERT INTO oncall_alert_details (tenant, alert, severity, title, source_alert) SELECT $1, id, 'page', 'disk', substr(fingerprint, 7) FROM opened";


const ONE_RULE_SQL: &str = "UPDATE alerts SET rule_id = 'rule' WHERE tenant = $1";


const TOTAL_SQL: &str = "SELECT count(*) FROM oncall_notifications WHERE tenant = $1 AND outcome = $2";


const BURST: usize = 200;


const DECOY: usize = 1_000;


const LATER: usize = 2_000;


const TEN: usize = 10;


const HOUR: i64 = 3_600;


const COUNT_AFTER: i64 = 600;


const SIX_MINUTES: i64 = 360;


const BEFORE_RESTART: i64 = 250;


/// The level, the certificate and the host name of an alert.
#[derive(Clone, Copy)]
struct Origin {
    level: &'static str,
    agent: &'static str,
    host: &'static str,
}


const ONE_PC: Origin = Origin {
    level: "high",
    agent: "pc1",
    host: "",
};


const OTHER_PC: Origin = Origin { agent: "pc2", ..ONE_PC };


const COUNT_SQL: &str = "SELECT count(*) FROM oncall_notifications WHERE tenant = $1 AND alert = $2 AND outcome = $3";


fn ok_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Ok(())
}


fn fail_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Status)
}


fn away_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Request(TransportKind::Connect))
}


fn mute_send(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::ServerFault)
}


/// Refuses every message without the time of the scenario's event, whatever its notation.
fn time_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains("\"text\":\"Time: 2026-12-24 10:02 UTC (seen at 10:09 UTC)\\n") {
        Ok(())
    } else {
        Err(TransportError::Status)
    }
}


/// Refuses every message without the time of the event and the one of the close by the platform.
fn back_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message
        .body
        .contains("Time: 2026-12-24 10:02 UTC (seen at 10:09 UTC)\\nBack to normal at 2026-12-24 11:30 UTC\\n")
    {
        Ok(())
    } else {
        Err(TransportError::Status)
    }
}


fn no_back_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains(BACK_WORDS) {
        Err(TransportError::Status)
    } else {
        Ok(())
    }
}


fn unknown_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains("\"text\":\"Time: unknown\\n") {
        Ok(())
    } else {
        Err(TransportError::Status)
    }
}


fn closed_line_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains(LATE_WORDS) && !message.body.contains(": 3 alerts are late, 2 were closed meanwhile") {
        Err(TransportError::Status)
    } else {
        Ok(())
    }
}


/// Refuses a line whose number is not the one of the scenario.
fn line_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains(LATE_WORDS) && !message.body.contains(": 2 alerts are late") {
        Err(TransportError::Status)
    } else {
        Ok(())
    }
}


fn count_refused(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains(" other alert") {
        Err(TransportError::Status)
    } else {
        Ok(())
    }
}


/// Refuses a count that is not the one of the scenario.
fn count_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains(" other alert") && !message.body.contains("195 others: rule") {
        Err(TransportError::Status)
    } else {
        Ok(())
    }
}


fn named(message: &Message, machine: &str) -> Result<(), TransportError> {
    if message.body.contains(" other alert") && !message.body.contains(machine) {
        Err(TransportError::Status)
    } else {
        Ok(())
    }
}


/// Refuses a count of another machine.
fn pc1_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    named(message, "Machine: pc1\\n")
}


fn pc2_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    named(message, "Machine: pc2\\n")
}


fn same_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    named(message, "Machine: same\\n")
}


fn no_line_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains(LATE_WORDS) {
        Err(TransportError::Status)
    } else {
        Ok(())
    }
}


struct Lab {
    client: Client,
    tenant: String,
    scope: TenantScope,
    dir: tempfile::TempDir,
    memory: RefCell<DispatchMemory>,
    clock: Counter<Option<DateTime<Utc>>>,
    channel: Counter<&'static str>,
    arrives: Counter<bool>,
}


async fn open_lab(path: &Path, name: &str) -> Result<Lab, Box<dyn Error>> {
    let settings = parse_settings(&std::fs::read_to_string(path)?, &path.display().to_string())?;
    let client = connect(&settings).await?;
    migrate(&client, ALERT_NAMESPACE, &ALERT_MIGRATIONS, DEADLINE).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, DEADLINE).await?;
    let tenant = format!("ledger{}{}", Utc::now().timestamp_micros(), name);
    let dir = tempdir()?;
    for (file, channel) in [("hook.yaml", "pager"), (SECOND_FILE, "second")] {
        std::fs::write(
            dir.path().join(file),
            format!("name: {channel}\ntenant: {tenant}\nkind: webhook\ntarget: https://localhost:1/hook\n"),
        )?;
    }
    let scope = tenant_scope(&tenant)?;
    Ok(Lab {
        client,
        tenant,
        scope,
        dir,
        memory: RefCell::default(),
        clock: Counter::new(None),
        channel: Counter::new("hook.yaml"),
        arrives: Counter::new(false),
    })
}


async fn run(lab: &Lab, sql: &'static str, params: Vec<Param>) -> Result<Vec<Vec<Cell>>, Box<dyn Error>> {
    Ok(execute(&lab.client, DEADLINE, lab.scope.clone(), Statement { sql, params }).await?)
}


async fn seed_alert(lab: &Lab, index: usize) -> Result<i64, Box<dyn Error>> {
    open_alert(lab, index, Utc::now()).await
}


async fn open_alert(lab: &Lab, index: usize, opened: DateTime<Utc>) -> Result<i64, Box<dyn Error>> {
    let fingerprint = format!("alert:{}{index}", lab.tenant);
    let rows = run(lab, OPEN_SQL, vec![Param::Text(fingerprint.clone()), Param::Time(Some(opened))]).await?;
    let id = cell_int(rows.first().ok_or("no id")?, 0, "id")?;
    run(lab, DETAILS_SQL, vec![Param::Int(id), Param::Text(fingerprint)]).await?;
    Ok(id)
}


async fn count(lab: &Lab, alert: i64, outcome: &str) -> Result<i64, Box<dyn Error>> {
    let rows = run(lab, COUNT_SQL, vec![Param::Int(alert), Param::Text(outcome.to_owned())]).await?;
    Ok(cell_int(rows.first().ok_or("no count")?, 0, "count")?)
}


async fn round(lab: &Lab, send: SendFn) -> DispatchCounts {
    let source = SourceSettings {
        tenants: vec![lab.tenant.clone()],
        max_per_poll: PAGE,
        interval_seconds: INTERVAL_SECONDS,
        severity_map: BTreeMap::from([("high".to_owned(), "page".to_owned())]),
        added_at: BTreeMap::new(),
    };
    let notify = NotifySettings {
        enabled: true,
        channels_dir: lab.dir.path().to_path_buf(),
        channels: vec![lab.channel.get().to_owned()],
        send_names: vec!["page".to_owned()],
        max_per_round: PAGE,
        max_attempts: ATTEMPTS,
        max_same_per_hour: DEFAULT_SAME_PER_HOUR,
        transport: TransportSettings {
            timeout_millis: TIMEOUT_MILLIS,
            ca_file: None,
            secret_dirs: BTreeMap::new(),
            smtp: None,
        },
    };
    let holder = LEDGER_HOLDER.to_owned();
    let context = DispatchContext {
        notify: &notify,
        source: &source,
        wording: Wording {
            language: Language::English,
            meanings: &Meanings::default(),
            public_url: None,
        },
        holder: &holder,
        send,
        now: &|| lab.clock.get().unwrap_or_else(Utc::now),
        rounds: &Counter::new(0),
        memory: &lab.memory,
        still_enabled: &|| true,
        explain: false,
        audit: &|_entry| Ok(()),
    };
    let client = &lab.client;
    let mut exec = |scope: &TenantScope, statement: Statement| {
        let bound = scope.clone();
        async move {
            if statement.sql == FOLD_SQL && lab.arrives.replace(false) {
                seed_burst(lab, LATER, ONE_PC).await.map_err(|_failed| StoreError::NotFound)?;
            }
            execute(client, DEADLINE, bound, statement).await
        }
    };
    dispatch_round(&mut exec, &context).await
}


fn check(held: bool, what: &str) -> Result<(), Box<dyn Error>> {
    if held {
        writeln!(stdout(), "ok: {what}")?;
        Ok(())
    } else {
        Err(format!("FAILED: {what}").into())
    }
}


async fn sent_once(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "sent").await?;
    let alert = seed_alert(&lab, 0).await?;
    check(round(&lab, ok_send).await.sent == 1, "the first round sends the alert")?;
    check(round(&lab, ok_send).await.sent == 0, "a sent alert is not due again")?;
    check(count(&lab, alert, "sent").await? == 1, "one sent row")
}


async fn capped(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "capped").await?;
    let alert = seed_alert(&lab, 0).await?;
    check(round(&lab, fail_send).await.failed == 1, "the first failure is recorded")?;
    check(round(&lab, fail_send).await.gave_up == 1, "the failure at the cap gives up")?;
    check(round(&lab, fail_send).await.failed == 0, "an alert at the cap is not due again")?;
    check(count(&lab, alert, "failed").await? == ATTEMPTS as i64, "max_attempts failed rows")
}


async fn below_cap(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "below").await?;
    let alert = seed_alert(&lab, 0).await?;
    let reason = Outcome::Failed {
        reason: FailureReason::SenderFailed,
    };
    let client = &lab.client;
    let mut exec = |scope: &TenantScope, statement: Statement| execute(client, DEADLINE, scope.clone(), statement);
    record_notification(&mut exec, &lab.scope, alert, "pager", &reason, Utc::now()).await?;
    check(round(&lab, ok_send).await.sent == 1, "an alert below the cap is due again")?;
    check(count(&lab, alert, "sent").await? == 1, "one sent row")
}


async fn outage(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "outage").await?;
    let alert = seed_alert(&lab, 0).await?;
    let lost = |counts: DispatchCounts| (counts.unreachable, counts.failed) == (1, 0);
    check(lost(round(&lab, away_send).await), "a refused connection writes no row")?;
    check(lost(round(&lab, away_send).await), "the alert is due at the next round")?;
    check(round(&lab, mute_send).await.unanswered == 1, "a server error writes no row")?;
    let second = seed_alert(&lab, 1).await?;
    check(round(&lab, ok_send).await.sent == 1, "the held alert is left out, the other one is sent")?;
    check(
        (count(&lab, alert, "sent").await?, count(&lab, second, "sent").await?) == (0, 1),
        "the row is the other alert's",
    )?;
    check(count(&lab, alert, "failed").await? == 0, "no failed row")
}


/// A list of held alerts at its limit whose first id is `from`, last tried at `last_try`.
fn fill(lab: &Lab, from: i64, last_try: DateTime<Utc>) {
    lab.memory.borrow_mut().values_mut().for_each(|kept| {
        kept.held = (0..MAX_HELD_ALERTS as i64)
            .map(|index| Held {
                alert: from + index,
                tries: 1,
                last_try,
            })
            .collect();
    });
}


async fn full(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "full").await?;
    let first = seed_alert(&lab, 0).await?;
    round(&lab, mute_send).await;
    let middle = seed_alert(&lab, 1).await?;
    let newest = seed_alert(&lab, ATTEMPTS).await?;
    fill(&lab, newest + 1, Utc::now());
    check(
        round(&lab, ok_send).await.sent == ATTEMPTS,
        "with a full list the newest alert and an older one are sent",
    )?;
    check(
        (
            count(&lab, first, "sent").await?,
            count(&lab, middle, "sent").await?,
            count(&lab, newest, "sent").await?,
        ) == (1, 0, 1),
        "the one between waits",
    )?;
    check(round(&lab, ok_send).await.sent == 1, "it is sent at the next round")?;
    let held = seed_alert(&lab, PAGE).await?;
    fill(&lab, held, Utc::now());
    check(round(&lab, ok_send).await.sent == 0, "a held alert waits")?;
    fill(&lab, held, Utc::now() - chrono::Duration::days(1));
    check(round(&lab, ok_send).await.sent == 1, "a held alert is sent when its wait is over")?;
    check(count(&lab, held, "sent").await? == 1, "one sent row")
}


async fn late(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "late").await?;
    let before = Utc::now() - chrono::Duration::hours(HOURS_AGO);
    let since = Utc::now() - chrono::Duration::hours(1);
    let told = open_alert(&lab, 0, before).await?;
    let client = &lab.client;
    let mut exec = |scope: &TenantScope, statement: Statement| execute(client, DEADLINE, scope.clone(), statement);
    record_notification(&mut exec, &lab.scope, told, "pager", &Outcome::Sent, before).await?;
    open_alert(&lab, 1, since).await?;
    open_alert(&lab, ATTEMPTS, since).await?;
    seed_alert(&lab, PAGE).await?;
    let counts = round(&lab, line_send).await;
    check(
        (counts.sent, counts.failed) == (ATTEMPTS + ATTEMPTS, 0),
        "after a restart the line counts the two late alerts and leaves with the three alerts",
    )?;
    lab.memory.borrow_mut().clear();
    seed_alert(&lab, PAGE + 1).await?;
    check(round(&lab, line_send).await.sent == 1, "one more restart gives no second line")?;
    let fresh = open_lab(path, "fresh").await?;
    open_alert(&fresh, 0, since).await?;
    open_alert(&fresh, 1, since).await?;
    check(
        round(&fresh, line_send).await.sent == ATTEMPTS,
        "a channel that never sent gives no line for its backlog",
    )
}


/// An alert of the platform with its on-call alert; the id is the same in every tenant.
async fn seed_source(lab: &Lab, index: usize, event_time: &str, opened: DateTime<Utc>) -> Result<(i64, String), Box<dyn Error>> {
    let id = format!("same-{index}");
    let params = vec![Param::Text(id.clone()), Param::Text(event_time.to_owned()), Param::Int(CREATED_MICROS)];
    run(lab, SOURCE_SQL, params).await?;
    let rows = run(lab, OPEN_SQL, vec![Param::Text(format!("alert:{id}")), Param::Time(Some(opened))]).await?;
    let alert = cell_int(rows.first().ok_or("no id")?, 0, "id")?;
    run(lab, DETAILS_SQL, vec![Param::Int(alert), Param::Text(id.clone())]).await?;
    Ok((alert, id))
}


async fn set_state(lab: &Lab, id: &str, status: &str) -> Result<(), Box<dyn Error>> {
    set_state_by(lab, id, PERSON, status, Utc::now().timestamp_micros()).await
}


async fn set_state_by(lab: &Lab, id: &str, actor: &str, status: &str, at: i64) -> Result<(), Box<dyn Error>> {
    let params = vec![
        Param::Text(id.to_owned()),
        Param::Text(status.to_owned()),
        Param::Int(at),
        Param::Text(actor.to_owned()),
    ];
    run(lab, TRIAGE_SQL, params).await?;
    Ok(())
}


async fn closed(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "closed").await?;
    let other = open_lab(path, "other").await?;
    let old = Utc::now() - chrono::Duration::hours(1);
    let mut alerts = Vec::new();
    for index in 0..PAGE {
        alerts.push(seed_source(&lab, index, EVENT_MICROS_TEXT, old).await?);
        let (_alert, twin) = seed_source(&other, index, EVENT_MICROS_TEXT, old).await?;
        set_state(&other, &twin, "closed").await?;
    }
    check(round(&other, ok_send).await.sent == 0, "the closed alerts of the other tenant stay there")?;
    check(round(&lab, away_send).await.unreachable == 1, "the receiver is cut")?;
    lab.memory.borrow_mut().values_mut().for_each(|kept| {
        kept.cut = Some(Cut { since: old, until: None });
    });
    for ((_alert, id), status) in alerts.iter().zip(["closed", "false_positive", "acknowledged"]) {
        set_state(&lab, id, status).await?;
    }
    seed_alert(&lab, 1).await?;
    let counts = round(&lab, closed_line_send).await;
    check(counts.failed == 0, "the line names three late alerts and two closed ones")?;
    round(&lab, ok_send).await;
    let mut sent = Vec::new();
    for (alert, _id) in &alerts {
        sent.push(count(&lab, *alert, "sent").await?);
    }
    check(
        sent == [0, 0, 1, 1, 1],
        "closed and false positive are not sent; acknowledged and untouched are, closed or not in another tenant",
    )?;
    for (_alert, id) in alerts.iter().take(1) {
        set_state(&lab, id, "acknowledged").await?;
    }
    check(round(&lab, ok_send).await.sent == 1, "opened again, it is sent")?;
    check(round(&lab, ok_send).await.sent == 0, "once")
}


/// How many alerts of the lab a person closed, by the statement of the line.
async fn stopped(lab: &Lab) -> Result<i64, Box<dyn Error>> {
    let params = vec![
        Param::Int(CREATED_MICROS),
        Param::Text("pager".to_owned()),
        Param::Int(ATTEMPTS as i64),
        Param::Text("[\"page\"]".to_owned()),
        Param::Int(0),
    ];
    let rows = run(lab, CLOSED_SQL, params).await?;
    Ok(cell_int(rows.first().ok_or("no count")?, 0, "closed")?)
}


async fn platform_closed(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "platform").await?;
    let other = open_lab(path, "person").await?;
    let states = [
        (PLATFORM_ACTOR, "closed"),
        (PERSON, "closed"),
        (PLATFORM_ACTOR, "false_positive"),
        ("Metric-Alerts", "closed"),
        ("metric-alerts ", "closed"),
        ("", "closed"),
    ];
    let mut alerts = Vec::new();
    for (index, (actor, status)) in states.into_iter().enumerate() {
        let (alert, id) = seed_source(&lab, index, EVENT_MICROS_TEXT, Utc::now()).await?;
        seed_source(&other, index, EVENT_MICROS_TEXT, Utc::now()).await?;
        set_state_by(&lab, &id, actor, status, CLOSED_MICROS).await?;
        set_state_by(&other, &id, PERSON, "closed", CLOSED_MICROS).await?;
        alerts.push(alert);
    }
    check(round(&lab, away_send).await.unreachable == 1, "the receiver is cut")?;
    check(
        stopped(&lab).await? == PAGE as i64,
        "five are counted as closed by a person, the one of the platform is not",
    )?;
    let told = round(&lab, back_send).await;
    check(
        (told.sent, told.failed) == (1, 0),
        "the close by the platform alone lets one message leave, with both times",
    )?;
    check(
        count(&lab, *alerts.first().ok_or("no alert")?, "sent").await? == 1,
        "it is the one of that alert",
    )?;
    check(round(&lab, ok_send).await.sent == 0, "nothing more is sent")?;
    check(
        round(&other, ok_send).await.sent == 0,
        "nor in the tenant where a person closed the same ids",
    )?;
    let (_alert, id) = seed_source(&lab, alerts.len(), EVENT_MICROS_TEXT, Utc::now()).await?;
    set_state_by(&lab, &id, PLATFORM_ACTOR, "closed", CLOSED_MICROS).await?;
    set_state(&lab, &id, "acknowledged").await?;
    seed_source(&other, alerts.len(), EVENT_MICROS_TEXT, Utc::now()).await?;
    set_state_by(&other, &id, PLATFORM_ACTOR, "closed", CLOSED_MICROS).await?;
    let again = round(&lab, no_back_send).await;
    check(
        (again.sent, again.failed) == (1, 0),
        "opened again by a person: sent without the line, though the platform closed that id in another tenant",
    )?;
    set_state_by(&lab, &id, PLATFORM_ACTOR, "closed", CLOSED_MICROS).await?;
    check(
        round(&lab, ok_send).await.sent == 0,
        "already sent, then closed by the platform: nothing more",
    )
}


async fn timed(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = open_lab(path, "timed").await?;
    let notations = ["2026-12-24T10:02:00Z", "2026-12-24T12:02:00+02:00", EVENT_MICROS_TEXT];
    for (index, text) in notations.into_iter().enumerate() {
        seed_source(&lab, index, text, Utc::now()).await?;
    }
    let counts = round(&lab, time_send).await;
    check(
        (counts.sent, counts.failed) == (notations.len(), 0),
        "three notations of one instant give one line",
    )?;
    seed_alert(&lab, 0).await?;
    let untimed = round(&lab, unknown_send).await;
    check(
        (untimed.sent, untimed.failed) == (1, 0),
        "an alert without its row in alerts is sent, its time unknown",
    )
}


/// An alert of the rule at the clock of the lab, with its row of `alerts`.
async fn seed_burst(lab: &Lab, index: usize, origin: Origin) -> Result<(i64, String), Box<dyn Error>> {
    let id = format!("burst-{index}");
    let Origin { level, agent, host } = origin;
    let texts = [id.as_str(), level, EVENT_MICROS_TEXT, agent, host];
    run(lab, BURST_SQL, texts.map(|text| Param::Text(text.to_owned())).to_vec()).await?;
    let opened = lab.clock.get().unwrap_or_else(Utc::now);
    let rows = run(lab, OPEN_SQL, vec![Param::Text(format!("alert:{id}")), Param::Time(Some(opened))]).await?;
    let alert = cell_int(rows.first().ok_or("no id")?, 0, "id")?;
    run(lab, DETAILS_SQL, vec![Param::Int(alert), Param::Text(id.clone())]).await?;
    Ok((alert, id))
}


async fn seed_many(lab: &Lab, indexes: std::ops::Range<usize>, origin: Origin) -> Result<Vec<(i64, String)>, Box<dyn Error>> {
    let mut seeded = Vec::new();
    for index in indexes {
        seeded.push(seed_burst(lab, index, origin).await?);
    }
    Ok(seeded)
}


async fn total(lab: &Lab, outcome: &str) -> Result<i64, Box<dyn Error>> {
    let rows = run(lab, TOTAL_SQL, vec![Param::Text(outcome.to_owned())]).await?;
    Ok(cell_int(rows.first().ok_or("no count")?, 0, "count")?)
}


/// What `rounds` rounds sent, at the clock moved by `seconds` first.
async fn rounds_at(lab: &Lab, seconds: i64, rounds: usize, send: SendFn) -> DispatchCounts {
    let moved = lab.clock.get().map(|now| now + chrono::Duration::seconds(seconds));
    lab.clock.set(moved);
    let mut total = DispatchCounts::default();
    for _round in 0..rounds {
        let counts = round(lab, send).await;
        total.sent += counts.sent;
        total.failed += counts.failed;
        total.folded += counts.folded;
    }
    total
}


/// A lab whose clock stands still until the scenario moves it.
async fn still_lab(path: &Path, name: &str) -> Result<Lab, Box<dyn Error>> {
    let lab = open_lab(path, name).await?;
    lab.clock.set(DateTime::from_timestamp(Utc::now().timestamp(), 0));
    Ok(lab)
}


async fn burst(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = still_lab(path, "burst").await?;
    let seeded = seed_many(&lab, 0..BURST, ONE_PC).await?;
    check(
        rounds_at(&lab, 0, ATTEMPTS, ok_send).await.sent == PAGE,
        "of 200 alerts of one group five leave",
    )?;
    check(rounds_at(&lab, COUNT_AFTER - 1, 1, ok_send).await.sent == 0, "no count at 599 s")?;
    let counted = rounds_at(&lab, 1, 1, count_send).await;
    check(
        (counted.sent, counted.failed, counted.folded) == (1, 0, BURST - PAGE),
        "one message counts 195 at 600 s",
    )?;
    let quiet = rounds_at(&lab, HOUR - COUNT_AFTER - 1, ATTEMPTS, ok_send).await;
    check(quiet.sent == 0, "nothing more in the hour")?;
    lab.memory.borrow_mut().clear();
    check(
        rounds_at(&lab, HOUR, ATTEMPTS, ok_send).await.sent == 0,
        "nor after a restart an hour later: a counted alert is never due",
    )?;
    let first = seeded.first().ok_or("no alert")?.0;
    let last = seeded.last().ok_or("no alert")?.0;
    check(
        (
            count(&lab, first, "sent").await?,
            count(&lab, last, "folded").await?,
            total(&lab, "folded").await?,
        ) == (1, 1, (BURST - PAGE) as i64),
        "195 rows are folded, one for each alert",
    )
}


async fn window(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = still_lab(path, "window").await?;
    let start = lab.clock.get().ok_or("no clock")?;
    let before = seed_many(&lab, 0..PAGE, ONE_PC).await?;
    let client = &lab.client;
    let mut exec = |scope: &TenantScope, statement: Statement| execute(client, DEADLINE, scope.clone(), statement);
    for (alert, _id) in &before {
        record_notification(&mut exec, &lab.scope, *alert, "pager", &Outcome::Sent, start).await?;
    }
    rounds_at(&lab, HOUR - 1, 0, ok_send).await;
    let waiting = seed_many(&lab, PAGE..TEN, ONE_PC).await?;
    check(
        rounds_at(&lab, 0, 1, ok_send).await.sent == 0,
        "the messages sent before the upgrade take the places until 3 599 s",
    )?;
    let later = seed_burst(&lab, TEN, ONE_PC).await?;
    check(rounds_at(&lab, 1, 1, ok_send).await.sent == PAGE, "the places are back at 3 600 s")?;
    let oldest = waiting.first().ok_or("no alert")?.0;
    check(
        (count(&lab, oldest, "sent").await?, count(&lab, later.0, "sent").await?) == (1, 0),
        "the oldest alerts take them",
    )?;
    let back = start - chrono::Duration::days(1);
    lab.clock.set(Some(back));
    check(rounds_at(&lab, 0, 1, ok_send).await.sent == 1, "a clock set back a day holds nothing")?;
    lab.clock.set(Some(start));
    seed_many(&lab, DECOY..DECOY + TEN, ONE_PC).await?;
    lab.clock.set(Some(back));
    let ahead = rounds_at(&lab, 0, ATTEMPTS, ok_send).await;
    check(
        (ahead.sent, ahead.folded) == (PAGE, TEN - PAGE + 1),
        "alerts opened in the future are counted without a wait",
    )
}


async fn groups(path: &Path) -> Result<(), Box<dyn Error>> {
    let levels = still_lab(path, "levels").await?;
    seed_many(&levels, 0..TEN, ONE_PC).await?;
    let serious = seed_burst(
        &levels,
        DECOY,
        Origin {
            level: "critical",
            agent: "pc1",
            host: "",
        },
    )
    .await?
    .0;
    rounds_at(&levels, 0, ATTEMPTS, ok_send).await;
    check(
        count(&levels, serious, "sent").await? == 1,
        "a critical leaves behind five high ones of its rule",
    )?;
    let hosts = still_lab(path, "hosts").await?;
    for index in 0..TEN {
        seed_burst(
            &hosts,
            index,
            Origin {
                level: "high",
                agent: "pc1",
                host: if index % ATTEMPTS == 0 { "a" } else { "b" },
            },
        )
        .await?;
    }
    check(
        rounds_at(&hosts, 0, PAGE, ok_send).await.sent == PAGE,
        "one certificate is one machine whatever its host names",
    )?;
    let by_certificate = rounds_at(&hosts, COUNT_AFTER, 1, pc1_send).await;
    check(
        (by_certificate.failed, by_certificate.folded) == (0, PAGE),
        "its count names the certificate",
    )?;
    let shared = still_lab(path, "shared").await?;
    seed_many(
        &shared,
        0..TEN,
        Origin {
            level: "high",
            agent: "pc1",
            host: "same",
        },
    )
    .await?;
    seed_many(
        &shared,
        TEN..TEN + TEN,
        Origin {
            level: "high",
            agent: "pc2",
            host: "same",
        },
    )
    .await?;
    check(
        rounds_at(&shared, 0, PAGE, ok_send).await.sent == TEN,
        "two certificates with one host name have five each",
    )?;
    let by_host = rounds_at(&shared, COUNT_AFTER, 1, same_send).await;
    check((by_host.failed, by_host.folded) == (0, PAGE), "their counts name the host that all have")?;
    let names = still_lab(path, "names").await?;
    seed_many(
        &names,
        0..TEN,
        Origin {
            level: "high",
            agent: "",
            host: "pc1",
        },
    )
    .await?;
    seed_many(&names, TEN..TEN + TEN, ONE_PC).await?;
    check(
        rounds_at(&names, 0, PAGE, ok_send).await.sent == TEN,
        "a certificate named like a host has places of its own",
    )?;
    let claimed = still_lab(path, "claimed").await?;
    seed_many(
        &claimed,
        0..TEN,
        Origin {
            level: "high",
            agent: "",
            host: "a",
        },
    )
    .await?;
    seed_many(
        &claimed,
        TEN..TEN + TEN,
        Origin {
            level: "high",
            agent: "",
            host: "b",
        },
    )
    .await?;
    seed_many(
        &claimed,
        DECOY..DECOY + TEN,
        Origin {
            level: "high",
            agent: "",
            host: "",
        },
    )
    .await?;
    check(
        rounds_at(&claimed, 0, PAGE, ok_send).await.sent == TEN + PAGE,
        "without a certificate the host is the machine, and those with neither are one group",
    )?;
    let gone = still_lab(path, "gone").await?;
    seed_many(&gone, 0..TEN, Origin { agent: "", ..ONE_PC }).await?;
    rounds_at(&gone, 0, 1, ok_send).await;
    for index in 0..TEN {
        seed_alert(&gone, index).await?;
    }
    check(
        rounds_at(&gone, 0, PAGE, ok_send).await.sent == TEN,
        "beside a full group without a machine, an alert without its row of alerts is always sent",
    )?;
    let decoy = still_lab(path, "decoy").await?;
    seed_many(&decoy, 0..BURST, ONE_PC).await?;
    let hidden = seed_burst(&decoy, DECOY, OTHER_PC).await?.0;
    rounds_at(&decoy, 0, ATTEMPTS, ok_send).await;
    check(
        count(&decoy, hidden, "sent").await? == 1,
        "another machine leaves at the second round behind 200 of one",
    )
}


async fn scopes(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = still_lab(path, "scopes").await?;
    let other = still_lab(path, "elsewhere").await?;
    seed_many(&lab, 0..TEN, ONE_PC).await?;
    seed_many(&other, 0..TEN, ONE_PC).await?;
    check(rounds_at(&lab, 0, ATTEMPTS, ok_send).await.sent == PAGE, "five leave")?;
    check(rounds_at(&other, 0, ATTEMPTS, ok_send).await.sent == PAGE, "five in another tenant")?;
    lab.channel.set(SECOND_FILE);
    check(rounds_at(&lab, 0, ATTEMPTS, ok_send).await.sent == PAGE, "five on another channel")?;
    check(rounds_at(&lab, COUNT_AFTER, 1, ok_send).await.folded == PAGE, "a count on that channel")?;
    lab.channel.set("hook.yaml");
    check(rounds_at(&lab, 0, 1, ok_send).await.folded == PAGE, "and one on the first")?;
    check(
        (total(&other, "folded").await?, rounds_at(&other, COUNT_AFTER, 1, ok_send).await.folded) == (0, PAGE),
        "the count of a tenant marks nothing in another",
    )
}


async fn counted_once(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = still_lab(path, "counted").await?;
    seed_many(&lab, 0..PAGE, ONE_PC).await?;
    let waiting = seed_many(&lab, PAGE..TEN, ONE_PC).await?;
    rounds_at(&lab, 0, 1, ok_send).await;
    let (shut, name) = waiting.first().ok_or("no alert")?;
    set_state(&lab, name, "closed").await?;
    lab.memory.borrow_mut().clear();
    lab.arrives.set(true);
    let told = rounds_at(&lab, COUNT_AFTER, 1, ok_send).await;
    check(
        (told.sent, told.folded) == (1, PAGE - 1),
        "after a restart the owed count leaves, without the one that a person closed",
    )?;
    let arrived = total(&lab, "folded").await?;
    check(
        arrived == PAGE as i64 - 1,
        "an alert that arrives between the read and the mark is not marked",
    )?;
    lab.memory.borrow_mut().clear();
    check(rounds_at(&lab, 0, ATTEMPTS, ok_send).await.sent == 0, "the count leaves once")?;
    check(
        rounds_at(&lab, COUNT_AFTER, ATTEMPTS, ok_send).await.sent == 0,
        "a group has one count in the hour, the one that arrived waits",
    )?;
    set_state(&lab, name, "acknowledged").await?;
    rounds_at(&lab, HOUR - COUNT_AFTER - COUNT_AFTER, 1, ok_send).await;
    check(
        total(&lab, "sent").await? == (PAGE + ATTEMPTS) as i64,
        "with its places back, the one that arrived and the one opened again leave",
    )?;
    check(count(&lab, *shut, "sent").await? == 1, "one row of the one opened again")
}


async fn never_taken(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = still_lab(path, "refused").await?;
    seed_many(&lab, 0..TEN + PAGE, ONE_PC).await?;
    let first = rounds_at(&lab, 0, 1, count_refused).await;
    let tried = rounds_at(&lab, COUNT_AFTER, 1, count_refused).await;
    check((first.sent, tried.failed, tried.folded) == (PAGE, 1, 0), "a refused count marks nothing")?;
    let waits = rounds_at(&lab, 0, 1, count_refused).await;
    check((waits.sent, waits.failed) == (0, 0), "it waits before its next try")?;
    let second = rounds_at(&lab, HOUR - COUNT_AFTER, 1, count_refused).await;
    let third = rounds_at(&lab, HOUR, 1, count_refused).await;
    check(
        (second.sent, third.sent, total(&lab, "folded").await?) == (PAGE, PAGE, 0),
        "a count refused for ever: the alerts leave five an hour",
    )
}


async fn in_order(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = still_lab(path, "order").await?;
    seed_many(&lab, 0..TEN, OTHER_PC).await?;
    rounds_at(&lab, 1, 0, ok_send).await;
    seed_many(&lab, TEN..TEN + TEN, ONE_PC).await?;
    rounds_at(&lab, 0, ATTEMPTS + 1, ok_send).await;
    let first = rounds_at(&lab, COUNT_AFTER, 1, pc2_send).await;
    let second = rounds_at(&lab, 0, 1, pc1_send).await;
    check(
        (first.folded, first.failed, second.folded, second.failed) == (PAGE, 0, PAGE, 0),
        "two groups: the one that waits longest is counted first, one count a round",
    )?;
    let large = still_lab(path, "large").await?;
    let last = (MAX_COUNTED_ALERTS + PAGE) as i64;
    run(&large, MANY_SQL, vec![Param::Int(0), Param::Int(last), Param::Time(large.clock.get())]).await?;
    run(&large, ONE_RULE_SQL, Vec::new()).await?;
    rounds_at(&large, 0, 1, ok_send).await;
    let most = rounds_at(&large, COUNT_AFTER, 1, ok_send).await.folded;
    check(most == MAX_COUNTED_ALERTS, "a message counts at most 10 000 alerts")?;
    check(
        (rounds_at(&large, 0, 1, ok_send).await.sent, total(&large, "sent").await?) == (0, PAGE as i64),
        "the one left waits for its place",
    )
}


async fn not_late(path: &Path) -> Result<(), Box<dyn Error>> {
    let lab = still_lab(path, "notlate").await?;
    seed_many(&lab, 0..TEN + TEN, ONE_PC).await?;
    rounds_at(&lab, 0, 1, ok_send).await;
    rounds_at(&lab, BEFORE_RESTART, 0, ok_send).await;
    seed_burst(&lab, DECOY, OTHER_PC).await?;
    lab.memory.borrow_mut().clear();
    let told = rounds_at(&lab, SIX_MINUTES - BEFORE_RESTART, ATTEMPTS, no_line_send).await;
    check(
        (told.sent, told.failed) == (1, 0),
        "a restart six minutes after a burst gives no line about late messages",
    )?;
    rounds_at(&lab, COUNT_AFTER - SIX_MINUTES, 1, ok_send).await;
    check(total(&lab, "folded").await? == (TEN + PAGE) as i64, "the burst is counted")?;
    let since = lab.clock.get().ok_or("no clock")?;
    lab.memory.borrow_mut().values_mut().for_each(|kept| {
        kept.cut = Some(Cut { since, until: None });
    });
    seed_many(&lab, DECOY + 1..DECOY + 1 + ATTEMPTS, OTHER_PC).await?;
    let late = rounds_at(&lab, SIX_MINUTES, 1, line_send).await;
    check(
        (late.sent, late.failed) == (ATTEMPTS + 1, 0),
        "the line about late messages counts two, not those already counted",
    )
}


async fn scenario(path: &Path) -> Result<(), Box<dyn Error>> {
    sent_once(path).await?;
    capped(path).await?;
    below_cap(path).await?;
    outage(path).await?;
    full(path).await?;
    late(path).await?;
    closed(path).await?;
    platform_closed(path).await?;
    timed(path).await?;
    burst(path).await?;
    window(path).await?;
    groups(path).await?;
    scopes(path).await?;
    counted_once(path).await?;
    never_taken(path).await?;
    in_order(path).await?;
    not_late(path).await
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [settings] => {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            match runtime.block_on(scenario(Path::new(settings))) {
                Ok(()) => Ok(ExitCode::SUCCESS),
                Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
            }
        }
        _ => writeln!(stderr(), "{USAGE}").map(|()| ExitCode::FAILURE),
    }
}
