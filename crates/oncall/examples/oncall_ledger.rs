use chrono::{DateTime, Utc};
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use oncall::alert::{Cell, FailureReason, Outcome, Param, Statement};
use oncall::alert_source::SourceSettings;
use oncall::backend::execute;
use oncall::dispatch::{dispatch_round, DispatchContext, DispatchCounts, NotifySettings};
use oncall::error::{TransportError, TransportKind};
use oncall::limits::MAX_HELD_ALERTS;
use oncall::model::{Channel, Message};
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


const HOURS_AGO: i64 = 2;


const LATE_WORDS: &str = "Messages were held";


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


/// Refuses a line whose number is not the one of the scenario.
fn line_send(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains(LATE_WORDS) && !message.body.contains(": 2 alerts are late") {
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
}


async fn open_lab(path: &Path, name: &str) -> Result<Lab, Box<dyn Error>> {
    let settings = parse_settings(&std::fs::read_to_string(path)?, &path.display().to_string())?;
    let client = connect(&settings).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, DEADLINE).await?;
    let tenant = format!("ledger{}{}", Utc::now().timestamp_micros(), name);
    let dir = tempdir()?;
    std::fs::write(
        dir.path().join("hook.yaml"),
        format!("name: pager\ntenant: {tenant}\nkind: webhook\ntarget: https://localhost:1/hook\n"),
    )?;
    let scope = tenant_scope(&tenant)?;
    Ok(Lab {
        client,
        tenant,
        scope,
        dir,
        memory: RefCell::default(),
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
        channels: vec!["hook.yaml".to_owned()],
        send_names: vec!["page".to_owned()],
        max_per_round: PAGE,
        max_attempts: ATTEMPTS,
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
        holder: &holder,
        send,
        now: &Utc::now,
        rounds: &Counter::new(0),
        memory: &lab.memory,
        still_enabled: &|| true,
        audit: &|_entry| Ok(()),
    };
    let client = &lab.client;
    let mut exec = |scope: &TenantScope, statement: Statement| execute(client, DEADLINE, scope.clone(), statement);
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


async fn scenario(path: &Path) -> Result<(), Box<dyn Error>> {
    sent_once(path).await?;
    capped(path).await?;
    below_cap(path).await?;
    outage(path).await?;
    full(path).await?;
    late(path).await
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
