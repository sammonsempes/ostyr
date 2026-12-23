//! The admin command worker: `Ping` and `CollectStatus` run here, one order at a time, each audited once.

use crate::agent_file::platform_openers;
use crate::deploy_slot::{settle_deploy, DeployEnv};
use crate::desktop_unit::{capability_text, SERVICE_READ_FN};
use crate::envelope::{own_line, OwnLine};
use crate::install::hex_text;
use crate::isolation::{
    apply_order, isolate_order, isolation_head, joined, prepare, IsolationEnv, REASON_AUDIT_UNAVAILABLE, REASON_WORKER_LOST,
    REASON_WORKER_UNAVAILABLE,
};
use crate::outcome::{result_of, write_line, write_outcome, OutcomeSink};
use crate::policy_change::{applied_text, begin_policy, policy_fields, PolicyEnv};
use crate::settings::{alphabet_text, parse_settings, settings_path, validate_settings, MAX_SETTINGS_BYTES};
use crate::types::{LastIsolate, OpenFn, PolicyDone, PolicyRun, Settled, StatusFn, TerminateFn};
use crate::update_stage::{settle_update, StageEnv};
use agent_channel::blocking::start_on_thread;
use agent_channel::error::BlockingError;
use agent_channel::model::{CommandKind, ExecuteRefusal};
use agent_channel::types::ExecuteFn;
use agent_command::model::{Action, Command, KeyClass};
use core_audit::log::{append_declared, AuditLog};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{reload_entry, ReloadContext};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use sys_windows::process_judge::{outcome_code, outcome_word, NIL_BOOT_ID};
use sys_windows::service_plan::executable_digest;
use sys_windows::types::{ExpectedProcess, KillOutcome};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::{Mutex, Notify};
use tracing::{error, info, warn};


pub const ADMIN_QUEUE: usize = 8;


pub const MAX_ORDER_POLLS: u64 = u64::MAX / 2;


pub const COMMAND_MODULE: &str = "agent_windows_command";


pub const AGENT_WINDOWS_VERSION: &str = env!("CARGO_PKG_VERSION");


pub const REASON_SETTINGS_REFUSED: &str = "settings_refused";


pub const REASON_SETTINGS_UNREADABLE: &str = "settings_unreadable";


pub const REASON_SETTINGS_INVALID: &str = "settings_invalid";


/// The declared audit keys of every command record: the reload keys plus `filters` and the desktop keys `requester`, `session_id`, `sid`, else they are stored redacted.
pub const COMMAND_DECLARED_KEYS: [&str; 11] = [
    "result",
    "diff",
    "reason",
    "changed_settings",
    "changed_files",
    "diff_sha256",
    "origin",
    "filters",
    "requester",
    "session_id",
    "sid",
];


pub const PING_STATUS: &str = "pong";


/// `run_settled` never runs an `Update` nor a `DeployPackage`: the threads of `settle_update` and `settle_deploy` do.
pub const REASON_USAGE: &str = "usage";


/// The thread name of the CollectStatus settings read.
pub const STATUS_THREAD: &str = "status-read";


pub const STARTED_ACTION: &str = "command.isolate.started";


pub const STARTED_RESULT: &str = "started";


/// The thread name of the `Kill` terminate call.
pub const KILL_THREAD: &str = "kill-terminate";


/// The process a `Kill` order names: its id and creation time in Unix milliseconds; the boot id is checked at admission and never carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillTarget {
    pub process_id: u32,
    pub start_millis: u64,
}


/// The actions this agent runs itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminKind {
    Ping,
    CollectStatus,
    Isolate,
    Kill(KillTarget),
    ChangePolicy,
    Update,
    AvScan,
    DeployPackage,
}


/// One verified command handed to the worker: its kind and its sequence only, never the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminOrder {
    pub kind: AdminKind,
    pub key_class: KeyClass,
    pub sequence: u64,
    pub issued_at: u64,
}


/// What the worker needs: the state directory, the status read, the audit opened at start and the context of its records.
pub struct AdminEnv {
    pub state_dir: PathBuf,
    pub status: StatusFn,
    pub audit: Arc<AuditLog<File>>,
    pub context: ReloadContext,
    pub isolation: IsolationEnv,
    pub restart: Arc<Notify>,
    pub last_isolate: Mutex<LastIsolate>,
    pub outcomes: Arc<OutcomeSink>,
    pub terminate: TerminateFn,
    pub policy: Arc<PolicyEnv>,
    pub update: Arc<StageEnv>,
    pub deploy: Arc<DeployEnv>,
}


/// Off Windows no process can be judged or ended: a fixed non-`Killed` outcome.
#[cfg(not(windows))]
pub fn process_missing_terminate(_process_id: u32, _expected: &ExpectedProcess) -> KillOutcome {
    KillOutcome::OpenFailed(0)
}


#[cfg(windows)]
pub const TERMINATE_FN: TerminateFn = sys_windows::process_native::terminate_judged;


#[cfg(not(windows))]
pub const TERMINATE_FN: TerminateFn = process_missing_terminate;


pub fn kind_name(kind: AdminKind) -> &'static str {
    match kind {
        AdminKind::Ping => "ping",
        AdminKind::CollectStatus => "collect_status",
        AdminKind::Isolate => "isolate",
        AdminKind::Kill(_) => "kill",
        AdminKind::ChangePolicy => "change_policy",
        AdminKind::Update => "update",
        AdminKind::AvScan => "av_scan",
        AdminKind::DeployPackage => "deploy_package",
    }
}


/// The outcome word of an admin kind; total.
pub fn command_kind(kind: AdminKind) -> CommandKind {
    match kind {
        AdminKind::Ping => CommandKind::Ping,
        AdminKind::CollectStatus => CommandKind::CollectStatus,
        AdminKind::Isolate => CommandKind::Isolate,
        AdminKind::Kill(_) => CommandKind::Kill,
        AdminKind::ChangePolicy => CommandKind::ChangePolicy,
        AdminKind::Update => CommandKind::Update,
        AdminKind::AvScan => CommandKind::AvScan,
        AdminKind::DeployPackage => CommandKind::DeployPackage,
    }
}


pub fn admin_queue() -> (Sender<AdminOrder>, Receiver<AdminOrder>) {
    channel(ADMIN_QUEUE)
}


/// Queues one order; a full or closed queue is `Busy` (the command is lost, its sequence consumed).
pub fn queue_order(queue: &Sender<AdminOrder>, order: AdminOrder) -> Result<(), ExecuteRefusal> {
    queue.try_send(order).map_err(|refused| {
        let kind = kind_name(order.kind);
        let sequence = order.sequence;
        let closed = matches!(refused, TrySendError::Closed(_));
        warn!(kind, sequence, closed, "admin command refused, command lost");
        ExecuteRefusal::Busy
    })
}


/// The executor of one kind: it only queues and returns at once.
pub fn admin_execute_fn(queue: Sender<AdminOrder>, kind: AdminKind) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| {
        queue_order(
            &queue,
            AdminOrder {
                kind,
                key_class: command.key_class,
                sequence: command.sequence,
                issued_at: command.issued_at,
            },
        )
    })
}


/// The target of a verified `Kill` command: only a nil boot id (a Windows device has none) is admitted, any other command is `Invalid`; nothing of the id is logged.
pub fn kill_target(command: &Command) -> Result<KillTarget, ExecuteRefusal> {
    match &command.action {
        Action::Kill {
            process_id,
            start_ticks,
            boot_id,
        } if boot_id == NIL_BOOT_ID => Ok(KillTarget {
            process_id: *process_id,
            start_millis: *start_ticks,
        }),
        _ => {
            let sequence = command.sequence;
            warn!(kind = "kill", sequence, "kill command refused at admission");
            Err(ExecuteRefusal::Invalid)
        }
    }
}


/// The executor of `Kill`: it checks the target, queues the order and returns at once.
pub fn kill_execute_fn(queue: Sender<AdminOrder>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| {
        let target = kill_target(&command)?;
        queue_order(
            &queue,
            AdminOrder {
                kind: AdminKind::Kill(target),
                key_class: command.key_class,
                sequence: command.sequence,
                issued_at: command.issued_at,
            },
        )
    })
}


/// The settled result of one terminate answer: `Ok` only for `Killed`, else the fixed word; a system code is logged as a number only.
pub fn kill_settled(process_id: u32, outcome: &KillOutcome) -> Settled {
    let word = outcome_word(outcome);
    let code = outcome_code(outcome);
    if let Some(number) = code {
        warn!(process_id, number, word, "kill refused with a system code");
    }
    match outcome {
        KillOutcome::Killed => (Ok(process_id.to_string()), None),
        _ => (Err(word), None),
    }
}


/// The reason of a kill thread that did not give an answer: none ran, or the state is unknown; never `ok`, never retried.
pub fn kill_blocked(failure: &BlockingError) -> &'static str {
    match failure {
        BlockingError::Unavailable { .. } => REASON_WORKER_UNAVAILABLE,
        BlockingError::Lost => REASON_WORKER_LOST,
    }
}


/// Judges and ends the process on its own named thread (the wait is up to `KILL_WAIT_MILLIS`), once.
pub async fn kill_order(env: &AdminEnv, target: KillTarget) -> Settled {
    let terminate = env.terminate;
    let process_id = target.process_id;
    let expected = ExpectedProcess {
        start_millis: target.start_millis,
        boot_id: NIL_BOOT_ID.to_owned(),
    };
    let started = start_on_thread(env.isolation.spawn, KILL_THREAD, move || terminate(process_id, &expected));
    match joined(started).await {
        Ok(outcome) => kill_settled(process_id, &outcome),
        Err(failure) => {
            error!(%failure, process_id, "the kill did not finish");
            (Err(kill_blocked(&failure)), None)
        }
    }
}


/// The `last_isolate` words of the status line: this run only, `none` before the first Isolate order settled.
pub fn last_isolate_text(last: &LastIsolate) -> String {
    match last {
        None => "last_isolate=none last_isolate_sequence=none".to_owned(),
        Some((sequence, Ok(()))) => format!("last_isolate=ok last_isolate_sequence={sequence}"),
        Some((sequence, Err(reason))) => format!("last_isolate=failed:{reason} last_isolate_sequence={sequence}"),
    }
}


/// Reads `settings.yaml` once through the judged open, at most `MAX_SETTINGS_BYTES + 1` bytes, and parses, validates and digests exactly those bytes.
pub fn collect_status(state_dir: &Path, open: OpenFn) -> Result<String, &'static str> {
    let path = settings_path(state_dir);
    let name = path.display().to_string();
    let handle = open(&path).map_err(|_| REASON_SETTINGS_REFUSED)?;
    let mut bytes = Vec::new();
    handle
        .take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| REASON_SETTINGS_UNREADABLE)?;
    let within = bytes.len() as u64 <= MAX_SETTINGS_BYTES;
    let text = alphabet_text(&bytes, &name).map_err(|_| REASON_SETTINGS_INVALID)?;
    let settings = parse_settings(&text, &name).map_err(|_| REASON_SETTINGS_INVALID)?;
    validate_settings(&settings).map_err(|_| REASON_SETTINGS_INVALID)?;
    if within {
        Ok(format!(
            "version={AGENT_WINDOWS_VERSION} settings_sha256={}",
            hex_text(&executable_digest(&bytes))
        ))
    } else {
        Err(REASON_SETTINGS_INVALID)
    }
}


/// `collect_status` over the platform's judged open: the one place the worker reads the settings file.
pub fn judged_status(state_dir: &Path) -> Result<String, &'static str> {
    collect_status(state_dir, platform_openers().trusted)
}


/// The status read of production: the judged one.
pub const STATUS_FN: StatusFn = judged_status;


/// The settings read of a `CollectStatus` on its own named thread; a thread that cannot start or is lost is `settings_unreadable`.
pub async fn read_settings(env: &AdminEnv) -> Result<String, &'static str> {
    let state_dir = env.state_dir.clone();
    let status = env.status;
    let started = start_on_thread(env.isolation.spawn, STATUS_THREAD, move || status(&state_dir));
    joined(started).await.unwrap_or_else(|failure| {
        error!(%failure, "the status read did not finish");
        Err(REASON_SETTINGS_UNREADABLE)
    })
}


/// Runs one order without its audit records: an `Isolate` here has no write-ahead, `settle_order` is the audited path.
pub async fn run_settled(env: &AdminEnv, order: AdminOrder) -> Settled {
    match order.kind {
        AdminKind::Ping => (Ok(PING_STATUS.to_owned()), None),
        AdminKind::CollectStatus => {
            let read = read_settings(env).await;
            match read {
                Ok(tail) => {
                    let head = isolation_head(&env.isolation).await;
                    let last = last_isolate_text(&*env.last_isolate.lock().await);
                    let desktop = capability_text(SERVICE_READ_FN);
                    (Ok(format!("{head} {last} {tail} {desktop}")), None)
                }
                Err(reason) => (Err(reason), None),
            }
        }
        AdminKind::Isolate => isolate_order(&env.isolation).await,
        AdminKind::Kill(target) => kill_order(env, target).await,
        AdminKind::ChangePolicy => policy_settled(begin_policy(env, order).await),
        AdminKind::Update | AdminKind::AvScan | AdminKind::DeployPackage => (Err(REASON_USAGE), None),
    }
}


/// `run_settled` without the filters word.
pub async fn run_order(env: &AdminEnv, order: AdminOrder) -> Result<String, &'static str> {
    run_settled(env, order).await.0
}


/// The audit record of a settled order: fixed words and the status line only, never the command.
pub fn command_entry(context: &ReloadContext, order: AdminOrder, outcome: &Result<String, &'static str>, filters: Option<&str>) -> NewEntry {
    let kind = kind_name(order.kind);
    let (result, reason, status) = match outcome {
        Ok(text) => ("ok", None, Some(text.clone())),
        Err(fixed) => ("failed", Some(*fixed), None),
    };
    let justification = match order.kind {
        AdminKind::Kill(target) => Some(target.process_id.to_string()),
        AdminKind::Ping
        | AdminKind::CollectStatus
        | AdminKind::Isolate
        | AdminKind::ChangePolicy
        | AdminKind::Update
        | AdminKind::AvScan
        | AdminKind::DeployPackage => status,
    };
    let base = reload_entry(
        context,
        if reason.is_none() { Outcome::Success } else { Outcome::Failure },
        [("result", result.to_owned()), ("reason", reason.map_or_else(String::new, str::to_owned))],
    );
    NewEntry {
        action: format!("command.{kind}"),
        target: format!("sequence {}", order.sequence),
        request_id: format!("command-{kind}-{}", order.sequence),
        justification,
        parameters: std::iter::once(("result", result))
            .chain(reason.map(|fixed| ("reason", fixed)))
            .chain(filters.map(|state| ("filters", state)))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
        ..base
    }
}


/// The write-ahead record of an `Isolate` order whose checks passed: it says only that the order is about to touch the filters.
pub fn started_entry(context: &ReloadContext, order: AdminOrder) -> NewEntry {
    let kind = kind_name(order.kind);
    let base = reload_entry(
        context,
        Outcome::Success,
        [("result", STARTED_RESULT.to_owned()), ("reason", String::new())],
    );
    NewEntry {
        action: STARTED_ACTION.to_owned(),
        target: format!("sequence {}", order.sequence),
        request_id: format!("command-{kind}-{}", order.sequence),
        parameters: std::iter::once(("result".to_owned(), STARTED_RESULT.to_owned())).collect(),
        ..base
    }
}


/// Audits a settled order once and runs what follows it: the isolation word of the status line, and the redial after a successful isolation.
pub async fn finish_order(env: &AdminEnv, order: AdminOrder, settled: Settled) {
    let line_result = result_of(&settled);
    let (outcome, filters) = settled;
    let kind = kind_name(order.kind);
    let sequence = order.sequence;
    let result = if outcome.is_ok() { "ok" } else { "failed" };
    info!(kind, sequence, result, "admin command settled");
    append_declared(&env.audit, command_entry(&env.context, order, &outcome, filters), &COMMAND_DECLARED_KEYS)
        .inspect_err(|failure| error!(%failure, "command audit failed"))
        .ok();
    if order.kind == AdminKind::Isolate {
        *env.last_isolate.lock().await = Some((sequence, line_result));
    }
    if order.kind == AdminKind::Isolate && outcome.is_ok() {
        env.restart.notify_one();
    }
    write_outcome(&env.outcomes, env.isolation.spawn, order, line_result).await;
}


/// An `Isolate` order: the checks, then the write-ahead record, then the filters; a record that cannot be written means no filter is touched and no other record is made.
pub async fn settle_isolate(env: &AdminEnv, order: AdminOrder) {
    match prepare(&env.isolation) {
        Err(reason) => finish_order(env, order, (Err(reason), None)).await,
        Ok(plan) => match append_declared(&env.audit, started_entry(&env.context, order), &COMMAND_DECLARED_KEYS) {
            Ok(_) => finish_order(env, order, apply_order(&env.isolation, plan).await).await,
            Err(failure) => {
                let sequence = order.sequence;
                error!(%failure, sequence, "isolate not started, its audit record could not be written");
                *env.last_isolate.lock().await = Some((sequence, Err(REASON_AUDIT_UNAVAILABLE)));
                write_outcome(&env.outcomes, env.isolation.spawn, order, Err(REASON_AUDIT_UNAVAILABLE)).await;
            }
        },
    }
}


/// Runs the order and audits kind, sequence and result once, through the audit opened at start; an `Isolate` writes its `.started` record first.
pub async fn settle_order(env: &AdminEnv, order: AdminOrder) {
    match order.kind {
        AdminKind::Isolate => settle_isolate(env, order).await,
        AdminKind::Update => settle_update(env, order).await,
        AdminKind::DeployPackage => settle_deploy(env, order).await,
        AdminKind::Ping | AdminKind::CollectStatus | AdminKind::Kill(_) | AdminKind::ChangePolicy | AdminKind::AvScan => {
            finish_order(env, order, run_settled(env, order).await).await
        }
    }
}


/// The settled result of a finished policy change: the status text or the closed word.
pub fn policy_settled(done: PolicyDone) -> Settled {
    let (_, _, result) = done;
    (result.as_ref().map(applied_text).map_err(|word| *word), None)
}


/// Audits a finished policy change like any order, then spools its `policy_applied` or `policy_refused` line, dated by its own append.
pub async fn finish_policy(env: &AdminEnv, done: PolicyDone) {
    let order = done.0;
    let fields = policy_fields(&done);
    finish_order(env, order, policy_settled(done)).await;
    let line = own_line(OwnLine::AgentPolicy, (env.outcomes.now)(), fields);
    write_line(&env.outcomes, env.isolation.spawn, order, line).await;
}


/// What the worker waits on beside its queue when no policy change runs: nothing.
pub fn idle_policy() -> PolicyRun {
    Box::pin(std::future::pending())
}


/// One worker. A policy change waits on its own thread, so the worker keeps taking orders meanwhile (a second policy order is `busy`); once `stopping` is set queued orders are logged lost, the ones in flight are settled. Returns the settled count.
pub async fn run_admin_worker(mut orders: Receiver<AdminOrder>, env: &AdminEnv, stopping: &AtomicBool, max_polls: u64) -> u64 {
    let mut settled = 0;
    let mut polls = 0;
    let mut open = true;
    let mut running = false;
    let mut flight = idle_policy();
    while open && polls < max_polls.min(MAX_ORDER_POLLS) {
        polls += 1;
        tokio::select! {
            done = &mut flight, if running => {
                finish_policy(env, done).await;
                flight = idle_policy();
                running = false;
                settled += 1;
            }
            received = orders.recv() => match received {
                Some(order) if stopping.load(Ordering::SeqCst) => {
                    let kind = kind_name(order.kind);
                    let sequence = order.sequence;
                    warn!(kind, sequence, "admin command not started at stop, command lost");
                }
                Some(order) if order.kind == AdminKind::ChangePolicy && running => {
                    finish_policy(env, begin_policy(env, order).await).await;
                    settled += 1;
                }
                Some(order) if order.kind == AdminKind::ChangePolicy => {
                    flight = begin_policy(env, order);
                    running = true;
                }
                Some(order) => {
                    settle_order(env, order).await;
                    settled += 1;
                }
                None => open = false,
            },
        }
    }
    if running {
        finish_policy(env, flight.await).await;
        settled += 1;
    }
    settled
}
