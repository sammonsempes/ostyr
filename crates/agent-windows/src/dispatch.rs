//! The admin command worker: `Ping` and `CollectStatus` run here, one order at a time, each audited once.

use crate::agent_file::platform_openers;
use crate::install::hex_text;
use crate::isolation::{isolate_order, isolation_head, IsolationEnv};
use crate::settings::{alphabet_text, parse_settings, settings_path, validate_settings, MAX_SETTINGS_BYTES};
use crate::types::{LastIsolate, OpenFn, Settled, StatusFn};
use agent_channel::model::ExecuteRefusal;
use agent_channel::types::ExecuteFn;
use core_audit::log::{append_declared, AuditLog};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{reload_entry, ReloadContext};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use sys_windows::service_plan::executable_digest;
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


/// The declared audit keys of every command record: the reload keys plus `filters`, else `filters` is stored redacted.
pub const COMMAND_DECLARED_KEYS: [&str; 7] = ["result", "diff", "reason", "changed_settings", "changed_files", "diff_sha256", "filters"];


pub const PING_STATUS: &str = "pong";


/// The two actions this agent runs itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminKind {
    Ping,
    CollectStatus,
    Isolate,
}


/// One verified command handed to the worker: its kind and its sequence only, never the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminOrder {
    pub kind: AdminKind,
    pub sequence: u64,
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
}


pub fn kind_name(kind: AdminKind) -> &'static str {
    match kind {
        AdminKind::Ping => "ping",
        AdminKind::CollectStatus => "collect_status",
        AdminKind::Isolate => "isolate",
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
                sequence: command.sequence,
            },
        )
    })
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


/// Runs one order; the success text is the status line of the audit, and the filters word is set only after an `Isolate` looked at them.
pub async fn run_settled(env: &AdminEnv, order: AdminOrder) -> Settled {
    match order.kind {
        AdminKind::Ping => (Ok(PING_STATUS.to_owned()), None),
        AdminKind::CollectStatus => {
            let state_dir = env.state_dir.clone();
            let status = env.status;
            let read = tokio::task::spawn_blocking(move || status(&state_dir)).await.unwrap_or_else(|failure| {
                error!(%failure, "the status read did not finish");
                Err(REASON_SETTINGS_UNREADABLE)
            });
            match read {
                Ok(tail) => {
                    let head = isolation_head(&env.isolation).await;
                    let last = last_isolate_text(&*env.last_isolate.lock().await);
                    (Ok(format!("{head} {last} {tail}")), None)
                }
                Err(reason) => (Err(reason), None),
            }
        }
        AdminKind::Isolate => isolate_order(&env.isolation).await,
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
    let base = reload_entry(
        context,
        if reason.is_none() { Outcome::Success } else { Outcome::Failure },
        [("result", result.to_owned()), ("reason", reason.map_or_else(String::new, str::to_owned))],
    );
    NewEntry {
        action: format!("command.{kind}"),
        target: format!("sequence {}", order.sequence),
        request_id: format!("command-{kind}-{}", order.sequence),
        justification: status,
        parameters: std::iter::once(("result", result))
            .chain(reason.map(|fixed| ("reason", fixed)))
            .chain(filters.map(|state| ("filters", state)))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
        ..base
    }
}


/// Runs the order and audits kind, sequence and result once, through the audit opened at start; a successful isolation asks the channel to redial.
pub async fn settle_order(env: &AdminEnv, order: AdminOrder) {
    let (outcome, filters) = run_settled(env, order).await;
    let kind = kind_name(order.kind);
    let sequence = order.sequence;
    let result = if outcome.is_ok() { "ok" } else { "failed" };
    info!(kind, sequence, result, "admin command settled");
    append_declared(&env.audit, command_entry(&env.context, order, &outcome, filters), &COMMAND_DECLARED_KEYS)
        .inspect_err(|failure| error!(%failure, "command audit failed"))
        .ok();
    if order.kind == AdminKind::Isolate {
        *env.last_isolate.lock().await = Some((sequence, outcome.as_ref().map(|_status| ()).map_err(|reason| *reason)));
    }
    if order.kind == AdminKind::Isolate && outcome.is_ok() {
        env.restart.notify_one();
    }
}


/// One worker, orders one at a time; once `stopping` is set queued orders are logged lost, the one in flight is settled. Returns the settled count.
pub async fn run_admin_worker(mut orders: Receiver<AdminOrder>, env: &AdminEnv, stopping: &AtomicBool, max_polls: u64) -> u64 {
    let mut settled = 0;
    let mut polls = 0;
    let mut open = true;
    while open && polls < max_polls.min(MAX_ORDER_POLLS) {
        polls += 1;
        match orders.recv().await {
            Some(order) if stopping.load(Ordering::SeqCst) => {
                let kind = kind_name(order.kind);
                let sequence = order.sequence;
                warn!(kind, sequence, "admin command not started at stop, command lost");
            }
            Some(order) => {
                settle_order(env, order).await;
                settled += 1;
            }
            None => open = false,
        }
    }
    settled
}
