//! The single deploy slot, the thread that holds it and the winget lock it shares with the rounds: the admin worker claims, starts and returns.

use crate::deploy_marker::{forget_marker, marker_goes, Marker};
use crate::deploy_restart::{forget_key, key_goes, RestartKeys};
use crate::deploy_state::{forget_deploy_state, previous_text, DeployState, DEPLOY_STATE_FILE};
use crate::deploy_words::{
    NOTE_CAUSE, NOTE_KEY_KEPT, NOTE_MARKER_KEPT, WORD_APPLY_FAILED, WORD_BUSY, WORD_INSTALL_DEADLINE, WORD_INTERRUPTED, WORD_LOCK_BUSY, WORD_OK,
    WORD_STATE_CORRUPT, WORD_UNSUPPORTED,
};
use crate::dispatch::{command_entry, finish_order, queue_order, AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE, COMMAND_DECLARED_KEYS};
use crate::error::DeployRunError;
use crate::outcome::OutcomeSink;
use crate::types::{ClockFn, DeployBodyFn, DeployStepFn, HookFn, LinksFn, LocateFn, OpenFn, ProtectFn, RegistryFn, ServiceReadFn, WingetLock};
use crate::update_stage::{audit_logged, entry_exists, settle_with, StageEnv, PENDING_FILE, UPDATE_DIR};
use agent_channel::model::ExecuteRefusal;
use agent_channel::types::ExecuteFn;
use agent_command::model::{Action, Command, PackageManager};
use core_audit::log::{append_declared, AuditLog};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{reload_entry, ReloadContext};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use tokio::sync::mpsc::Sender;
use tracing::{error, info, warn};


pub const DEPLOY_THREAD: &str = "ostyr-deploy";


/// The intent record: the slot is held and nothing has run yet.
pub const ACCEPTED_DEPLOY_ACTION: &str = "command.deploy_package.accepted";


pub const ACCEPTED_RESULT: &str = "accepted";


/// The second intent record: every check passed, the state file is written, the installer is about to run.
pub const STARTED_DEPLOY_ACTION: &str = "command.deploy.started";


pub const STARTED_DEPLOY_RESULT: &str = "started";


/// The intent record of a rollback: every check passed, the previous version is about to be installed.
pub const ROLLBACK_DEPLOY_ACTION: &str = "command.deploy.rollback";


/// The record that follows a settled one when the marker of the package or its restart key could not be deleted.
pub const MARKER_DEPLOY_ACTION: &str = "command.deploy.marker";


pub const KEPT_MARKER_RESULT: &str = "kept";


/// The record of a run the end of the service cut, or of a state file that tells no run, written at the next start.
pub const INTERRUPTED_DEPLOY_ACTION: &str = "command.deploy.interrupted";


const INTERRUPTED_RESULT: &str = "failed";


/// How long the deploy thread waits for a round that is running winget.
pub const LOCK_WAIT_SECONDS: u64 = 60;


const LOCK_WAIT_MILLIS: u64 = LOCK_WAIT_SECONDS * 1_000;


/// The cap of the wait loop, whatever the clock says.
pub const MAX_LOCK_LOOKS: u64 = LOCK_WAIT_MILLIS / crate::policy_change::POLICY_POLL_MILLIS + 1;


/// What a verified `DeployPackage` asks for, under the identity its outcome line carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployOrder {
    pub order: AdminOrder,
    pub manager: PackageManager,
    pub package: String,
    pub version: String,
    pub service: Option<String>,
    pub settle_seconds: u32,
}


/// How a deploy body ended: a stop writes no outcome line, the next start reports the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeployEnd {
    Settled(Result<(), &'static str>),
    Stopped,
}


/// What the deploy thread needs; the slot and the waiting orders are shared with the executor, `winget` with the rounds, `stop` is the service's flag.
pub struct DeployEnv {
    pub state_dir: PathBuf,
    pub slot: AtomicBool,
    pub pending: Mutex<VecDeque<DeployOrder>>,
    pub winget: WingetLock,
    pub stop: Arc<AtomicBool>,
    pub clock: ClockFn,
    pub pause: HookFn,
    pub body: DeployBodyFn,
    pub run: Arc<DeployStepFn>,
    pub locate: LocateFn,
    pub service: ServiceReadFn,
    pub registry: RegistryFn,
    pub restart: RestartKeys,
    pub protect: ProtectFn,
    pub open: OpenFn,
    pub links: LinksFn,
}


/// What one run leaves beside its end: `announce` and `rollback` write its intent records, `state_created` says the state file is its own, `marker` what it knows of the marker of its package, `key_made` that the restart key is its own, `notes` are fixed words and exit codes for the settled record.
pub struct DeployTrail<'a> {
    pub announce: &'a dyn Fn(&DeployState) -> bool,
    pub rollback: &'a dyn Fn(&DeployState, &'static str) -> bool,
    pub state_created: Cell<bool>,
    pub marker: Cell<Marker>,
    pub key_made: Cell<bool>,
    pub notes: RefCell<Vec<String>>,
}


pub fn note(trail: &DeployTrail<'_>, text: String) {
    trail.notes.borrow_mut().push(text);
}


/// Frees the single deploy slot at any end of the deploy thread or a refused start.
pub struct DeploySlotGuard(pub Arc<DeployEnv>);


impl Drop for DeploySlotGuard {
    fn drop(&mut self) {
        self.0.slot.store(false, Ordering::SeqCst);
    }
}


/// The body of a run on the console: nothing is run.
pub fn unsupported_body(_env: &DeployEnv, _deploy: &DeployOrder, _trail: &DeployTrail<'_>) -> DeployEnd {
    DeployEnd::Settled(Err(WORD_UNSUPPORTED))
}


/// The winget lock without waiting; a holder that panicked left nothing behind it, so a poisoned lock is free.
pub fn try_winget(lock: &Mutex<()>) -> Option<MutexGuard<'_, ()>> {
    match lock.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}


/// The winget lock on the thread that uses it: a stop wins over a free lock, and past `LOCK_WAIT_SECONDS` the deploy ends `lock_busy`.
pub fn lock_winget(env: &DeployEnv) -> Result<MutexGuard<'_, ()>, DeployEnd> {
    let busy = DeployEnd::Settled(Err(WORD_LOCK_BUSY));
    let started = (env.clock)();
    (0..MAX_LOCK_LOOKS)
        .find_map(|_| {
            if env.stop.load(Ordering::SeqCst) {
                Some(Err(DeployEnd::Stopped))
            } else if let Some(guard) = try_winget(&env.winget) {
                Some(Ok(guard))
            } else if (env.clock)().saturating_sub(started) >= LOCK_WAIT_MILLIS {
                Some(Err(busy))
            } else {
                (env.pause)();
                None
            }
        })
        .unwrap_or(Err(busy))
}


/// The end of a deploy whose install step gave no exit code because of time: a deadline has its word, a stop writes nothing; any other failure is the caller's to name.
pub fn install_end(failure: &DeployRunError) -> Option<DeployEnd> {
    match failure {
        DeployRunError::Deadline(_) => Some(DeployEnd::Settled(Err(WORD_INSTALL_DEADLINE))),
        DeployRunError::Stopped => Some(DeployEnd::Stopped),
        DeployRunError::Job(_) | DeployRunError::TooLarge(_) => None,
    }
}


/// The command's order, or `Invalid` for any other action.
pub fn deploy_order(command: Command) -> Result<DeployOrder, ExecuteRefusal> {
    let order = AdminOrder {
        kind: AdminKind::DeployPackage,
        key_class: command.key_class,
        sequence: command.sequence,
        issued_at: command.issued_at,
    };
    match command.action {
        Action::DeployPackage {
            manager,
            package,
            version,
            service,
            settle_seconds,
        } => Ok(DeployOrder {
            order,
            manager,
            package,
            version,
            service,
            settle_seconds,
        }),
        _ => {
            let sequence = order.sequence;
            warn!(kind = "deploy_package", sequence, "deploy command refused at admission");
            Err(ExecuteRefusal::Invalid)
        }
    }
}


/// Keeps the target until the worker takes it; at most as many as the admin queue holds.
pub fn keep_deploy(env: &DeployEnv, deploy: DeployOrder) -> Result<(), ExecuteRefusal> {
    let mut pending = env.pending.lock().unwrap_or_else(PoisonError::into_inner);
    if pending.len() >= ADMIN_QUEUE {
        let sequence = deploy.order.sequence;
        warn!(kind = "deploy_package", sequence, "deploy command refused, too many waiting");
        Err(ExecuteRefusal::Busy)
    } else {
        pending.push_back(deploy);
        Ok(())
    }
}


/// The target of this order, once.
pub fn take_deploy(env: &DeployEnv, order: AdminOrder) -> Option<DeployOrder> {
    let mut pending = env.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let position = pending.iter().position(|waiting| waiting.order == order);
    position.and_then(|index| pending.remove(index))
}


/// The executor of `DeployPackage`: keeps the target, queues the order (its identity only) and returns at once.
pub fn deploy_execute_fn(queue: Sender<AdminOrder>, env: Arc<DeployEnv>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| {
        let deploy = deploy_order(command)?;
        let order = deploy.order;
        keep_deploy(&env, deploy)?;
        queue_order(&queue, order).inspect_err(|_| {
            take_deploy(&env, order);
        })
    })
}


fn intent_entry(context: &ReloadContext, sequence: u64, step: (&str, &str), justification: String) -> NewEntry {
    let (action, result) = step;
    let base = reload_entry(context, Outcome::Success, [("result", result.to_owned()), ("reason", String::new())]);
    NewEntry {
        action: action.to_owned(),
        target: format!("sequence {sequence}"),
        request_id: format!("command-deploy_package-{sequence}"),
        justification: Some(justification),
        parameters: std::iter::once(("result".to_owned(), result.to_owned())).collect(),
        ..base
    }
}


/// The intent record, written before the thread starts: the signed package and version, bounded ASCII by the command grammar.
pub fn accepted_entry(context: &ReloadContext, deploy: &DeployOrder) -> NewEntry {
    let target = format!("package={} version={}", deploy.package, deploy.version);
    intent_entry(context, deploy.order.sequence, (ACCEPTED_DEPLOY_ACTION, ACCEPTED_RESULT), target)
}


/// The fields of the state file, each checked by its grammar.
fn state_fields(state: &DeployState) -> String {
    let previous = previous_text(state);
    let DeployState {
        package,
        version,
        installer_type,
        ..
    } = state;
    format!("package={package} version={version} installer={installer_type} previous={previous}")
}


/// The record written before the installer runs.
pub fn started_deploy_entry(context: &ReloadContext, state: &DeployState) -> NewEntry {
    let step = (STARTED_DEPLOY_ACTION, STARTED_DEPLOY_RESULT);
    intent_entry(context, state.order.sequence, step, state_fields(state))
}


/// The record written before the previous version is installed again: the run, and the failure that led there.
pub fn rollback_entry(context: &ReloadContext, state: &DeployState, cause: &str) -> NewEntry {
    let step = (ROLLBACK_DEPLOY_ACTION, STARTED_DEPLOY_RESULT);
    intent_entry(
        context,
        state.order.sequence,
        step,
        format!("{} {NOTE_CAUSE}={cause}", state_fields(state)),
    )
}


/// The record of a marker that stays (the next order installs the package once more) or of a restart key that stays (it waits for a restart).
pub fn kept_marker_entry(context: &ReloadContext, sequence: u64, kept: &str) -> NewEntry {
    let step = (MARKER_DEPLOY_ACTION, KEPT_MARKER_RESULT);
    intent_entry(context, sequence, step, kept.to_owned())
}


fn cut_entry(context: &ReloadContext, sequence: u64, reason: &str, justification: Option<String>) -> NewEntry {
    let step = (INTERRUPTED_DEPLOY_ACTION, INTERRUPTED_RESULT);
    NewEntry {
        outcome: Outcome::Failure,
        parameters: [("result", INTERRUPTED_RESULT), ("reason", reason)]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
        justification,
        ..intent_entry(context, sequence, step, String::new())
    }
}


/// The record of an interrupted run: what the owner needs to look at the package by hand.
pub fn interrupted_entry(context: &ReloadContext, state: &DeployState) -> NewEntry {
    cut_entry(context, state.order.sequence, WORD_INTERRUPTED, Some(state_fields(state)))
}


/// The record of a state file that tells no run, with the sequence when the file still names an order.
pub fn corrupt_entry(context: &ReloadContext, named: Option<AdminOrder>) -> NewEntry {
    let entry = |sequence| cut_entry(context, sequence, WORD_STATE_CORRUPT, None);
    named.map_or_else(
        || NewEntry {
            target: DEPLOY_STATE_FILE.to_owned(),
            request_id: format!("command-{DEPLOY_STATE_FILE}"),
            ..entry(0)
        },
        |order| entry(order.sequence),
    )
}


/// The settled record: the fixed word, and the notes of the run where there are some.
pub fn settled_entry(context: &ReloadContext, order: AdminOrder, result: Result<(), &'static str>, notes: &[String]) -> NewEntry {
    let base = command_entry(context, order, &result.map(|()| WORD_OK.to_owned()), None);
    let said = (!notes.is_empty()).then(|| notes.join(" "));
    NewEntry {
        justification: said.or(base.justification),
        ..base
    }
}


/// What the deploy thread runs: the body, the settled audit record, the outcome line, then the end of the state file this run created, of its restart key and of a marker no longer needed, in that order; a stopped body or a lost line leaves them all.
pub fn run_deploy(env: &DeployEnv, sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink), deploy: &DeployOrder) {
    let (audit, context, _outcomes) = sinks;
    let sequence = deploy.order.sequence;
    let announce = |state: &DeployState| audit_logged(audit, started_deploy_entry(context, state));
    let rollback = |state: &DeployState, cause| audit_logged(audit, rollback_entry(context, state, cause));
    let trail = DeployTrail {
        announce: &announce,
        rollback: &rollback,
        state_created: Cell::new(false),
        marker: Cell::new(Marker::Absent),
        key_made: Cell::new(false),
        notes: RefCell::new(Vec::new()),
    };
    match (env.body)(env, deploy, &trail) {
        DeployEnd::Settled(result) => {
            let word = result.err().unwrap_or(WORD_OK);
            info!(sequence, word, "deploy settled");
            let entry = settled_entry(context, deploy.order, result, &trail.notes.take());
            let reported = settle_with(sinks, deploy.order, entry, result);
            if trail.state_created.get() && reported {
                forget_deploy_state(&env.state_dir, env.protect);
            }
            if reported && key_goes(trail.key_made.get(), result) && !forget_key(env, &deploy.package) {
                audit_logged(audit, kept_marker_entry(context, sequence, NOTE_KEY_KEPT));
            }
            if reported && marker_goes(trail.marker.get(), result) && !forget_marker(&env.state_dir, env.protect, &deploy.package) {
                audit_logged(audit, kept_marker_entry(context, sequence, NOTE_MARKER_KEPT));
            }
        }
        DeployEnd::Stopped => warn!(sequence, "deploy ended by the stop of the service, no outcome line"),
    }
}


/// An update holds its slot, or an installed one still waits for its confirm: either ends the service, and a running install with it. The slot is read first: an update writes its marker before it frees its slot.
pub fn update_in_progress(update: &StageEnv) -> bool {
    let marked = || {
        entry_exists(&update.state_dir.join(UPDATE_DIR).join(PENDING_FILE)).unwrap_or_else(|failure| {
            warn!(kind = ?failure.kind(), "the pending marker cannot be looked up, taken as an update in progress");
            true
        })
    };
    update.slot.load(Ordering::SeqCst) || marked()
}


/// The worker's part: claims the single slot, refuses while an update is in progress, writes the intent record and starts the deploy thread, then returns at once.
pub fn begin_deploy(env: &AdminEnv, deploy: DeployOrder) -> Result<(), &'static str> {
    if env.deploy.slot.swap(true, Ordering::SeqCst) {
        Err(WORD_BUSY)
    } else {
        let guard = DeploySlotGuard(Arc::clone(&env.deploy));
        (!update_in_progress(&env.update)).then_some(()).ok_or(WORD_BUSY)?;
        append_declared(&env.audit, accepted_entry(&env.context, &deploy), &COMMAND_DECLARED_KEYS).map_err(|failure| {
            error!(%failure, "deploy not started, its audit record could not be written");
            WORD_APPLY_FAILED
        })?;
        let worker = Arc::clone(&env.deploy);
        let audit = Arc::clone(&env.audit);
        let context = env.context.clone();
        let outcomes = Arc::clone(&env.outcomes);
        (env.isolation.spawn)(
            DEPLOY_THREAD,
            Box::new(move || {
                run_deploy(&worker, (&audit, &context, &outcomes), &deploy);
                drop(guard);
            }),
        )
        .map_err(|failure| {
            error!(%failure, "deploy thread not started");
            WORD_APPLY_FAILED
        })
    }
}


/// Settles a `DeployPackage` order on the admin worker: a refusal before the thread is audited and spooled here, otherwise the thread does it.
pub async fn settle_deploy(env: &AdminEnv, order: AdminOrder) {
    let refusal = match take_deploy(&env.deploy, order) {
        None => Some(WORD_APPLY_FAILED),
        Some(deploy) => begin_deploy(env, deploy).err(),
    };
    if let Some(word) = refusal {
        finish_order(env, order, (Err(word), None)).await;
    }
}
