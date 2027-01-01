//! The one claim of a deployment or an update of the agent, and the deploy thread that holds it: the admin worker claims, starts and returns.
use crate::deploy::deploy_body;
use crate::deploy_state::{forget_deploy_state, previous_text, DeployState};
use crate::deploy_words::{
    WORD_APPLY_FAILED, WORD_BUSY, WORD_INSTALL_KILLED, WORD_INTERRUPTED, WORD_OK, WORD_ROLLED_BACK, WORD_STATE_CORRUPT, WORD_UNCHANGED,
};
use crate::dispatch::{note_lost_outcome, publish_outcome, COMMAND_MODULE};
use crate::model::{OutcomeSink, OutcomeTicket, StateDir};
use crate::spool::append_within;
use crate::types::{DeployBodyFn, DeployEnded, DeployRunFn, DeploySleepFn};
use crate::update_stage::{entry_exists, sub_if_present, PENDING_FILE, UPDATE_DIR};
use agent_channel::model::CommandKind;
use agent_channel::outcome::{kind_word, outcome_line};
use agent_command::model::{KeyClass, PackageManager};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::SharedAuditFn;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use time::OffsetDateTime;


pub const DEPLOY_THREAD: &str = "deploy";


const STARTED_STEP: &str = "deploy.started";


const ROLLBACK_STEP: &str = "deploy.rollback";


const INTERRUPTED_STEP: &str = "deploy.interrupted";


const RESULT_OK: &str = "ok";


const RESULT_FAILED: &str = "failed";


/// The target of a record about a state file that names no order.
const STATE_TARGET: &str = "deploy-state";


/// One deployment or one update of the agent at a time: true while either holds it.
#[derive(Clone, Debug, Default)]
pub struct DeploySlot(pub Arc<AtomicBool>);


/// Holds the slot; dropping it, on any end of the thread or a refused start, frees it. Only `keep_until_end` keeps it.
#[derive(Debug)]
pub struct DeploySlotGuard(DeploySlot);


impl Drop for DeploySlotGuard {
    fn drop(&mut self) {
        self.0 .0.store(false, Ordering::SeqCst);
    }
}


/// The slot, or none while a deployment or an update holds it.
pub fn claim_slot(slot: &DeploySlot) -> Option<DeploySlotGuard> {
    slot.0
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
        .then(|| DeploySlotGuard(slot.clone()))
}


/// The slot is never freed again: the binary of the agent was replaced and the process is about to end.
pub fn keep_until_end(guard: DeploySlotGuard) {
    std::mem::forget(guard);
}


/// An update waits to be confirmed or rolled back; a state that cannot be read counts as one. Read under the slot, never before it.
fn update_waits(state: &StateDir) -> bool {
    sub_if_present(state, UPDATE_DIR)
        .and_then(|found| found.map_or(Ok(false), |update| entry_exists(&update, PENDING_FILE)))
        .unwrap_or_else(|error| {
            tracing::error!(%error, "update state unreadable, deploy refused");
            true
        })
}


/// What a verified `DeployPackage` asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployTarget {
    pub manager: PackageManager,
    pub package: String,
    pub version: String,
    pub service: Option<String>,
    pub settle_seconds: u32,
}


/// One order as the thread owns it: its identity for the outcome line, and its target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployOrder {
    pub sequence: u64,
    pub key_class: KeyClass,
    pub issued_at: u64,
    pub target: DeployTarget,
}


/// How far a run went, kept outside the body so that it survives a panic there.
#[derive(Debug, Default)]
pub struct DeployProgress {
    /// This run created the state file, so this run deletes it.
    pub state_created: AtomicBool,
    /// The installer is about to be started or was started: the package state is no longer known.
    pub install_started: AtomicBool,
    /// After a failure or a loss: the protected packages lost, and the other packages of the machine that are half installed.
    pub findings: OnceLock<String>,
}


/// What the deploy thread needs; every handle is shared, so the thread outlives the admin worker's borrow. `directory` is the agent state directory, `state` the same one held open.
pub struct DeployEnv {
    pub tenant: String,
    pub audit: Arc<SharedAuditFn>,
    pub sink: Arc<OutcomeSink>,
    pub slot: DeploySlot,
    pub directory: PathBuf,
    pub state: StateDir,
    pub body: DeployBodyFn,
    pub run: DeployRunFn,
    pub sleep: DeploySleepFn,
}


pub fn production_deploy_env(
    tenant: String,
    audit: Arc<SharedAuditFn>,
    sink: Arc<OutcomeSink>,
    directory: PathBuf,
    state: StateDir,
    run: DeployRunFn,
) -> DeployEnv {
    DeployEnv {
        tenant,
        audit,
        sink,
        slot: DeploySlot::default(),
        directory,
        state,
        body: deploy_body,
        run,
        sleep: Box::new(std::thread::sleep),
    }
}


fn entry(env: &DeployEnv, step: &str, sequence: u64, outcome: Outcome, parameters: &[(&str, &str)]) -> NewEntry {
    let kind = kind_word(CommandKind::DeployPackage);
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: COMMAND_MODULE.to_owned(),
        },
        tenant: env.tenant.clone(),
        module: COMMAND_MODULE.to_owned(),
        action: format!("command.{step}"),
        target: format!("sequence {sequence}"),
        outcome,
        request_id: format!("command-{kind}-{sequence}"),
        justification: None,
        parameters: parameters.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect(),
    }
}


/// The intent record, written before the install; the package, the previous version and the protected packages there are in the justification, whose text the audit keeps.
pub fn started_entry(env: &DeployEnv, state: &DeployState, protected: &str) -> NewEntry {
    NewEntry {
        justification: Some(format!("{} {protected}", package_text(state))),
        ..entry(env, STARTED_STEP, state.sequence, Outcome::Success, &[("version", &state.version)])
    }
}


fn package_text(state: &DeployState) -> String {
    format!("package={} previous={}", state.package, previous_text(state.previous.as_deref()))
}


/// The record of a rollback, or of the reason for none; the justification keeps the failure that led to it, and the first install that stayed.
pub fn rollback_entry(env: &DeployEnv, sequence: u64, note: &str, cause: &str, kept: Option<&str>) -> NewEntry {
    let stayed = kept.map(|package| format!(" kept={package}")).into_iter().collect::<String>();
    let (outcome, verdict) = if [WORD_ROLLED_BACK, WORD_UNCHANGED].contains(&note) {
        (Outcome::Success, RESULT_OK)
    } else {
        (Outcome::Failure, RESULT_FAILED)
    };
    NewEntry {
        justification: Some(format!("cause={cause}{stayed}")),
        ..entry(env, ROLLBACK_STEP, sequence, outcome, &[("result", verdict), ("reason", note)])
    }
}


/// The record of a run the end of the agent cut: everything the owner needs to look at the package by hand.
pub fn interrupted_entry(env: &DeployEnv, state: &DeployState) -> NewEntry {
    let parameters = [
        ("result", RESULT_FAILED),
        ("reason", WORD_INTERRUPTED),
        ("version", state.version.as_str()),
    ];
    NewEntry {
        justification: Some(package_text(state)),
        ..entry(env, INTERRUPTED_STEP, state.sequence, Outcome::Failure, &parameters)
    }
}


/// The record of a state file that tells no run, with the sequence when the file still names one.
pub fn corrupt_entry(env: &DeployEnv, sequence: Option<u64>) -> NewEntry {
    let parameters = [("result", RESULT_FAILED), ("reason", WORD_STATE_CORRUPT)];
    let named = |known| entry(env, INTERRUPTED_STEP, known, Outcome::Failure, &parameters);
    sequence.map_or_else(
        || NewEntry {
            target: STATE_TARGET.to_owned(),
            request_id: format!("command-{STATE_TARGET}"),
            ..named(0)
        },
        named,
    )
}


/// The settled record: the sequence, the fixed words and the checked names of lost and half installed packages, never another byte of a package manager's output.
pub fn settled_entry(env: &DeployEnv, sequence: u64, ended: DeployEnded, findings: Option<String>) -> NewEntry {
    let (outcome, verdict, word) = match ended {
        Ok(note) => (Outcome::Success, RESULT_OK, Some(note).filter(|text| *text != WORD_OK)),
        Err(reason) => (Outcome::Failure, RESULT_FAILED, Some(reason)),
    };
    let parameters: Vec<(&str, &str)> = std::iter::once(("result", verdict))
        .chain(word.map(|reason| ("reason", reason)))
        .collect();
    NewEntry {
        justification: findings,
        ..entry(env, kind_word(CommandKind::DeployPackage), sequence, outcome, &parameters)
    }
}


/// Appends a record of what has ended; a failed append is logged and changes nothing else.
pub fn audit_or_log(env: &DeployEnv, record: NewEntry) {
    (env.audit)(record)
        .inspect_err(|error| tracing::error!(%error, "deploy audit failed"))
        .ok();
}


/// Appends the outcome line from the thread's own fields; a full spool or a failed append is counted and logged.
pub fn spool_outcome(env: &DeployEnv, order: &DeployOrder, result: Result<(), &'static str>) {
    let sink = &env.sink;
    let kind = CommandKind::DeployPackage;
    let line = outcome_line(kind, order.key_class, order.sequence, order.issued_at, result, (sink.now)());
    let max_bytes = sink.settings.load().max_spool_bytes;
    let lost = match append_within(&sink.lock, &sink.spool, &sink.sending, max_bytes, &[line]) {
        Ok(true) => None,
        Ok(false) => Some("spool_full"),
        Err(_) => Some("append_failed"),
    };
    lost.iter().for_each(|why| note_lost_outcome(sink, kind_word(kind), order.sequence, why));
}


/// What the deploy thread runs: the body unless an update waits, the settled record, the outcome line, then the end of the state file this run created.
pub fn run_deploy_order(env: &DeployEnv, order: &DeployOrder) {
    let progress = DeployProgress::default();
    let settled = if update_waits(&env.state) {
        Some(Err(WORD_BUSY))
    } else {
        caught_body(env, order, &progress)
    };
    if let Some(ended) = settled {
        let sequence = order.sequence;
        let word = ended.unwrap_or_else(|reason| reason);
        tracing::info!(sequence, word, "deploy_package settled");
        audit_or_log(env, settled_entry(env, sequence, ended, progress.findings.get().cloned()));
        spool_outcome(env, order, ended.map(|_note| ()));
    }
    if progress.state_created.load(Ordering::SeqCst) {
        forget_deploy_state(&env.state);
    }
}


/// Runs the body and nothing else under the catch, so that no order settles twice; a panic becomes the word of the step it came from.
fn caught_body(env: &DeployEnv, order: &DeployOrder, progress: &DeployProgress) -> Option<DeployEnded> {
    catch_unwind(AssertUnwindSafe(|| (env.body)(env, order, progress))).unwrap_or_else(|_payload| {
        let started = progress.install_started.load(Ordering::SeqCst);
        tracing::error!(started, "deploy body panicked");
        Some(Err(if started { WORD_INSTALL_KILLED } else { WORD_APPLY_FAILED }))
    })
}


/// The worker's part: claims the slot, starts the deploy thread and returns; a held slot or a refused start is settled here.
pub async fn settle_deploy(env: &Arc<DeployEnv>, order: DeployOrder, ticket: &OutcomeTicket<'_>) {
    let sequence = order.sequence;
    let refusal = match claim_slot(&env.slot) {
        Some(guard) => start_deploy(env, order, guard).err(),
        None => Some(WORD_BUSY),
    };
    if let Some(word) = refusal {
        tracing::warn!(sequence, word, "deploy_package refused");
        audit_or_log(env, settled_entry(env, sequence, Err(word), None));
        publish_outcome(ticket, Err(word)).await;
    }
}


/// Moves the order and the slot guard into the named thread; a refused start drops both, which frees the slot.
fn start_deploy(env: &Arc<DeployEnv>, order: DeployOrder, guard: DeploySlotGuard) -> Result<(), &'static str> {
    let worker = Arc::clone(env);
    let job = Box::new(move || {
        run_deploy_order(&worker, &order);
        drop(guard);
    });
    (env.sink.spawn)(DEPLOY_THREAD, job).map_err(|error| {
        tracing::error!(%error, "deploy thread not started");
        WORD_APPLY_FAILED
    })
}
