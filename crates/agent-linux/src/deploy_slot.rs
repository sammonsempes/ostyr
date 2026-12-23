//! The single deploy slot and the thread that holds it: the admin worker claims, starts and returns.
use crate::deploy::deploy_body;
use crate::deploy_state::{forget_deploy_state, previous_text, DeployState};
use crate::deploy_words::{WORD_APPLY_FAILED, WORD_BUSY, WORD_INSTALL_KILLED, WORD_OK};
use crate::dispatch::{note_lost_outcome, publish_outcome, COMMAND_MODULE};
use crate::model::{OutcomeSink, OutcomeTicket, StateDir};
use crate::spool::append_within;
use crate::types::{DeployBodyFn, DeployEnded, DeployRunFn, DeploySleepFn};
use agent_channel::model::CommandKind;
use agent_channel::outcome::{kind_word, outcome_line};
use agent_command::model::{KeyClass, PackageManager};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::SharedAuditFn;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use time::OffsetDateTime;


pub const DEPLOY_THREAD: &str = "deploy";


const STARTED_STEP: &str = "deploy.started";


/// One deploy at a time: true while a thread holds it.
#[derive(Clone, Debug, Default)]
pub struct DeploySlot(pub Arc<AtomicBool>);


/// Holds the slot; dropping it, on any end of the thread or a refused start, frees it.
#[derive(Debug)]
pub struct DeploySlotGuard(DeploySlot);


impl Drop for DeploySlotGuard {
    fn drop(&mut self) {
        self.0 .0.store(false, Ordering::SeqCst);
    }
}


/// The slot, or none while another deploy holds it.
pub fn claim_slot(slot: &DeploySlot) -> Option<DeploySlotGuard> {
    slot.0
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
        .then(|| DeploySlotGuard(slot.clone()))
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


/// The intent record, written before the install; the package and the previous version are in the justification, whose text the audit keeps.
pub fn started_entry(env: &DeployEnv, state: &DeployState) -> NewEntry {
    let previous = previous_text(state.previous.as_deref());
    NewEntry {
        justification: Some(format!("package={} previous={previous}", state.package)),
        ..entry(env, STARTED_STEP, state.sequence, Outcome::Success, &[("version", &state.version)])
    }
}


/// The settled record: the sequence and the fixed word, never a byte of a package manager's output.
pub fn settled_entry(env: &DeployEnv, sequence: u64, ended: DeployEnded) -> NewEntry {
    let (outcome, verdict, word) = match ended {
        Ok(note) => (Outcome::Success, "ok", Some(note).filter(|text| *text != WORD_OK)),
        Err(reason) => (Outcome::Failure, "failed", Some(reason)),
    };
    let parameters: Vec<(&str, &str)> = std::iter::once(("result", verdict))
        .chain(word.map(|reason| ("reason", reason)))
        .collect();
    entry(env, kind_word(CommandKind::DeployPackage), sequence, outcome, &parameters)
}


/// Appends the settled record; a failed append is logged and changes nothing else.
fn audit_settled(env: &DeployEnv, sequence: u64, ended: DeployEnded) {
    (env.audit)(settled_entry(env, sequence, ended))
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


/// What the deploy thread runs: the body, the settled record, the outcome line, then the end of the state file this run created.
pub fn run_deploy_order(env: &DeployEnv, order: &DeployOrder) {
    let progress = DeployProgress::default();
    if let Some(ended) = caught_body(env, order, &progress) {
        let sequence = order.sequence;
        let word = ended.unwrap_or_else(|reason| reason);
        tracing::info!(sequence, word, "deploy_package settled");
        audit_settled(env, sequence, ended);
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
        audit_settled(env, sequence, Err(word));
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
