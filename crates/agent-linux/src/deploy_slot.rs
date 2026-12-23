//! The single deploy slot and the thread that holds it: the admin worker claims, starts and returns.
use crate::deploy_words::{WORD_APPLY_FAILED, WORD_BUSY, WORD_UNSUPPORTED};
use crate::dispatch::{note_lost_outcome, publish_outcome, COMMAND_MODULE};
use crate::model::{OutcomeSink, OutcomeTicket};
use crate::spool::append_within;
use crate::types::DeployBodyFn;
use agent_channel::model::CommandKind;
use agent_channel::outcome::{kind_word, outcome_line};
use agent_command::model::{KeyClass, PackageManager};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::SharedAuditFn;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use time::OffsetDateTime;


pub const DEPLOY_THREAD: &str = "deploy";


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


/// What the deploy thread needs; every handle is shared, so the thread outlives the admin worker's borrow. `directory` is the agent state directory.
pub struct DeployEnv {
    pub tenant: String,
    pub audit: Arc<SharedAuditFn>,
    pub sink: Arc<OutcomeSink>,
    pub slot: DeploySlot,
    pub directory: PathBuf,
    pub body: DeployBodyFn,
}


pub fn production_deploy_env(tenant: String, audit: Arc<SharedAuditFn>, sink: Arc<OutcomeSink>, directory: PathBuf) -> DeployEnv {
    DeployEnv {
        tenant,
        audit,
        sink,
        slot: DeploySlot::default(),
        directory,
        body: unsupported_body,
    }
}


/// The body shipped until an executor exists: nothing is run.
pub fn unsupported_body(_env: &DeployEnv, _order: &DeployOrder) -> Result<(), &'static str> {
    Err(WORD_UNSUPPORTED)
}


/// The settled record: the sequence and the fixed word, never a byte of a package manager's output.
pub fn settled_entry(env: &DeployEnv, sequence: u64, result: Result<(), &'static str>) -> NewEntry {
    let kind = kind_word(CommandKind::DeployPackage);
    let (outcome, word) = result.map_or_else(|reason| (Outcome::Failure, Some(reason)), |()| (Outcome::Success, None));
    let verdict = if word.is_none() { "ok" } else { "failed" };
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: COMMAND_MODULE.to_owned(),
        },
        tenant: env.tenant.clone(),
        module: COMMAND_MODULE.to_owned(),
        action: format!("command.{kind}"),
        target: format!("sequence {sequence}"),
        outcome,
        request_id: format!("command-{kind}-{sequence}"),
        justification: None,
        parameters: std::iter::once(("result", verdict))
            .chain(word.map(|reason| ("reason", reason)))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    }
}


/// Appends the settled record; a failed append is logged and changes nothing else.
fn audit_settled(env: &DeployEnv, sequence: u64, result: Result<(), &'static str>) {
    (env.audit)(settled_entry(env, sequence, result))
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


/// What the deploy thread runs: the body, the settled record, then the outcome line.
pub fn run_deploy_order(env: &DeployEnv, order: &DeployOrder) {
    let result = (env.body)(env, order);
    let sequence = order.sequence;
    let word = result.err().unwrap_or("ok");
    tracing::info!(sequence, word, "deploy_package settled");
    audit_settled(env, sequence, result);
    spool_outcome(env, order, result);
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
