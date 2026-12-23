//! The single deploy slot, the thread that holds it and the winget lock it shares with the rounds: the admin worker claims, starts and returns.

use crate::deploy_words::{WORD_APPLY_FAILED, WORD_BUSY, WORD_INSTALL_DEADLINE, WORD_LOCK_BUSY, WORD_UNSUPPORTED};
use crate::dispatch::{finish_order, queue_order, AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE, COMMAND_DECLARED_KEYS};
use crate::error::DeployRunError;
use crate::outcome::OutcomeSink;
use crate::types::{ClockFn, DeployBodyFn, HookFn, WingetLock};
use crate::update_stage::settle_records;
use agent_channel::model::ExecuteRefusal;
use agent_channel::types::ExecuteFn;
use agent_command::model::{Action, Command, PackageManager};
use core_audit::log::{append_declared, AuditLog};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{reload_entry, ReloadContext};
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
}


/// Frees the single deploy slot at any end of the deploy thread or a refused start.
pub struct DeploySlotGuard(pub Arc<DeployEnv>);


impl Drop for DeploySlotGuard {
    fn drop(&mut self) {
        self.0.slot.store(false, Ordering::SeqCst);
    }
}


/// The body shipped until an executor exists: nothing is run.
pub fn unsupported_body(_env: &DeployEnv, _deploy: &DeployOrder) -> DeployEnd {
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
        DeployRunError::Deadline => Some(DeployEnd::Settled(Err(WORD_INSTALL_DEADLINE))),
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


/// The intent record, written before the thread starts: the signed package and version, bounded ASCII by the command grammar.
pub fn accepted_entry(context: &ReloadContext, deploy: &DeployOrder) -> NewEntry {
    let sequence = deploy.order.sequence;
    let base = reload_entry(
        context,
        Outcome::Success,
        [("result", ACCEPTED_RESULT.to_owned()), ("reason", String::new())],
    );
    NewEntry {
        action: ACCEPTED_DEPLOY_ACTION.to_owned(),
        target: format!("sequence {sequence}"),
        request_id: format!("command-deploy_package-{sequence}"),
        justification: Some(format!("package={} version={}", deploy.package, deploy.version)),
        parameters: std::iter::once(("result".to_owned(), ACCEPTED_RESULT.to_owned())).collect(),
        ..base
    }
}


/// What the deploy thread runs: the body, then the settled audit record and the outcome line; a stopped body writes neither.
pub fn run_deploy(env: &DeployEnv, sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink), deploy: &DeployOrder) {
    let sequence = deploy.order.sequence;
    match (env.body)(env, deploy) {
        DeployEnd::Settled(result) => {
            let word = result.err().unwrap_or("ok");
            info!(sequence, word, "deploy settled");
            settle_records(sinks, deploy.order, &result.map(|()| "ok".to_owned()));
        }
        DeployEnd::Stopped => warn!(sequence, "deploy ended by the stop of the service, no outcome line"),
    }
}


/// The worker's part: claims the single slot, writes the intent record and starts the deploy thread, then returns at once.
pub fn begin_deploy(env: &AdminEnv, deploy: DeployOrder) -> Result<(), &'static str> {
    if env.deploy.slot.swap(true, Ordering::SeqCst) {
        Err(WORD_BUSY)
    } else {
        let guard = DeploySlotGuard(Arc::clone(&env.deploy));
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
