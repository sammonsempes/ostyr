use crate::av_scan::{settle_av_scan, AvScanEnv, AvScanOrder};
use crate::blocking::{on_thread, OUTCOME_SITE, OUTCOME_THREAD};
use crate::deploy_slot::{settle_deploy, DeployEnv, DeployOrder, DeployTarget};
use crate::error::IsolationError;
use crate::isolation::{is_absent, isolate, list_arguments, status_audited, IsolationEnv};
use crate::kill::{attempt, kill_entry, KillEnv, KillNotes, KillTarget, Refusal, INVALID_PID, WORD_KILLED};
use crate::model::{Endpoint, IsolationSettings, LinuxFile, OutcomeSink, OutcomeTicket, Paths, SourceSettings, StateDir};
use crate::policy_change::{settle_policy, PolicyEnv, PolicyOrder};
use crate::quarantine::{settle_quarantine, QuarantineEnv, QuarantineTarget};
use crate::reboot::{reboot_entry, schedule, RebootEnv, RebootTarget};
use crate::restore::{settle_restore, RestoreTarget};
use crate::settings::invalid_isolation_settings;
use crate::spool::append_within;
use crate::stop::{settle_stop, StopEnv};
use crate::types::{NftFn, SharedSource, SpoolLock};
use crate::update_stage::{settle_update, StageEnv, UpdateOrder};
use agent_channel::model::{CommandKind, ExecuteRefusal};
use agent_channel::outcome::outcome_line;
use agent_channel::types::ExecuteFn;
use agent_command::action::valid_boot_id;
use agent_command::model::{Action, Command, KeyClass, BOOT_ID_LENGTH, RELEASE_SIGNATURE_BYTES};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::parse::{parse_document, read_file};
use core_config::types::SharedAuditFn;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::Notify;
use tokio_stream::wrappers::ReceiverStream;


/// Orders waiting for the worker; a full queue refuses the command as busy.
pub const ADMIN_QUEUE: usize = 8;


pub const COMMAND_MODULE: &str = "agent_linux_command";


pub const AGENT_LINUX_VERSION: &str = env!("CARGO_PKG_VERSION");


pub const REASON_SETTINGS_UNREADABLE: &str = "settings_unreadable";


pub const REASON_SETTINGS_INVALID: &str = "settings_invalid";


pub const REASON_ENDPOINT_NOT_LISTED: &str = "channel_endpoint_not_listed";


pub const REASON_MISMATCH: &str = "table_mismatch";


pub const REASON_TIMEOUT: &str = "nft_timeout";


pub const REASON_FAILED: &str = "failed";


/// The four actions the Linux agent runs itself besides the shell; a kill carries its target, never the command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminKind {
    Ping,
    CollectStatus,
    Isolate,
    Kill {
        pid: i32,
        start_ticks: u64,
        boot_id: [u8; BOOT_ID_LENGTH],
    },
    Reboot {
        prompt_user: bool,
        deadline: u64,
        issued_at: u64,
    },
    Stop {
        resume_after_seconds: u32,
    },
    Quarantine(QuarantineTarget),
    RestoreQuarantine(RestoreTarget),
    ChangePolicy {
        version: u64,
        policy: String,
    },
    Update {
        version: String,
        sha256: String,
        size: u64,
        signature: [u8; RELEASE_SIGNATURE_BYTES],
    },
    DeployPackage(DeployTarget),
    AvScan {
        path: String,
    },
}


/// One verified command handed to the worker: its kind and its sequence only, never the command itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminOrder {
    pub kind: AdminKind,
    pub sequence: u64,
    pub key_class: KeyClass,
    pub issued_at: u64,
}


/// What the worker needs: the injected `nft` runner, the held state directory, the audit, the settings file read for each order and the addresses the channel really uses.
pub struct AdminEnv<'a> {
    pub run: NftFn,
    pub nft: &'a Path,
    pub state: &'a StateDir,
    pub tenant: &'a str,
    pub audit: &'a SharedAuditFn,
    pub settings_file: &'a Path,
    pub channel: &'a [SocketAddr],
    pub restart: &'a Notify,
    pub kill: &'a KillEnv,
    pub reboot: &'a RebootEnv,
    pub stop: &'a StopEnv,
    pub quarantine: &'a QuarantineEnv,
    pub outcomes: &'a OutcomeSink,
    pub policy: &'a Arc<PolicyEnv>,
    pub update: &'a Arc<StageEnv>,
    pub deploy: &'a Arc<DeployEnv>,
    pub av_scan: &'a Arc<AvScanEnv>,
}


pub fn kind_name(kind: &AdminKind) -> &'static str {
    match kind {
        AdminKind::Ping => "ping",
        AdminKind::CollectStatus => "collect_status",
        AdminKind::Isolate => "isolate",
        AdminKind::Kill { .. } => "kill",
        AdminKind::Reboot { .. } => "reboot",
        AdminKind::Stop { .. } => "stop",
        AdminKind::Quarantine(_) => "quarantine",
        AdminKind::RestoreQuarantine(_) => "restore_quarantine",
        AdminKind::ChangePolicy { .. } => "change_policy",
        AdminKind::Update { .. } => "update",
        AdminKind::DeployPackage(_) => "deploy_package",
        AdminKind::AvScan { .. } => "av_scan",
    }
}


/// The kill of a command: a pid above `i32::MAX` becomes `INVALID_PID` (audited by the worker), a boot id that is not valid is none.
pub fn kill_kind(process_id: u32, start_ticks: u64, boot_id: &str) -> Option<AdminKind> {
    let mut copied = [0; BOOT_ID_LENGTH];
    copied.iter_mut().zip(boot_id.bytes()).for_each(|(slot, byte)| *slot = byte);
    valid_boot_id(boot_id).then_some(AdminKind::Kill {
        pid: i32::try_from(process_id).unwrap_or(INVALID_PID),
        start_ticks,
        boot_id: copied,
    })
}


/// The order of a command, none for any other action.
pub fn order_of(command: &Command) -> Option<AdminOrder> {
    let kind = match &command.action {
        Action::Ping => Some(AdminKind::Ping),
        Action::CollectStatus => Some(AdminKind::CollectStatus),
        Action::Isolate => Some(AdminKind::Isolate),
        Action::Kill {
            process_id,
            start_ticks,
            boot_id,
        } => kill_kind(*process_id, *start_ticks, boot_id),
        Action::Reboot { prompt_user, deadline } => Some(AdminKind::Reboot {
            prompt_user: *prompt_user,
            deadline: *deadline,
            issued_at: command.issued_at,
        }),
        Action::Stop { resume_after_seconds } => Some(AdminKind::Stop {
            resume_after_seconds: *resume_after_seconds,
        }),
        Action::Quarantine { path, sha256, size } => Some(AdminKind::Quarantine(QuarantineTarget {
            path: path.clone(),
            sha256: sha256.clone(),
            size: *size,
        })),
        Action::RestoreQuarantine { entry, sha256 } => Some(AdminKind::RestoreQuarantine(RestoreTarget {
            entry: *entry,
            sha256: sha256.clone(),
        })),
        Action::ChangePolicy { version, policy } => Some(AdminKind::ChangePolicy {
            version: *version,
            policy: policy.clone(),
        }),
        Action::Update {
            version,
            sha256,
            size,
            release_signature,
        } => Some(AdminKind::Update {
            version: version.clone(),
            sha256: sha256.clone(),
            size: *size,
            signature: *release_signature,
        }),
        Action::DeployPackage {
            manager,
            package,
            version,
            service,
            settle_seconds,
        } => Some(AdminKind::DeployPackage(DeployTarget {
            manager: *manager,
            package: package.clone(),
            version: version.clone(),
            service: service.clone(),
            settle_seconds: *settle_seconds,
        })),
        Action::AvScan { path } => Some(AdminKind::AvScan { path: path.clone() }),
        _ => None,
    };
    kind.map(|accepted| AdminOrder {
        kind: accepted,
        sequence: command.sequence,
        key_class: command.key_class,
        issued_at: command.issued_at,
    })
}


pub fn admin_queue() -> (Sender<AdminOrder>, Receiver<AdminOrder>) {
    channel(ADMIN_QUEUE)
}


/// Queues one order; once a Stop is queued (`latch`) every later order is `Busy`, and a Stop that does not fit gives the latch back.
pub fn queue_order(queue: &Sender<AdminOrder>, latch: &AtomicBool, order: AdminOrder) -> Result<(), ExecuteRefusal> {
    let kind = kind_name(&order.kind);
    let sequence = order.sequence;
    let ends = matches!(order.kind, AdminKind::Stop { .. });
    let latched = if ends {
        latch.swap(true, Ordering::SeqCst)
    } else {
        latch.load(Ordering::SeqCst)
    };
    if latched {
        tracing::warn!(kind, sequence, "admin command refused, a stop is queued, command lost");
        Err(ExecuteRefusal::Busy)
    } else {
        queue.try_send(order).map_err(|refused| {
            let closed = matches!(refused, TrySendError::Closed(_));
            tracing::warn!(kind, sequence, closed, "admin command refused, command lost");
            latch.store(false, Ordering::SeqCst);
            ExecuteRefusal::Busy
        })
    }
}


/// The executor of the admin actions: it only queues and returns at once; a full or closed queue, or a queued Stop, is `Busy`, any other action `Invalid`.
pub fn admin_execute_fn(queue: Sender<AdminOrder>, latch: Arc<AtomicBool>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| match order_of(&command) {
        Some(order) => queue_order(&queue, &latch, order),
        None => Err(ExecuteRefusal::Invalid),
    })
}


/// The socket address of an isolation endpoint exactly as the ruleset renders it (settings validation refuses a mapped address, so nothing is folded).
pub fn endpoint_socket(endpoint: &Endpoint) -> SocketAddr {
    SocketAddr::new(endpoint.address, endpoint.port)
}


/// True when every address the channel uses is a listed TCP flow: an isolation must never cut the agent's own channel.
pub fn channel_listed(settings: &IsolationSettings, channel: &[SocketAddr]) -> bool {
    channel
        .iter()
        .all(|address| settings.endpoints.iter().any(|endpoint| endpoint_socket(endpoint) == *address))
}


/// Reads the settings file once: the parsed value, the SHA-256 of the exact text parsed and the validation, all from that one read.
pub fn read_settings(path: &Path) -> Result<(LinuxFile, String), IsolationError> {
    let text = read_file(path)?;
    let file = parse_document::<LinuxFile>(&text, &path.display().to_string())?;
    let invalid = invalid_isolation_settings(&file);
    if invalid.is_empty() {
        Ok((file, format!("{:x}", Sha256::digest(text.as_bytes()))))
    } else {
        Err(IsolationError::Settings(invalid.join(", ")))
    }
}


pub fn isolation_env<'a>(env: &AdminEnv<'a>) -> IsolationEnv<'a> {
    IsolationEnv {
        run: env.run,
        nft: env.nft,
        state: env.state,
        tenant: env.tenant,
        audit: env.audit,
    }
}


/// Runs one order; the success text is the status line of the audit.
pub async fn run_order(env: &AdminEnv<'_>, order: &AdminOrder) -> Result<String, IsolationError> {
    match order.kind {
        AdminKind::Kill { .. }
        | AdminKind::Reboot { .. }
        | AdminKind::Stop { .. }
        | AdminKind::Quarantine(_)
        | AdminKind::RestoreQuarantine(_)
        | AdminKind::ChangePolicy { .. }
        | AdminKind::Update { .. }
        | AdminKind::DeployPackage(_)
        | AdminKind::AvScan { .. } => Err(IsolationError::Usage),
        AdminKind::Ping => Ok("pong".to_owned()),
        AdminKind::CollectStatus => {
            let (file, digest) = read_settings(env.settings_file)?;
            let status = status_audited(&isolation_env(env), &file.isolation).await?;
            Ok(format!("isolation={status:?} version={AGENT_LINUX_VERSION} settings_sha256={digest}"))
        }
        AdminKind::Isolate => {
            let (file, digest) = read_settings(env.settings_file)?;
            if channel_listed(&file.isolation, env.channel) {
                isolate(&isolation_env(env), &file.isolation).await?;
                Ok(format!("isolated settings_sha256={digest}"))
            } else {
                Err(IsolationError::ChannelNotListed)
            }
        }
    }
}


/// The fixed reason of a failure, never the error text; one arm per variant, so a new variant must be given its word.
pub fn reason_of(error: &IsolationError) -> &'static str {
    match error {
        IsolationError::Config(_) => REASON_SETTINGS_UNREADABLE,
        IsolationError::Settings(_) => REASON_SETTINGS_INVALID,
        IsolationError::NoEndpoints => REASON_SETTINGS_INVALID,
        IsolationError::ChannelNotListed => REASON_ENDPOINT_NOT_LISTED,
        IsolationError::Mismatch(_) => REASON_MISMATCH,
        IsolationError::Timeout => REASON_TIMEOUT,
        IsolationError::Io(_) => REASON_FAILED,
        IsolationError::TooLarge(_) => REASON_FAILED,
        IsolationError::Exit { .. } => REASON_FAILED,
        IsolationError::Utf8(_) => REASON_FAILED,
        IsolationError::Json(_) => REASON_FAILED,
        IsolationError::State(_) => REASON_FAILED,
        IsolationError::Audit(_) => REASON_FAILED,
        IsolationError::App(_) => REASON_FAILED,
        IsolationError::Usage => REASON_FAILED,
    }
}


/// The kind of an admin order for the outcome line; total.
pub fn command_kind(kind: &AdminKind) -> CommandKind {
    match kind {
        AdminKind::Ping => CommandKind::Ping,
        AdminKind::CollectStatus => CommandKind::CollectStatus,
        AdminKind::Isolate => CommandKind::Isolate,
        AdminKind::Kill { .. } => CommandKind::Kill,
        AdminKind::Reboot { .. } => CommandKind::Reboot,
        AdminKind::Stop { .. } => CommandKind::Stop,
        AdminKind::Quarantine(_) => CommandKind::Quarantine,
        AdminKind::RestoreQuarantine(_) => CommandKind::RestoreQuarantine,
        AdminKind::ChangePolicy { .. } => CommandKind::ChangePolicy,
        AdminKind::Update { .. } => CommandKind::Update,
        AdminKind::DeployPackage(_) => CommandKind::DeployPackage,
        AdminKind::AvScan { .. } => CommandKind::AvScan,
    }
}


/// The result an outcome line reports: success, or the same fixed word the audit carries; the status text never travels.
pub fn outcome_result(outcome: &Result<String, IsolationError>) -> Result<(), &'static str> {
    outcome.as_ref().map(|_text| ()).map_err(reason_of)
}


/// The sink of the admin worker: the same lock, paths and live settings as the other event sources, never a second spool.
pub fn outcome_sink(paths: &Paths, settings: &SharedSource) -> OutcomeSink {
    OutcomeSink {
        settings: Arc::clone(settings),
        lock: Arc::clone(&paths.lock),
        spool: paths.spool.clone(),
        sending: paths.sending.clone(),
        now: OffsetDateTime::now_utc,
        failed: AtomicU64::new(0),
        spawn: paths.spawn,
    }
}


/// Counts a lost outcome line and names it: one warning for the order, one more when the total reaches a power of two.
pub fn note_lost_outcome(sink: &OutcomeSink, kind: &'static str, sequence: u64, why: &'static str) {
    let total = sink.failed.fetch_add(1, Ordering::SeqCst).saturating_add(1);
    tracing::warn!(kind, sequence, why, "command outcome line not written");
    if total.is_power_of_two() {
        tracing::warn!(total, "command outcome lines lost so far");
    }
}


/// The ticket of an order: the sink and the order's own identity.
pub fn ticket_of<'a>(sink: &'a OutcomeSink, order: &AdminOrder) -> OutcomeTicket<'a> {
    OutcomeTicket {
        sink,
        command: command_kind(&order.kind),
        kind: kind_name(&order.kind),
        key_class: order.key_class,
        sequence: order.sequence,
        issued_at: order.issued_at,
    }
}


/// The outcome of a kill, by the classification the audit uses: only `killed` is a success.
pub fn kill_result(result: &Result<&'static str, Refusal>) -> Result<(), &'static str> {
    match result {
        Ok(WORD_KILLED) => Ok(()),
        Ok(other) => Err(other),
        Err(refused) => Err(refused.word),
    }
}


/// Appends the outcome line on its own thread (the lock wait can last about 90 s); a full spool, a failed append or a lost thread is counted and logged, never retried.
pub async fn publish_outcome(ticket: &OutcomeTicket<'_>, result: Result<(), &'static str>) {
    let sink = ticket.sink;
    let kind = ticket.kind;
    let line = outcome_line(ticket.command, ticket.key_class, ticket.sequence, ticket.issued_at, result, (sink.now)());
    let max_bytes = sink.settings.load().max_spool_bytes;
    let (lock, spool, sending) = (Arc::clone(&sink.lock), sink.spool.clone(), sink.sending.clone());
    let written = on_thread(sink.spawn, OUTCOME_SITE, OUTCOME_THREAD, move || {
        append_within(&lock, &spool, &sending, max_bytes, &[line])
    })
    .await;
    let lost = match written {
        Ok(Ok(true)) => None,
        Ok(Ok(false)) => Some("spool_full"),
        Ok(Err(_)) => Some("append_failed"),
        Err(_) => Some("worker_unavailable"),
    };
    lost.iter().for_each(|why| note_lost_outcome(sink, kind, ticket.sequence, why));
}


pub const TABLE_APPLIED: &str = "table_applied";


pub const TABLE_ABSENT: &str = "table_absent";


pub const TABLE_UNKNOWN: &str = "table_unknown";


/// Lists the table once and names the real state after a failed or timed-out apply: `nft` answered, said absent, or failed too.
pub async fn table_state(env: &AdminEnv<'_>) -> &'static str {
    match (env.run)(env.nft.to_path_buf(), list_arguments()).await {
        Ok(_) => TABLE_APPLIED,
        Err(error) if is_absent(&error) => TABLE_ABSENT,
        Err(_) => TABLE_UNKNOWN,
    }
}


/// True when the failure came after the settings and channel checks, so a table may have been left.
pub fn apply_failed(order: &AdminOrder, outcome: &Result<String, IsolationError>) -> bool {
    order.kind == AdminKind::Isolate && matches!(outcome, Err(error) if matches!(reason_of(error), REASON_MISMATCH | REASON_TIMEOUT | REASON_FAILED))
}


pub fn command_entry(tenant: &str, order: &AdminOrder, outcome: &Result<String, IsolationError>, table: Option<&str>) -> NewEntry {
    let kind = kind_name(&order.kind);
    let (result, reason, status) = match outcome {
        Ok(text) => ("ok", None, Some(text.clone())),
        Err(error) => ("failed", Some(reason_of(error)), None),
    };
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: COMMAND_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: COMMAND_MODULE.to_owned(),
        action: format!("command.{kind}"),
        target: format!("sequence {}", order.sequence),
        outcome: if reason.is_none() { Outcome::Success } else { Outcome::Failure },
        request_id: format!("command-{kind}-{}", order.sequence),
        justification: status,
        parameters: std::iter::once(("result", result))
            .chain(reason.map(|fixed| ("reason", fixed)))
            .chain(table.map(|state| ("table", state)))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    }
}


/// Runs a kill and audits it: the target, the fixed word of the outcome, never peer text.
pub async fn settle_kill(env: &AdminEnv<'_>, sequence: u64, target: KillTarget, ticket: &OutcomeTicket<'_>) {
    let mut notes = KillNotes::default();
    let result = attempt(env.kill, &target, &mut notes).await;
    let word = result.map_or_else(|refused| refused.word, |done| done);
    tracing::info!(sequence, word, "kill settled");
    (env.audit)(kill_entry(env.tenant, sequence, &target, &result, &notes))
        .inspect_err(|error| tracing::error!(%error, "command audit failed"))
        .ok();
    publish_outcome(ticket, kill_result(&result)).await;
}


/// Schedules a reboot and audits it: fixed words and the minutes only.
pub async fn settle_reboot(env: &AdminEnv<'_>, sequence: u64, target: RebootTarget, ticket: &OutcomeTicket<'_>) {
    let result = schedule(env.reboot, &target).await;
    let word = result.map_or_else(|refused| refused, |_minutes| "scheduled");
    tracing::info!(sequence, word, "reboot settled");
    (env.audit)(reboot_entry(env.tenant, sequence, &result))
        .inspect_err(|error| tracing::error!(%error, "command audit failed"))
        .ok();
    publish_outcome(ticket, result.map(|_minutes| ())).await;
}


/// Runs the order: a kill through `settle_kill`, any other one through `settle_admin`.
pub async fn settle_order(env: &AdminEnv<'_>, order: AdminOrder) {
    let ticket = ticket_of(env.outcomes, &order);
    match order.kind.clone() {
        AdminKind::Kill { pid, start_ticks, boot_id } => settle_kill(env, order.sequence, KillTarget { pid, start_ticks, boot_id }, &ticket).await,
        AdminKind::Reboot {
            prompt_user,
            deadline,
            issued_at,
        } => {
            let target = RebootTarget {
                prompt_user,
                deadline,
                issued_at,
            };
            settle_reboot(env, order.sequence, target, &ticket).await
        }
        AdminKind::Stop { resume_after_seconds } => {
            settle_stop(env.stop, env.state, env.tenant, env.audit, order.sequence, resume_after_seconds, &ticket).await
        }
        AdminKind::Quarantine(target) => settle_quarantine(env.quarantine, env.state, env.tenant, env.audit, order.sequence, target, &ticket).await,
        AdminKind::RestoreQuarantine(target) => {
            settle_restore(env.quarantine, env.state, env.tenant, env.audit, order.sequence, target, &ticket).await
        }
        AdminKind::ChangePolicy { version, policy } => {
            let policy_order = PolicyOrder {
                sequence: order.sequence,
                key_class: order.key_class,
                issued_at: order.issued_at,
                version,
            };
            settle_policy(env.policy, policy_order, policy, &ticket).await
        }
        AdminKind::Update {
            version,
            sha256,
            size,
            signature,
        } => {
            let update_order = UpdateOrder {
                sequence: order.sequence,
                key_class: order.key_class,
                issued_at: order.issued_at,
                version,
                sha256,
                size,
                signature,
            };
            settle_update(env.update, update_order, &ticket).await
        }
        AdminKind::DeployPackage(target) => {
            let deploy_order = DeployOrder {
                sequence: order.sequence,
                key_class: order.key_class,
                issued_at: order.issued_at,
                target,
            };
            settle_deploy(env.deploy, deploy_order, &ticket).await
        }
        AdminKind::AvScan { path } => {
            let scan_order = AvScanOrder {
                sequence: order.sequence,
                key_class: order.key_class,
                issued_at: order.issued_at,
                path,
            };
            settle_av_scan(env.av_scan, scan_order, &ticket).await
        }
        AdminKind::Ping | AdminKind::CollectStatus | AdminKind::Isolate => settle_admin(env, &order).await,
    }
}


/// Runs the order, audits kind, sequence and result, and asks the channel to redial after a successful isolation.
pub async fn settle_admin(env: &AdminEnv<'_>, order: &AdminOrder) {
    let outcome = run_order(env, order).await;
    let kind = kind_name(&order.kind);
    let sequence = order.sequence;
    let result = if outcome.is_ok() { "ok" } else { "failed" };
    tracing::info!(kind, sequence, result, "admin command settled");
    let table = if apply_failed(order, &outcome) {
        Some(table_state(env).await)
    } else {
        None
    };
    (env.audit)(command_entry(env.tenant, order, &outcome, table))
        .inspect_err(|error| tracing::error!(%error, "command audit failed"))
        .ok();
    if order.kind == AdminKind::Isolate && outcome.is_ok() {
        env.restart.notify_one();
    }
    publish_outcome(&ticket_of(env.outcomes, order), outcome_result(&outcome)).await;
}


/// One worker, orders one at a time; once `stopping` is set queued orders are logged lost, the one in flight is settled. Returns the settled count.
pub async fn run_admin_worker(orders: Receiver<AdminOrder>, env: &AdminEnv<'_>, stopping: &AtomicBool) -> u64 {
    ReceiverStream::new(orders)
        .fold(0, |count, order| async move {
            if stopping.load(Ordering::SeqCst) {
                let kind = kind_name(&order.kind);
                let sequence = order.sequence;
                tracing::warn!(kind, sequence, "admin command not started at stop, command lost");
                count
            } else {
                settle_order(env, order).await;
                count + 1
            }
        })
        .await
}


/// Runs the producers until they end or `terminate` fires, with the admin worker beside them (never inside the race): on terminate or a producer error it sets `stopping`, and the order in flight is awaited and audited before this returns.
pub async fn run_with_admin<Done, Failure>(
    producers: impl Future<Output = Result<Done, Failure>>,
    admin: impl Future<Output = u64>,
    terminate: impl Future<Output = ()>,
    stopping: &AtomicBool,
) -> Option<Result<Done, Failure>> {
    let guarded = async {
        let ended = tokio::select! {
            joined = producers => Some(joined),
            () = terminate => None,
        };
        let stop_admin = !matches!(ended, Some(Ok(_)));
        stopping.store(stop_admin, Ordering::SeqCst);
        ended
    };
    tokio::join!(guarded, admin).0
}


/// A sink for a local run (the examples): the spool and sending files in `directory`, the default settings, the system clock.
pub fn spool_sink(directory: &Path) -> OutcomeSink {
    OutcomeSink {
        settings: Arc::new(arc_swap::ArcSwap::from_pointee(SourceSettings::default())),
        lock: SpoolLock::default(),
        spool: directory.join("events"),
        sending: directory.join("events.sending"),
        now: OffsetDateTime::now_utc,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    }
}


/// Ends when the process is told to terminate or the worker has settled an authorised Stop.
pub async fn until_end(terminate: impl Future<Output = ()>, end_requested: &Notify) {
    tokio::select! {
        () = terminate => {}
        () = end_requested.notified() => {}
    }
}
