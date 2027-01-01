use crate::blocking::on_thread;
use crate::desktop_consent::{ask_consent, notify_user, run_prompt_command, system_random, PromptAnswer};
use crate::desktop_handoff::{
    expire_handoff, open_user_directory, read_first_line, valid_handoff_uid, write_handoff, Expiry, Hooks, HANDOFF_EXPIRY_SECONDS, PRODUCTION_HOOKS,
};
use crate::desktop_indicator::{baseline_of, boottime_seconds, observe_off_worker, watch_session, Handoff, IndicatorEnv, CGROUP_PROCS, PROC_ROOT};
use crate::desktop_session::{active_session_uid, desktop_switch_path, parse_uid};
use crate::desktop_unit::require_active;
use crate::error::{DesktopError, HandoffError, SessionError};
use crate::model::LINUX_MODULE;
use crate::shell::switch_fn;
use crate::types::{ClaimFn, ClaimFuture, DesktopWorker, DrawFn, HandoffExpireFn, HandoffWriteFn, PromptRunFn, SweepFn, UpdateRunFn};
use agent_channel::agent_app::{action_kind, dialer, now_seconds, AgentFile};
use agent_channel::desktop_client::{claim_desktop, sign_message};
use agent_channel::error::ChannelError;
use agent_channel::model::{ClientTlsPaths, DesktopClaimInput, DesktopGranted, DesktopOrder, ExecuteRefusal, DESKTOP_REPLY_SECONDS};
use agent_channel::tls::client_config;
use agent_channel::types::{ClockFn, DialFn, ExecuteFn, PauseFn, SharedClientConfig, SignFn, SpawnFn};
use agent_command::desktop_claim::{Consent, Grant};
use agent_command::keys::keys_loader;
use agent_command::model::{Action, Command, TrustedKeys};
use agent_command::sign::os_random;
use agent_shell::queue::{new_slot, release_slot};
use agent_shell::types::EnabledFn;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::SharedAuditFn;
use futures_util::StreamExt;
use parking_lot::Mutex;
use rustix::io::Errno;
use secrecy::ExposeSecret;
use std::collections::VecDeque;
use std::fs::DirEntry;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio_stream::wrappers::ReceiverStream;


pub const AUDIT_ACTION: &str = "desktop.open";


pub const AUDIT_EXPIRE_ACTION: &str = "desktop.expire";


pub const WORD_HANDED_OFF: &str = "handed_off";


pub const WORD_EXPIRED_NOW: &str = "handoff_expired_now";


pub const WORD_HANDOFF_FAILED: &str = "handoff_failed";


pub const WORD_HANDOFF_TIMEOUT: &str = "handoff_timeout";


pub const NO_UID: &str = "none";


pub const MAX_SEEN_DESKTOP_SESSIONS: usize = 64;


pub const DESKTOP_QUEUE: usize = 1;


/// The deadline of one write, one expiry or the sweep, each on its own thread (a user may mount a hanging file system over its own runtime directory).
pub const HANDOFF_DEADLINE_SECONDS: u64 = 5;


pub const MAX_SWEEP_ENTRIES: usize = 4096;


/// The seconds past `expires_at` the server still accepts a claim (`remote_desktop::register::CONSENT_SECONDS`), mirrored by a test.
pub const CONSENT_WINDOW_SECONDS: u64 = 120;


pub const NOTICE_TEXT: &str = "A remote support session is opening on this screen.";


pub const WRITE_SITE: &str = "desktop_handoff_write";


pub const WRITE_THREAD: &str = "desktop-write";


pub const EXPIRE_SITE: &str = "desktop_handoff_expire";


pub const EXPIRE_THREAD: &str = "desktop-expire";


pub const SWEEP_SITE: &str = "desktop_handoff_sweep";


pub const SWEEP_THREAD: &str = "desktop-sweep";


/// One verified `OpenDesktop` order: what the worker needs and nothing of the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenOrder {
    pub sequence: u64,
    pub key_id: String,
    pub session_id: String,
    pub requester: String,
    pub max_seconds: u32,
    pub expires_at: u64,
}


/// The claim channel, built once from the agent file: the dial and the TLS configuration it was made from.
pub struct DesktopChannel {
    pub dial: Box<DialFn>,
    pub config: SharedClientConfig,
}


/// The file operations of the handoff, each run on its own thread; a test replaces them.
#[derive(Clone, Copy)]
pub struct HandoffFns {
    pub write: HandoffWriteFn,
    pub expire: HandoffExpireFn,
    pub sweep: SweepFn,
}


/// What the claim step reads once: the keys, the two ids of the order, the consent and the random, the signer and the clock.
pub struct ClaimCall<'call> {
    pub keys: &'call TrustedKeys,
    pub key_id: &'call str,
    pub session_id: &'call str,
    pub consent: Consent,
    pub fill: agent_command::types::FillFn,
    pub sign: SignFn,
    pub clock: &'call ClockFn,
}


/// What one startup sweep did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub removed: usize,
    pub failed: usize,
    pub capped: bool,
}


/// Everything the desktop worker uses; one value per process.
pub struct DesktopEnv<'env> {
    pub tenant: String,
    pub audit: Box<SharedAuditFn>,
    pub switch: Arc<EnabledFn>,
    pub run: UpdateRunFn,
    pub recheck: UpdateRunFn,
    pub prompt: PromptRunFn,
    pub draw: DrawFn,
    pub channel: Option<DesktopChannel>,
    pub keys_file: PathBuf,
    pub root: PathBuf,
    pub spawn: SpawnFn,
    pub clock: &'env ClockFn,
    pub pause: &'env PauseFn,
    pub fill: agent_command::types::FillFn,
    pub sign: SignFn,
    pub claim: ClaimFn,
    pub handoff: HandoffFns,
    pub indicator: IndicatorEnv<'env>,
    pub seen: Mutex<VecDeque<String>>,
}


/// The one closed table of result words: one arm per variant and no wildcard, so a new variant must be given its word.
pub fn error_word(error: &DesktopError) -> &'static str {
    match error {
        DesktopError::Disabled => "disabled",
        DesktopError::Endpoint(_) => "endpoint_inactive",
        DesktopError::Replayed => "replayed",
        DesktopError::Session(cause) => session_word(cause),
        DesktopError::RefusedConsent => "refused_consent",
        DesktopError::SessionChanged => "session_changed",
        DesktopError::Expired => "expired",
        DesktopError::KeysUnreadable(_) => "keys_unreadable",
        DesktopError::NoChannel => "no_channel",
        DesktopError::Claim(_) => "claim_failed",
        DesktopError::Handoff(cause) => handoff_word(cause),
        DesktopError::HandoffTimeout => WORD_HANDOFF_TIMEOUT,
        DesktopError::HandoffThread(_) => WORD_HANDOFF_FAILED,
    }
}


pub fn session_word(error: &SessionError) -> &'static str {
    match error {
        SessionError::NoActiveSession => "no_session",
        SessionError::Ambiguous => "ambiguous",
        SessionError::Locked => "locked",
        SessionError::Unreadable => "session_unreadable",
        SessionError::Command(_) => "session_command",
    }
}


pub fn handoff_word(error: &HandoffError) -> &'static str {
    match error {
        HandoffError::Busy => "busy_handoff",
        HandoffError::Uid
        | HandoffError::Field
        | HandoffError::NoSession
        | HandoffError::Directory
        | HandoffError::NotOurs
        | HandoffError::Errno(_)
        | HandoffError::Io(_) => WORD_HANDOFF_FAILED,
    }
}


/// The order out of the verified command; any other action is `None`.
pub fn open_order(command: Command) -> Option<OpenOrder> {
    match command.action {
        Action::OpenDesktop {
            session_id,
            requester,
            max_seconds,
        } => Some(OpenOrder {
            sequence: command.sequence,
            key_id: command.key_id,
            session_id,
            requester,
            max_seconds,
            expires_at: command.expires_at,
        }),
        _ => None,
    }
}


pub fn desktop_queue() -> (Sender<OpenOrder>, Receiver<OpenOrder>) {
    channel(DESKTOP_QUEUE)
}


/// Judges the switch, takes the one slot and queues the order; every refusal is logged by kind and sequence only and gives the slot back.
pub fn admit_desktop(slot: &AtomicBool, queue: &Sender<OpenOrder>, switch: &EnabledFn, command: Command) -> Result<(), ExecuteRefusal> {
    let kind = action_kind(&command.action);
    let sequence = command.sequence;
    let order = open_order(command).ok_or_else(|| {
        tracing::warn!(kind, sequence, "desktop command refused: not an open-desktop order");
        ExecuteRefusal::Invalid
    })?;
    if switch() {
        slot.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).map_err(|_taken| {
            tracing::warn!(kind, sequence, "desktop command refused: an order is running, command lost");
            ExecuteRefusal::Busy
        })?;
        queue.try_send(order).map_err(|_refused| {
            release_slot(slot);
            tracing::warn!(kind, sequence, "desktop command refused: the worker is gone, command lost");
            ExecuteRefusal::Busy
        })
    } else {
        tracing::warn!(kind, sequence, "desktop command refused: the remote desktop is disabled");
        Err(ExecuteRefusal::Invalid)
    }
}


/// The executor of `OpenDesktop`: it only judges and queues, so the channel task never waits for a prompt.
pub fn desktop_execute_fn(slot: Arc<AtomicBool>, queue: Sender<OpenOrder>, switch: Arc<EnabledFn>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| admit_desktop(&slot, &queue, switch.as_ref(), command))
}


/// True the first time a session id is seen; the oldest of `MAX_SEEN_DESKTOP_SESSIONS` ids is evicted. Defence in depth: the server already refuses a replay.
pub fn first_sight(env: &DesktopEnv<'_>, session_id: &str) -> bool {
    let mut seen = env.seen.lock();
    let fresh = !seen.iter().any(|known| known == session_id);
    if fresh {
        seen.push_back(session_id.to_owned());
    }
    if seen.len() > MAX_SEEN_DESKTOP_SESSIONS {
        seen.pop_front();
    }
    fresh
}


pub fn consent_of(answer: PromptAnswer) -> Result<Consent, DesktopError> {
    match answer {
        PromptAnswer::Granted => Ok(Consent::Granted),
        PromptAnswer::Missing => Ok(Consent::NotRequired),
        PromptAnswer::Refused => Err(DesktopError::RefusedConsent),
    }
}


/// Refuses a claim the server would no longer accept: the reply may take `DESKTOP_REPLY_SECONDS` after the agent's clock reads `now`.
pub fn check_window(clock: &ClockFn, expires_at: u64) -> Result<(), DesktopError> {
    let latest = expires_at.saturating_add(CONSENT_WINDOW_SECONDS);
    let needed = clock().saturating_add(DESKTOP_REPLY_SECONDS);
    if needed > latest {
        Err(DesktopError::Expired)
    } else {
        Ok(())
    }
}


/// The command keys read afresh from the keys file for this one claim; a failed read is refused, never cached.
pub fn load_keys(path: &Path) -> Result<TrustedKeys, DesktopError> {
    keys_loader(path.to_path_buf())().map_err(|error| {
        tracing::warn!(%error, "the command keys could not be read for a desktop claim");
        DesktopError::KeysUnreadable(error)
    })
}


/// The production claim: dial a fresh channel from the agent identity and claim over it.
pub fn claim_over_channel<'call>(channel: &'call DesktopChannel, call: &'call ClaimCall<'call>) -> ClaimFuture<'call> {
    Box::pin(async move {
        let connected = (channel.dial)().await?;
        let input = DesktopClaimInput {
            config: channel.config.as_ref(),
            keys: call.keys,
            fill: call.fill,
            sign: call.sign,
            clock: call.clock,
        };
        let order = DesktopOrder {
            key_id: call.key_id,
            session_id: call.session_id,
        };
        claim_desktop(connected, &input, &order, call.consent).await
    })
}


/// The work's value, or `None` when the injected pause of `seconds` ends first (production: a real sleep, so every wait on a thread or a peer has a deadline).
pub async fn within<Output>(env: &DesktopEnv<'_>, seconds: u64, work: impl Future<Output = Output>) -> Option<Output> {
    tokio::select! {
        done = work => Some(done),
        () = (env.pause)(Duration::from_secs(seconds)) => None,
    }
}


/// The whole dial and claim must end within `DESKTOP_REPLY_SECONDS`, the dial included.
pub async fn claim_grant(env: &DesktopEnv<'_>, order: &OpenOrder, keys: &TrustedKeys, consent: Consent) -> Result<DesktopGranted, DesktopError> {
    let channel = env.channel.as_ref().ok_or(DesktopError::NoChannel)?;
    let call = ClaimCall {
        keys,
        key_id: &order.key_id,
        session_id: &order.session_id,
        consent,
        fill: env.fill,
        sign: env.sign,
        clock: env.clock,
    };
    within(env, DESKTOP_REPLY_SECONDS, (env.claim)(channel, &call))
        .await
        .ok_or_else(|| {
            tracing::warn!(seconds = DESKTOP_REPLY_SECONDS, "the desktop claim did not finish in time");
            DesktopError::Claim(ChannelError::CallTimedOut {
                seconds: DESKTOP_REPLY_SECONDS,
            })
        })?
        .map_err(DesktopError::Claim)
}


/// The user at the screen is read again after the claim: a fast user switch during the prompt must not hand the grant to another user.
pub async fn confirm_uid(env: &DesktopEnv<'_>, uid: u32) -> Result<(), DesktopError> {
    let now = active_session_uid(env.recheck).await.map_err(DesktopError::Session)?;
    if now == uid {
        Ok(())
    } else {
        Err(DesktopError::SessionChanged)
    }
}


/// Writes the handoff on its own thread under a deadline; the secrets live as `SecretString` until the grant is built here, wiped on drop.
pub async fn write_grant(env: &DesktopEnv<'_>, order: &OpenOrder, uid: u32, granted: DesktopGranted) -> Result<(), DesktopError> {
    let grant = Grant {
        device_token: granted.device_token.expose_secret().to_owned().into(),
        password: granted.password.expose_secret().to_owned().into(),
    };
    let write = env.handoff.write;
    let root = env.root.clone();
    let session = order.session_id.clone();
    within(
        env,
        HANDOFF_DEADLINE_SECONDS,
        on_thread(env.spawn, WRITE_SITE, WRITE_THREAD, move || write(&root, uid, &session, &grant)),
    )
    .await
    .ok_or(DesktopError::HandoffTimeout)?
    .map_err(DesktopError::HandoffThread)?
    .map_err(DesktopError::Handoff)
}


/// The switch, the endpoint unit, the replay set and the user at the screen; the uid on success.
pub async fn judge(env: &DesktopEnv<'_>, order: &OpenOrder) -> Result<u32, DesktopError> {
    if !(env.switch)() {
        Err(DesktopError::Disabled)
    } else {
        require_active(env.run).await.map_err(DesktopError::Endpoint)?;
        if first_sight(env, &order.session_id) {
            active_session_uid(env.run).await.map_err(DesktopError::Session)
        } else {
            Err(DesktopError::Replayed)
        }
    }
}


/// Consent, the claim window, the keys, the claim, the uid check and the write, in that order; the claim reply's boot-clock second and the relay connections already present are kept for the watch.
pub async fn hand_over(env: &DesktopEnv<'_>, order: &OpenOrder, uid: u32) -> Result<Handoff, DesktopError> {
    let answer = ask_consent(env.prompt, env.draw, uid, &order.session_id, &order.requester).await;
    let consent = consent_of(answer)?;
    check_window(env.clock, order.expires_at)?;
    let keys = load_keys(&env.keys_file)?;
    let granted = claim_grant(env, order, &keys, consent).await?;
    let claimed_at = (env.indicator.clock)();
    let baseline = baseline_of(observe_off_worker(env, uid).await);
    confirm_uid(env, uid).await?;
    write_grant(env, order, uid, granted).await?;
    Ok(Handoff { claimed_at, baseline })
}


pub fn audit_entry(tenant: &str, action: &str, order: &OpenOrder, uid: Option<u32>, word: &str) -> NewEntry {
    let user = uid.map_or_else(|| NO_UID.to_owned(), |known| known.to_string());
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: LINUX_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: LINUX_MODULE.to_owned(),
        action: action.to_owned(),
        target: order.session_id.clone(),
        outcome: if word == WORD_HANDED_OFF { Outcome::Success } else { Outcome::Failure },
        request_id: action.replace('.', "-"),
        justification: Some(format!("uid={user} requester={}", order.requester)),
        parameters: [("result".to_owned(), word.to_owned())].into_iter().collect(),
    }
}


/// One audit record; a failed append is logged and reported, never ignored.
pub fn record(env: &DesktopEnv<'_>, action: &str, order: &OpenOrder, uid: Option<u32>, word: &str) -> bool {
    (env.audit)(audit_entry(&env.tenant, action, order, uid, word))
        .inspect_err(|error| tracing::error!(%error, word, "desktop audit failed"))
        .is_ok()
}


/// Removes the handoff of the order if still unread, on its own thread under a deadline; a fault is audited with its word.
pub async fn settle_expiry(env: &DesktopEnv<'_>, order: &OpenOrder, uid: u32) {
    let expire = env.handoff.expire;
    let root = env.root.clone();
    let session = order.session_id.clone();
    let finished = within(
        env,
        HANDOFF_DEADLINE_SECONDS,
        on_thread(env.spawn, EXPIRE_SITE, EXPIRE_THREAD, move || expire(&root, uid, &session)),
    )
    .await;
    let fault = match finished {
        Some(Ok(expired)) => expired.err().map(|error| handoff_word(&error)),
        Some(Err(error)) => {
            tracing::error!(%error, "the expiry thread did not run, the handoff is removed at once");
            Some((env.handoff.expire)(&env.root, uid, &order.session_id).map_or_else(|failure| handoff_word(&failure), |_expiry| WORD_EXPIRED_NOW))
        }
        None => {
            tracing::error!("the handoff expiry did not finish in time");
            Some(WORD_HANDOFF_TIMEOUT)
        }
    };
    if let Some(word) = fault {
        record(env, AUDIT_EXPIRE_ACTION, order, Some(uid), word);
    }
}


/// The 65 s wait (none when the audit failed) and then the expiry of the handoff.
pub async fn expire_after_wait(env: &DesktopEnv<'_>, order: &OpenOrder, uid: u32, wait: bool) {
    if wait {
        (env.pause)(Duration::from_secs(HANDOFF_EXPIRY_SECONDS)).await;
    }
    settle_expiry(env, order, uid).await;
}


/// One order from the switch to the expiry; the order record is written once, right after the write or the refusal.
pub async fn settle_order(env: &DesktopEnv<'_>, order: OpenOrder) {
    let sequence = order.sequence;
    match judge(env, &order).await {
        Err(error) => {
            let word = error_word(&error);
            tracing::warn!(sequence, word, "desktop order refused");
            record(env, AUDIT_ACTION, &order, None, word);
        }
        Ok(uid) => match hand_over(env, &order, uid).await {
            Err(error) => {
                let word = error_word(&error);
                tracing::warn!(sequence, word, "desktop order failed");
                record(env, AUDIT_ACTION, &order, Some(uid), word);
            }
            Ok(handoff) => {
                let shown = notify_user(env.run, uid, NOTICE_TEXT, None).await;
                let displayed = shown.is_some();
                tracing::info!(sequence, uid, displayed, "the desktop handoff was written");
                let recorded = record(env, AUDIT_ACTION, &order, Some(uid), WORD_HANDED_OFF);
                let expiry = expire_after_wait(env, &order, uid, recorded);
                tokio::join!(expiry, watch_session(env, &order, uid, &handoff, order.max_seconds, shown));
            }
        },
    }
}


/// One user directory: the handoff file of any session is removed through the same checked handle as the expiry.
pub fn sweep_user(root: &Path, uid: u32, hooks: &Hooks) -> Result<Expiry, HandoffError> {
    match open_user_directory(root, uid, hooks.stat) {
        Err(HandoffError::NoSession) => Ok(Expiry::Absent),
        other => {
            let directory = other?;
            match read_first_line(&directory, uid, hooks)? {
                None => Ok(Expiry::Absent),
                Some(_first) => match (hooks.unlink)(&directory) {
                    Ok(()) => Ok(Expiry::Removed),
                    Err(Errno::NOENT) => Ok(Expiry::Absent),
                    Err(errno) => Err(HandoffError::from(errno)),
                },
            }
        }
    }
}


/// The uid a directory entry names: all digits, or `None` (an unreadable entry is logged).
pub fn entry_uid(entry: io::Result<DirEntry>) -> Option<u32> {
    match entry {
        Ok(found) => found.file_name().to_str().and_then(|name| parse_uid(name).ok()),
        Err(error) => {
            tracing::warn!(%error, "a runtime directory entry could not be read in the sweep");
            None
        }
    }
}


pub fn tally(report: SweepReport, root: &Path, uid: u32, hooks: &Hooks) -> SweepReport {
    match sweep_user(root, uid, hooks) {
        Ok(Expiry::Removed) => SweepReport {
            removed: report.removed + 1,
            ..report
        },
        Ok(Expiry::Absent | Expiry::OtherSession) => report,
        Err(error) => {
            tracing::warn!(uid, %error, "a leftover handoff could not be removed in the sweep");
            SweepReport {
                failed: report.failed + 1,
                ..report
            }
        }
    }
}


/// Removes every handoff file of every user (never by age: a file left by a crash is dead whatever its age); at most `MAX_SWEEP_ENTRIES` entries are read and a cap hit is a loud warning.
pub fn sweep_handoffs_with(root: &Path, accept: fn(u32) -> bool, hooks: &Hooks) -> SweepReport {
    match std::fs::read_dir(root) {
        Err(error) => {
            tracing::warn!(%error, "the handoff sweep could not list the runtime root");
            SweepReport {
                failed: 1,
                ..SweepReport::default()
            }
        }
        Ok(listing) => {
            let entries: Vec<io::Result<DirEntry>> = listing.take(MAX_SWEEP_ENTRIES + 1).collect();
            let capped = entries.len() > MAX_SWEEP_ENTRIES;
            if capped {
                let limit = MAX_SWEEP_ENTRIES;
                tracing::warn!(limit, "the handoff sweep hit its entry cap");
            }
            entries
                .into_iter()
                .take(MAX_SWEEP_ENTRIES)
                .filter_map(entry_uid)
                .filter(|uid| accept(*uid))
                .fold(
                    SweepReport {
                        capped,
                        ..SweepReport::default()
                    },
                    |report, uid| tally(report, root, uid, hooks),
                )
        }
    }
}


pub fn sweep_handoffs(root: &Path) -> SweepReport {
    sweep_handoffs_with(root, valid_handoff_uid, &PRODUCTION_HOOKS)
}


/// The production file operations.
pub const PRODUCTION_HANDOFF: HandoffFns = HandoffFns {
    write: write_handoff,
    expire: expire_handoff,
    sweep: sweep_handoffs,
};


pub fn log_sweep(report: &SweepReport) {
    let (removed, failed, capped) = (report.removed, report.failed, report.capped);
    tracing::info!(removed, failed, capped, "the handoff sweep ended");
}


/// The sweep of a start: its own thread, a deadline, and a worker of its own, so it never delays the agent.
pub async fn sweep_at_start(env: &DesktopEnv<'_>) {
    let sweep = env.handoff.sweep;
    let root = env.root.clone();
    match within(
        env,
        HANDOFF_DEADLINE_SECONDS,
        on_thread(env.spawn, SWEEP_SITE, SWEEP_THREAD, move || sweep(&root)),
    )
    .await
    {
        Some(Ok(report)) => log_sweep(&report),
        Some(Err(error)) => tracing::warn!(%error, "the handoff sweep did not run"),
        None => tracing::warn!("the handoff sweep did not finish in time"),
    }
}


/// The worker: sweeps once, then settles orders one at a time, giving the slot back after each; it ends when every sender is gone.
pub async fn run_desktop_worker(orders: Receiver<OpenOrder>, env: &DesktopEnv<'_>, slot: &AtomicBool) -> u64 {
    Box::pin(sweep_at_start(env)).await;
    ReceiverStream::new(orders)
        .fold(0, |count, order| async move {
            Box::pin(settle_order(env, order)).await;
            release_slot(slot);
            count + 1
        })
        .await
}


/// The claim channel from the agent file, built once; a failure is logged and every order is then refused `no_channel`.
pub fn desktop_channel(agent: &AgentFile) -> Option<DesktopChannel> {
    let address = agent
        .server
        .parse::<SocketAddr>()
        .inspect_err(|error| tracing::warn!(%error, "the desktop channel could not be prepared, orders will be refused"))
        .ok()?;
    let config = client_config(&ClientTlsPaths {
        certificate: agent.certificate.clone(),
        key: agent.key.clone(),
        platform_ca: agent.platform_ca.clone(),
    })
    .inspect_err(|error| tracing::warn!(%error, "the desktop channel could not be prepared, orders will be refused"))
    .ok()?;
    Some(DesktopChannel {
        dial: dialer(address, Arc::clone(&config), agent.server_name.clone()),
        config,
    })
}


/// The runtime root and the file operations of the handoff: production values, or a test's scratch root and doubles.
pub struct DesktopHost {
    pub root: PathBuf,
    pub handoff: HandoffFns,
}


/// The production executor and its worker, built outside `run_linux_with` so its large future state stays off the caller's frame.
pub fn production_desktop<'env>(
    config: &Path,
    agent: &AgentFile,
    host: DesktopHost,
    audit: Box<SharedAuditFn>,
    run: UpdateRunFn,
    spawn: SpawnFn,
    pause: &'env PauseFn,
) -> (Box<ExecuteFn<'static>>, DesktopWorker<'env>) {
    let slot = new_slot();
    let (sender, orders) = desktop_queue();
    let switch = switch_fn(desktop_switch_path(config));
    let executor = desktop_execute_fn(Arc::clone(&slot), sender, Arc::clone(&switch));
    let env = DesktopEnv {
        tenant: agent.tenant.clone(),
        audit,
        switch,
        run,
        recheck: run,
        prompt: run_prompt_command,
        draw: system_random,
        channel: desktop_channel(agent),
        keys_file: agent.keys_file.clone(),
        root: host.root,
        spawn,
        clock: &now_seconds,
        pause,
        fill: os_random,
        sign: sign_message,
        claim: claim_over_channel,
        handoff: host.handoff,
        indicator: IndicatorEnv {
            proc_root: PathBuf::from(PROC_ROOT),
            cgroup_procs: PathBuf::from(CGROUP_PROCS),
            clock: &boottime_seconds,
            pause,
        },
        seen: Mutex::default(),
    };
    (executor, Box::pin(async move { Ok(run_desktop_worker(orders, &env, &slot).await) }))
}
